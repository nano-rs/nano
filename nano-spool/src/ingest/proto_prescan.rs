// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded protobuf wire pre-scan (Mythos f011 / f015).
//!
//! `prost::Message::decode` allocates every repeated element before any caller-side count or
//! byte check can run, and protobuf amplifies hard: an empty repeated message is 2 wire bytes
//! but a 50–300 byte Rust struct. A 64 MiB (or a few-KiB gzip/zstd) body of empty
//! `EventWrapper`s / `ResourceLogs` / `AnyValue`s therefore decodes into gigabytes.
//!
//! [`prescan`] walks the raw wire bytes against a small static schema of the message fields
//! that can recurse or repeat, WITHOUT allocating, and rejects the payload before `decode` when:
//! - the number of "record" messages (Vector events, OTLP log records / spans / data points)
//!   exceeds `max_records`,
//! - the estimated decoded heap (per-message struct cost + string/bytes payload + packed-varint
//!   widening) exceeds `max_decoded_bytes`,
//! - nesting exceeds `max_depth`, or the wire is malformed.
//!
//! Unknown / scalar fields are skipped exactly as prost skips them, so every payload that
//! passes is still decoded by prost unchanged.

/// Heap charged for every decoded message instance (struct slot / `Vec` slot / map node).
pub(crate) const PRESCAN_MESSAGE_COST_BYTES: usize = 64;
/// Heap charged for every string / bytes / unknown length-delimited field (`String` header).
pub(crate) const PRESCAN_LEN_FIELD_COST_BYTES: usize = 24;
/// Heap charged for every scalar field occurrence (a slot in a non-packed repeated scalar).
pub(crate) const PRESCAN_SCALAR_COST_BYTES: usize = 8;
/// Default ceiling on the estimated decoded heap of one protobuf request (`256 MiB`).
pub(crate) const DEFAULT_MAX_PROTO_DECODED_BYTES: usize = 256 * 1024 * 1024;
/// Default nesting ceiling: prost's own recursion limit, so the pre-scan never rejects a
/// payload prost would have decoded.
pub(crate) const DEFAULT_MAX_PROTO_DEPTH: usize = 100;

/// How a length-delimited field of a scanned message is interpreted.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Child {
    /// Embedded message: recurse with this schema.
    Msg(&'static MsgSchema),
    /// Packed repeated varint scalar decoding to `width` bytes per element (worst case one
    /// element per wire byte).
    PackedVarint(usize),
}

/// Static description of the fields of one message type that can repeat or recurse.
/// Fields not listed are treated as scalars / strings / bytes (leaves).
#[derive(Debug)]
pub(crate) struct MsgSchema {
    /// Protobuf message name (diagnostics / `Debug` only).
    #[allow(dead_code)]
    pub(crate) name: &'static str,
    /// Every instance counts against [`PrescanLimits::max_records`].
    pub(crate) is_record: bool,
    pub(crate) fields: &'static [(u32, Child)],
}

impl MsgSchema {
    fn child(&self, field: u32) -> Option<Child> {
        self.fields
            .iter()
            .find_map(|(f, c)| (*f == field).then_some(*c))
    }
}

/// Limits enforced by [`prescan`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrescanLimits {
    pub(crate) max_records: usize,
    pub(crate) max_decoded_bytes: usize,
    pub(crate) max_depth: usize,
}

/// Counters accumulated by a successful [`prescan`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrescanStats {
    pub(crate) records: usize,
    pub(crate) messages: usize,
    pub(crate) decoded_bytes: usize,
}

/// Why a payload was rejected before decoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PrescanError {
    #[error("malformed protobuf: {0}")]
    Malformed(&'static str),
    #[error("protobuf payload carries more than {max} records")]
    TooManyRecords { max: usize },
    #[error("protobuf payload would decode to more than {max} bytes")]
    DecodedBytesExceeded { max: usize },
    #[error("protobuf nesting exceeds depth {max}")]
    TooDeep { max: usize },
}

/// Walk `buf` as an instance of `schema`, enforcing `limits` without allocating.
pub(crate) fn prescan(
    buf: &[u8],
    schema: &MsgSchema,
    limits: &PrescanLimits,
) -> Result<PrescanStats, PrescanError> {
    let mut stats = PrescanStats::default();
    scan_message(buf, schema, 0, limits, &mut stats)?;
    Ok(stats)
}

fn charge(stats: &mut PrescanStats, limits: &PrescanLimits, bytes: usize) -> Result<(), PrescanError> {
    stats.decoded_bytes = stats.decoded_bytes.saturating_add(bytes);
    if stats.decoded_bytes > limits.max_decoded_bytes {
        return Err(PrescanError::DecodedBytesExceeded {
            max: limits.max_decoded_bytes,
        });
    }
    Ok(())
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, PrescanError> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *buf
            .get(*pos)
            .ok_or(PrescanError::Malformed("truncated varint"))?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err(PrescanError::Malformed("varint overflows u64"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(PrescanError::Malformed("varint longer than 10 bytes"))
}

fn skip(buf: &[u8], pos: &mut usize, n: usize) -> Result<(), PrescanError> {
    let end = pos
        .checked_add(n)
        .filter(|end| *end <= buf.len())
        .ok_or(PrescanError::Malformed("field overruns buffer"))?;
    *pos = end;
    Ok(())
}

fn scan_message(
    buf: &[u8],
    schema: &MsgSchema,
    depth: usize,
    limits: &PrescanLimits,
    stats: &mut PrescanStats,
) -> Result<(), PrescanError> {
    if depth > limits.max_depth {
        return Err(PrescanError::TooDeep {
            max: limits.max_depth,
        });
    }
    stats.messages += 1;
    if schema.is_record {
        stats.records += 1;
        if stats.records > limits.max_records {
            return Err(PrescanError::TooManyRecords {
                max: limits.max_records,
            });
        }
    }
    charge(stats, limits, PRESCAN_MESSAGE_COST_BYTES)?;

    let mut pos = 0usize;
    while pos < buf.len() {
        let key = read_varint(buf, &mut pos)?;
        let field = key >> 3;
        if field == 0 || field > u64::from(u32::MAX >> 3) {
            return Err(PrescanError::Malformed("invalid field number"));
        }
        match key & 0x7 {
            0 => {
                read_varint(buf, &mut pos)?;
                charge(stats, limits, PRESCAN_SCALAR_COST_BYTES)?;
            }
            1 => {
                skip(buf, &mut pos, 8)?;
                charge(stats, limits, PRESCAN_SCALAR_COST_BYTES)?;
            }
            5 => {
                skip(buf, &mut pos, 4)?;
                charge(stats, limits, PRESCAN_SCALAR_COST_BYTES)?;
            }
            2 => {
                let len = usize::try_from(read_varint(buf, &mut pos)?)
                    .map_err(|_| PrescanError::Malformed("length overflows usize"))?;
                let start = pos;
                skip(buf, &mut pos, len)?;
                let body = &buf[start..pos];
                match schema.child(field as u32) {
                    Some(Child::Msg(child)) => scan_message(body, child, depth + 1, limits, stats)?,
                    Some(Child::PackedVarint(width)) => charge(
                        stats,
                        limits,
                        PRESCAN_LEN_FIELD_COST_BYTES.saturating_add(len.saturating_mul(width)),
                    )?,
                    None => charge(
                        stats,
                        limits,
                        PRESCAN_LEN_FIELD_COST_BYTES.saturating_add(len),
                    )?,
                }
            }
            // Groups (3/4) are not used by Vector or OTLP; reject rather than recurse blindly.
            _ => return Err(PrescanError::Malformed("unsupported wire type")),
        }
    }
    Ok(())
}

/// A scanned message whose own children are all leaves (counts repeated leaf fields).
pub(crate) static OPAQUE_REPEATED: MsgSchema = MsgSchema {
    name: "opaque",
    is_record: false,
    fields: &[],
};

// ============================================================================
// Vector v2 `vector.PushEventsRequest` (`vector_v2.rs` prost types)
// ============================================================================

pub(crate) mod vector {
    use super::{Child, MsgSchema, OPAQUE_REPEATED};

    pub(crate) static PUSH_EVENTS_REQUEST: MsgSchema = MsgSchema {
        name: "PushEventsRequest",
        is_record: false,
        fields: &[(1, Child::Msg(&EVENT_WRAPPER))],
    };
    static EVENT_WRAPPER: MsgSchema = MsgSchema {
        name: "EventWrapper",
        is_record: true,
        fields: &[
            (1, Child::Msg(&LOG)),
            (2, Child::Msg(&METRIC)),
            (3, Child::Msg(&TRACE)),
        ],
    };
    static LOG: MsgSchema = MsgSchema {
        name: "Log",
        is_record: false,
        fields: &[
            (1, Child::Msg(&STRING_VALUE_ENTRY)),
            (2, Child::Msg(&VALUE)),
            (3, Child::Msg(&VALUE)),
            (4, Child::Msg(&METADATA)),
        ],
    };
    static TRACE: MsgSchema = MsgSchema {
        name: "Trace",
        is_record: false,
        fields: &[
            (1, Child::Msg(&STRING_VALUE_ENTRY)),
            (3, Child::Msg(&METADATA)),
        ],
    };
    static METADATA: MsgSchema = MsgSchema {
        name: "Metadata",
        is_record: false,
        fields: &[(1, Child::Msg(&VALUE))],
    };
    static STRING_VALUE_ENTRY: MsgSchema = MsgSchema {
        name: "map<string, Value> entry",
        is_record: false,
        fields: &[(2, Child::Msg(&VALUE))],
    };
    static VALUE: MsgSchema = MsgSchema {
        name: "Value",
        is_record: false,
        fields: &[(7, Child::Msg(&VALUE_MAP)), (8, Child::Msg(&VALUE_ARRAY))],
    };
    static VALUE_MAP: MsgSchema = MsgSchema {
        name: "ValueMap",
        is_record: false,
        fields: &[(1, Child::Msg(&STRING_VALUE_ENTRY))],
    };
    static VALUE_ARRAY: MsgSchema = MsgSchema {
        name: "ValueArray",
        is_record: false,
        fields: &[(1, Child::Msg(&VALUE))],
    };
    static METRIC: MsgSchema = MsgSchema {
        name: "Metric",
        is_record: false,
        fields: &[
            (7, Child::Msg(&OPAQUE_REPEATED)),
            (8, Child::Msg(&DISTRIBUTION1)),
            (9, Child::Msg(&AGGREGATED_HISTOGRAM1)),
            (10, Child::Msg(&OPAQUE_REPEATED)),
            (12, Child::Msg(&OPAQUE_REPEATED)),
            (13, Child::Msg(&OPAQUE_REPEATED)),
            (14, Child::Msg(&OPAQUE_REPEATED)),
            (15, Child::Msg(&SKETCH)),
            (16, Child::Msg(&OPAQUE_REPEATED)),
            (17, Child::Msg(&OPAQUE_REPEATED)),
            (20, Child::Msg(&TAGS_V2_ENTRY)),
        ],
    };
    static DISTRIBUTION1: MsgSchema = MsgSchema {
        name: "Distribution1",
        is_record: false,
        fields: &[(2, Child::PackedVarint(4))],
    };
    static AGGREGATED_HISTOGRAM1: MsgSchema = MsgSchema {
        name: "AggregatedHistogram1",
        is_record: false,
        fields: &[(2, Child::PackedVarint(4))],
    };
    static SKETCH: MsgSchema = MsgSchema {
        name: "Sketch",
        is_record: false,
        fields: &[(1, Child::Msg(&AGENT_DD_SKETCH))],
    };
    static AGENT_DD_SKETCH: MsgSchema = MsgSchema {
        name: "AgentDDSketch",
        is_record: false,
        fields: &[(6, Child::PackedVarint(4)), (7, Child::PackedVarint(4))],
    };
    static TAGS_V2_ENTRY: MsgSchema = MsgSchema {
        name: "map<string, MetricTagValues> entry",
        is_record: false,
        fields: &[(2, Child::Msg(&OPAQUE_REPEATED))],
    };
}

// ============================================================================
// OTLP `Export{Logs,Trace,Metrics}ServiceRequest` (opentelemetry-proto v1)
// ============================================================================

pub(crate) mod otlp {
    use super::{Child, MsgSchema, OPAQUE_REPEATED};

    static KEY_VALUE: MsgSchema = MsgSchema {
        name: "KeyValue",
        is_record: false,
        fields: &[(2, Child::Msg(&ANY_VALUE))],
    };
    static ANY_VALUE: MsgSchema = MsgSchema {
        name: "AnyValue",
        is_record: false,
        fields: &[(5, Child::Msg(&ARRAY_VALUE)), (6, Child::Msg(&KEY_VALUE_LIST))],
    };
    static ARRAY_VALUE: MsgSchema = MsgSchema {
        name: "ArrayValue",
        is_record: false,
        fields: &[(1, Child::Msg(&ANY_VALUE))],
    };
    static KEY_VALUE_LIST: MsgSchema = MsgSchema {
        name: "KeyValueList",
        is_record: false,
        fields: &[(1, Child::Msg(&KEY_VALUE))],
    };
    static RESOURCE: MsgSchema = MsgSchema {
        name: "Resource",
        is_record: false,
        fields: &[(1, Child::Msg(&KEY_VALUE))],
    };
    static SCOPE: MsgSchema = MsgSchema {
        name: "InstrumentationScope",
        is_record: false,
        fields: &[(3, Child::Msg(&KEY_VALUE))],
    };

    // ---- logs ----
    pub(crate) static EXPORT_LOGS_REQUEST: MsgSchema = MsgSchema {
        name: "ExportLogsServiceRequest",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE_LOGS))],
    };
    static RESOURCE_LOGS: MsgSchema = MsgSchema {
        name: "ResourceLogs",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE)), (2, Child::Msg(&SCOPE_LOGS))],
    };
    static SCOPE_LOGS: MsgSchema = MsgSchema {
        name: "ScopeLogs",
        is_record: false,
        fields: &[(1, Child::Msg(&SCOPE)), (2, Child::Msg(&LOG_RECORD))],
    };
    static LOG_RECORD: MsgSchema = MsgSchema {
        name: "LogRecord",
        is_record: true,
        fields: &[(5, Child::Msg(&ANY_VALUE)), (6, Child::Msg(&KEY_VALUE))],
    };

    // ---- traces ----
    pub(crate) static EXPORT_TRACE_REQUEST: MsgSchema = MsgSchema {
        name: "ExportTraceServiceRequest",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE_SPANS))],
    };
    static RESOURCE_SPANS: MsgSchema = MsgSchema {
        name: "ResourceSpans",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE)), (2, Child::Msg(&SCOPE_SPANS))],
    };
    static SCOPE_SPANS: MsgSchema = MsgSchema {
        name: "ScopeSpans",
        is_record: false,
        fields: &[(1, Child::Msg(&SCOPE)), (2, Child::Msg(&SPAN))],
    };
    static SPAN: MsgSchema = MsgSchema {
        name: "Span",
        is_record: true,
        fields: &[
            (9, Child::Msg(&KEY_VALUE)),
            (11, Child::Msg(&SPAN_EVENT)),
            (13, Child::Msg(&SPAN_LINK)),
            (15, Child::Msg(&OPAQUE_REPEATED)),
        ],
    };
    static SPAN_EVENT: MsgSchema = MsgSchema {
        name: "Span.Event",
        is_record: false,
        fields: &[(3, Child::Msg(&KEY_VALUE))],
    };
    static SPAN_LINK: MsgSchema = MsgSchema {
        name: "Span.Link",
        is_record: false,
        fields: &[(4, Child::Msg(&KEY_VALUE))],
    };

    // ---- metrics ----
    pub(crate) static EXPORT_METRICS_REQUEST: MsgSchema = MsgSchema {
        name: "ExportMetricsServiceRequest",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE_METRICS))],
    };
    static RESOURCE_METRICS: MsgSchema = MsgSchema {
        name: "ResourceMetrics",
        is_record: false,
        fields: &[(1, Child::Msg(&RESOURCE)), (2, Child::Msg(&SCOPE_METRICS))],
    };
    static SCOPE_METRICS: MsgSchema = MsgSchema {
        name: "ScopeMetrics",
        is_record: false,
        fields: &[(1, Child::Msg(&SCOPE)), (2, Child::Msg(&METRIC))],
    };
    static METRIC: MsgSchema = MsgSchema {
        name: "Metric",
        is_record: false,
        fields: &[
            (5, Child::Msg(&NUMBER_POINTS)),
            (7, Child::Msg(&NUMBER_POINTS)),
            (9, Child::Msg(&HISTOGRAM)),
            (10, Child::Msg(&EXP_HISTOGRAM)),
            (11, Child::Msg(&SUMMARY)),
            (12, Child::Msg(&KEY_VALUE)),
        ],
    };
    /// `Gauge` / `Sum` (`data_points = 1`).
    static NUMBER_POINTS: MsgSchema = MsgSchema {
        name: "Gauge|Sum",
        is_record: false,
        fields: &[(1, Child::Msg(&NUMBER_DATA_POINT))],
    };
    static HISTOGRAM: MsgSchema = MsgSchema {
        name: "Histogram",
        is_record: false,
        fields: &[(1, Child::Msg(&HISTOGRAM_DATA_POINT))],
    };
    static EXP_HISTOGRAM: MsgSchema = MsgSchema {
        name: "ExponentialHistogram",
        is_record: false,
        fields: &[(1, Child::Msg(&EXP_HISTOGRAM_DATA_POINT))],
    };
    static SUMMARY: MsgSchema = MsgSchema {
        name: "Summary",
        is_record: false,
        fields: &[(1, Child::Msg(&SUMMARY_DATA_POINT))],
    };
    static NUMBER_DATA_POINT: MsgSchema = MsgSchema {
        name: "NumberDataPoint",
        is_record: true,
        fields: &[(5, Child::Msg(&EXEMPLAR)), (7, Child::Msg(&KEY_VALUE))],
    };
    static HISTOGRAM_DATA_POINT: MsgSchema = MsgSchema {
        name: "HistogramDataPoint",
        is_record: true,
        fields: &[(8, Child::Msg(&EXEMPLAR)), (9, Child::Msg(&KEY_VALUE))],
    };
    static EXP_HISTOGRAM_DATA_POINT: MsgSchema = MsgSchema {
        name: "ExponentialHistogramDataPoint",
        is_record: true,
        fields: &[
            (1, Child::Msg(&KEY_VALUE)),
            (8, Child::Msg(&EXP_BUCKETS)),
            (9, Child::Msg(&EXP_BUCKETS)),
            (11, Child::Msg(&EXEMPLAR)),
        ],
    };
    static EXP_BUCKETS: MsgSchema = MsgSchema {
        name: "ExponentialHistogramDataPoint.Buckets",
        is_record: false,
        fields: &[(2, Child::PackedVarint(8))],
    };
    static SUMMARY_DATA_POINT: MsgSchema = MsgSchema {
        name: "SummaryDataPoint",
        is_record: true,
        fields: &[(7, Child::Msg(&KEY_VALUE))],
    };
    static EXEMPLAR: MsgSchema = MsgSchema {
        name: "Exemplar",
        is_record: false,
        fields: &[(7, Child::Msg(&KEY_VALUE))],
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_records: usize, max_decoded_bytes: usize) -> PrescanLimits {
        PrescanLimits {
            max_records,
            max_decoded_bytes,
            max_depth: DEFAULT_MAX_PROTO_DEPTH,
        }
    }

    #[test]
    fn mythos_prescan_rejects_truncated_and_group_wire() {
        let l = limits(10, 1 << 20);
        // Length prefix promises 5 bytes but only 1 follows.
        assert_eq!(
            prescan(&[0x0a, 0x05, 0x00], &vector::PUSH_EVENTS_REQUEST, &l),
            Err(PrescanError::Malformed("field overruns buffer"))
        );
        // Start-group wire type.
        assert_eq!(
            prescan(&[0x0b], &vector::PUSH_EVENTS_REQUEST, &l),
            Err(PrescanError::Malformed("unsupported wire type"))
        );
        // Field number 0.
        assert!(prescan(&[0x02, 0x00], &vector::PUSH_EVENTS_REQUEST, &l).is_err());
    }

    #[test]
    fn mythos_prescan_rejects_deep_nesting_without_stack_overflow() {
        // Value{array{Value{array{...}}}} nested 200 deep, built inside-out.
        let mut inner: Vec<u8> = Vec::new();
        for _ in 0..200 {
            // ValueArray { items(1) = inner }
            let mut arr = vec![0x0a];
            push_len(&mut arr, inner.len());
            arr.extend_from_slice(&inner);
            // Value { array(8) = arr }
            let mut val = vec![0x42];
            push_len(&mut val, arr.len());
            val.extend_from_slice(&arr);
            inner = val;
        }
        let mut log = vec![0x12];
        push_len(&mut log, inner.len());
        log.extend_from_slice(&inner);
        let mut wrapper = vec![0x0a];
        push_len(&mut wrapper, log.len());
        wrapper.extend_from_slice(&log);
        let mut req = vec![0x0a];
        push_len(&mut req, wrapper.len());
        req.extend_from_slice(&wrapper);
        let err = prescan(&req, &vector::PUSH_EVENTS_REQUEST, &limits(10, 1 << 30)).unwrap_err();
        assert_eq!(err, PrescanError::TooDeep { max: DEFAULT_MAX_PROTO_DEPTH });
    }

    #[test]
    fn mythos_prescan_packed_varint_charged_at_decoded_width() {
        // ExponentialHistogramDataPoint.Buckets { bucket_counts(2) = 1000 one-byte varints }
        let mut buckets = vec![0x12];
        push_len(&mut buckets, 1000);
        buckets.extend_from_slice(&[0x01; 1000]);
        let stats = prescan(
            &buckets,
            &PROBE_EXP_BUCKETS,
            &limits(10, 1 << 20),
        )
        .unwrap();
        assert!(stats.decoded_bytes >= 8 * 1000, "{stats:?}");
    }

    static PROBE_EXP_BUCKETS: MsgSchema = MsgSchema {
        name: "probe",
        is_record: false,
        fields: &[(2, Child::PackedVarint(8))],
    };

    fn push_len(out: &mut Vec<u8>, mut n: usize) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }
}
