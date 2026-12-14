// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parse_timestamp` with deterministic daylight-saving edge cases (round 3 a6-7).
//!
//! The stdlib `parse_timestamp` reads a zone-less timestamp in the runtime (or argument) zone and
//! fails when that local time is ambiguous (the DST fall-back hour happens twice) or does not
//! exist (the spring-forward gap). nanostore runs parsers in the source's device-clock zone, so a
//! failure there sent the event to ingest time. This drop-in replacement behaves exactly like the
//! stdlib function, except for those two cases in a named zone:
//!
//! - ambiguous (fold): the earlier instant, the one still on the pre-transition offset
//!   (`2026-11-01 01:30` in America/New_York is `05:30Z`, EDT);
//! - nonexistent (gap): read on the offset in effect before the gap, so the time moves forward by
//!   the gap length (`2026-03-08 02:30` in America/New_York is `07:30Z`, which is 03:30 EDT).
//!
//! Both rules are "use the offset in effect just before the transition", the same rule as
//! nanostore's own zone-less timestamp handling (`IngestTimeZone::local_to_utc_ms`).

use chrono::format::{parse, Parsed, StrftimeItems};
use chrono::{DateTime, NaiveDateTime, Offset, TimeZone as _, Utc};
use vrl::compiler::conversion::Conversion;
use vrl::compiler::prelude::*;

/// Resolve a local wall-clock time in `tz` with the fold / gap rule above. Always `Some` for a
/// valid zone (`None` only if chrono cannot represent the result).
pub fn resolve_local_in_zone(tz: &chrono_tz::Tz, ndt: &NaiveDateTime) -> Option<DateTime<Utc>> {
    use chrono::LocalResult;
    match tz.from_local_datetime(ndt) {
        LocalResult::Single(d) => Some(d.with_timezone(&Utc)),
        LocalResult::Ambiguous(a, b) => Some(a.min(b).with_timezone(&Utc)),
        LocalResult::None => {
            // The offset one day earlier is the one in effect before the gap (zone transitions
            // are never less than a day apart).
            let before = ndt.checked_sub_signed(chrono::Duration::days(1))?;
            let off = tz.offset_from_utc_datetime(&before).fix();
            let utc = ndt.checked_sub_signed(chrono::Duration::seconds(i64::from(off.local_minus_utc())))?;
            Some(Utc.from_utc_datetime(&utc))
        }
    }
}

/// When the stdlib parse failed: re-parse `s` with `format`, and when it names no offset and the
/// zone is a named one, resolve a fold or gap time with [`resolve_local_in_zone`].
fn lenient_named_zone_parse(s: &str, format: &str, tz: &chrono_tz::Tz) -> Option<DateTime<Utc>> {
    let mut parsed = Parsed::new();
    parse(&mut parsed, s, StrftimeItems::new(format)).ok()?;
    if parsed.offset().is_some() {
        return None;
    }
    let ndt = parsed.to_naive_datetime_with_offset(0).ok()?;
    use chrono::LocalResult;
    match tz.from_local_datetime(&ndt) {
        // Not a fold or gap: the stdlib failure had another cause; keep it.
        LocalResult::Single(_) => None,
        _ => resolve_local_in_zone(tz, &ndt),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DstTolerantParseTimestamp;

impl Function for DstTolerantParseTimestamp {
    fn identifier(&self) -> &'static str {
        "parse_timestamp"
    }

    fn usage(&self) -> &'static str {
        "Parses the `value` in strptime `format`. A zone-less time in a named zone that is ambiguous (DST fall-back) takes the earlier instant; one in the spring-forward gap is read on the pre-transition offset."
    }

    fn category(&self) -> &'static str {
        "Parse"
    }

    fn internal_failure_reasons(&self) -> &'static [&'static str] {
        &[
            "`value` fails to parse using the provided `format`.",
            "`value` fails to parse using the provided `timezone`.",
        ]
    }

    fn return_kind(&self) -> u16 {
        kind::TIMESTAMP
    }

    fn examples(&self) -> &'static [Example] {
        &[]
    }

    fn compile(
        &self,
        _state: &state::TypeState,
        _ctx: &mut FunctionCompileContext,
        arguments: ArgumentList,
    ) -> Compiled {
        let value = arguments.required("value");
        let format = arguments.required("format");
        let timezone = arguments.optional("timezone");
        Ok(DstTolerantParseTimestampFn { value, format, timezone }.as_expr())
    }

    fn parameters(&self) -> &'static [Parameter] {
        const PARAMETERS: &[Parameter] = &[
            Parameter::required("value", kind::BYTES | kind::TIMESTAMP, "The text of the timestamp."),
            Parameter::required("format", kind::BYTES, "The strptime format."),
            Parameter::optional("timezone", kind::BYTES, "The TZ database zone for zone-less input; overrides the runtime zone."),
        ];
        PARAMETERS
    }
}

#[derive(Debug, Clone)]
struct DstTolerantParseTimestampFn {
    value: Box<dyn Expression>,
    format: Box<dyn Expression>,
    timezone: Option<Box<dyn Expression>>,
}

impl FunctionExpression for DstTolerantParseTimestampFn {
    fn resolve(&self, ctx: &mut Context) -> Resolved {
        let value = self.value.resolve(ctx)?;
        let format = self.format.resolve(ctx)?;
        let tz = self.timezone.as_ref().map(|tz| tz.resolve(ctx)).transpose()?;
        let bytes = match value {
            Value::Bytes(v) => v,
            Value::String(s) => s.into_bytes(),
            Value::Timestamp(_) => return Ok(value),
            other => {
                return Err(format!("unable to convert {} value to timestamp", other.kind_str()).into())
            }
        };
        let format = format.try_bytes_utf8_lossy()?.into_owned();
        let timezone = match tz {
            Some(t) => {
                let name = t.try_bytes_utf8_lossy()?.into_owned();
                TimeZone::parse(&name).ok_or(format!("unable to parse timezone: {name}"))?
            }
            None => *ctx.timezone(),
        };
        match Conversion::timestamp(&format, timezone).convert::<Value>(bytes.clone()) {
            Ok(v) => Ok(v),
            Err(e) => {
                if let TimeZone::Named(named) = timezone {
                    let s = String::from_utf8_lossy(&bytes);
                    if let Some(dt) = lenient_named_zone_parse(&s, &format, &named) {
                        return Ok(Value::Timestamp(dt));
                    }
                }
                Err(e.to_string().into())
            }
        }
    }

    fn type_def(&self, _: &state::TypeState) -> TypeDef {
        TypeDef::timestamp().fallible()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn fold_takes_the_earlier_instant_and_gap_moves_forward() {
        let ny = chrono_tz::America::New_York;
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(resolve_local_in_zone(&ny, &at("2026-11-01 01:30:00")), Some(utc("2026-11-01T05:30:00Z")));
        assert_eq!(resolve_local_in_zone(&ny, &at("2026-03-08 02:30:00")), Some(utc("2026-03-08T07:30:00Z")));
        assert_eq!(resolve_local_in_zone(&ny, &at("2026-07-15 12:00:00")), Some(utc("2026-07-15T16:00:00Z")));
        // Lord Howe has a 30-minute shift: the gap rule follows the zone's own offsets.
        let lh = chrono_tz::Australia::Lord_Howe;
        assert_eq!(resolve_local_in_zone(&lh, &at("2026-10-04 02:15:00")), Some(utc("2026-10-03T15:45:00Z")));
        // A string that is not a fold or gap is not rescued.
        assert_eq!(lenient_named_zone_parse("garbage", "%Y-%m-%d %H:%M:%S", &ny), None);
        assert_eq!(lenient_named_zone_parse("2026-07-15 12:00:00", "%Y-%m-%d %H:%M:%S", &ny), None);
    }
}

