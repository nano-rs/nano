// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gear 2: Zero-Copy Arrow -> Embedded MIT DuckDB Relational Executor.
//!
//! - Opens an in-process MIT DuckDB connection with explicit `memory_limit`, `temp_directory`
//!   (NVMe disk spill), and `threads`.
//! - Streams surviving, column-pruned, `""`-normalized `crate::arrow::record_batch::RecordBatch`es
//!   directly into DuckDB via `duckdb::Appender::append_record_batch` (zero CSV/JSON serialization!).
//! - Executes `stats`, `timechart`, `eventstats` (`WINDOW`), `where`, `rename`, `eval`, `sort`,
//!   `head`, `table`, `join`, and `ASOF JOIN` (`resolve_identity` temporal IP -> host lease join).
//! - Provides `eval_filter_in_duckdb` for Gate 5's 200-predicate zero-semantic-drift cross-verification
//!   against Tier-0 `eval_json` and Gear-1 pure Rust.

use crate::arrow::array::{
    Array, ArrayRef, BooleanArray, Decimal128Array, Float32Array, Float64Array, Int16Array,
    Int32Array, Int64Array, Int8Array, LargeListArray, LargeStringArray, ListArray, StringArray,
    StringViewArray, UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use crate::arrow::datatypes::{DataType, Field, Schema};
use crate::arrow::record_batch::RecordBatch;
use crate::query::compat::{
    extract_json_values, json_get_path, json_value_to_canonical_string, CompatAdapter,
    ValueTransform,
};
use crate::query::filter_eval::{
    parse_numeric_lit, split_array_bracket_path, NumericLit,
};
use crate::query::gear1::{
    apply_post_duckdb_prevalence_tail_pub, discover_hot_select_all_cols,
    eval_segment_constant_filter, infer_hot_col_specs_for_federated,
    spawn_hot_arrow_stream_with_cancel, HotColSpec, QueryCancelContext, QueryEngine, ScanStats,
    DUCKDB_DROP_AFTER_SCAN_ROWS,
};
use crate::query::npl::{
    extract_rex_capture_names, is_ip_field, parse_and_optimize, parse_ip_cidr,
    source_type_hint_matches_names, AggFunc, AggSpec, BinOp, BinSpec, CiCompiledFilter,
    CiFilterNode, EvalAggKind, EvalExpr, ExecutionGear, JoinKind, OptimizedNplPlan, ParsedCidr,
    PipeStage, UnaryOp,
};
use crate::storage::catalog::{
    CatalogSegmentRecord, CatalogTier, NvmeLruCache, PinnedSegmentFile, SegmentFormat,
};
use crate::storage::dremel::ColumnDtype;
use crate::storage::live_store::{read_stripe_records, ColdSegmentRef};
use crate::storage::object_store::{
    parse_azure_uri, parse_gcs_uri, ObjectStore, DEFAULT_COLD_CACHE_MAX_BYTES,
};
use crate::storage::reader::SegmentReader;
use crate::types::{CmpOp, FilterExpr, OcsfRecord, OcsfVersion, RbacScope};
use anyhow::{anyhow, bail, Context, Result};
use duckdb::core::{DataChunkHandle, LogicalTypeHandle, LogicalTypeId};
use duckdb::vtab::arrow::WritableVector;
use duckdb::vtab::{
    to_duckdb_logical_type_for_field, BindInfo, InitInfo, TableFunctionInfo, VTab,
};
pub use duckdb::InterruptHandle;
use duckdb::{Appender, Connection};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Name of the zero-copy pull-based streaming Arrow table function registered ONLY on trusted
/// internal Gear-2 DuckDB connections (NEVER on [`DuckDbExecutor::open_sandboxed`]).
const STREAM_ARROW_VTAB_NAME: &str = "ocsf_stream_arrow";

/// Per-chunk variable-length payload byte budget for [`StreamArrowVTab`] (`512 KiB`).
///
/// Caps peak DuckDB `StringHeap` allocations per emitted `DataChunk` even on wide `raw_data`
/// columns (e.g., 16 KiB strings emit 32 rows/chunk instead of 2,048 rows = 32 MiB/chunk),
/// while narrow columns take an O(num_cols) fast path and still emit full `vector_size` chunks.
const STREAM_ARROW_CHUNK_MAX_BYTES: usize = 512 * 1024;

/// Mirrors DuckDB's `DConstants::MAX_VECTOR_SIZE` (`2^37`), above which `ListVector::Reserve`
/// unconditionally throws.
const DUCKDB_MAX_VECTOR_SIZE: u64 = 1u64 << 37;

/// Canonical Arrow extension type name mapped to DuckDB `UUID` by
/// [`to_duckdb_logical_type_for_field`].
const DUCKDB_UUID_EXTENSION_NAME: &str = "arrow.uuid";

/// Byte length of canonical Arrow UUID extension (`arrow.uuid` -> `FixedSizeBinary(16)`).
const DUCKDB_UUID_BYTE_WIDTH: i32 = 16;

const DUCKDB_GUARD_ERR_BUF_LEN: usize = 512;

extern "C" {
    fn nano_duckdb_safe_vector_assign_string_element_len(
        vector: *mut std::ffi::c_void,
        index: u64,
        str_: *const std::ffi::c_char,
        str_len: u64,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_list_vector_reserve(
        vector: *mut std::ffi::c_void,
        required_capacity: u64,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_list_vector_set_size(
        vector: *mut std::ffi::c_void,
        size: u64,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_vector_ensure_validity_writable(
        vector: *mut std::ffi::c_void,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_data_chunk_set_size(
        chunk: *mut std::ffi::c_void,
        size: u64,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_struct_vector_get_child(
        vector: *mut std::ffi::c_void,
        index: u64,
        out_child: *mut *mut std::ffi::c_void,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_list_vector_get_child(
        vector: *mut std::ffi::c_void,
        out_child: *mut *mut std::ffi::c_void,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;

    fn nano_duckdb_safe_array_vector_get_child(
        vector: *mut std::ffi::c_void,
        out_child: *mut *mut std::ffi::c_void,
        err_buf: *mut std::ffi::c_char,
        err_cap: usize,
    ) -> i32;
}

#[inline]
fn check_capi_guard_rc(
    op: &str,
    rc: i32,
    buf: &[std::mem::MaybeUninit<std::ffi::c_char>; DUCKDB_GUARD_ERR_BUF_LEN],
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if rc == 0 {
        return Ok(());
    }
    // SAFETY: `write_err` in `duckdb_capi_guard.cpp` NUL-terminates `buf` on every non-zero
    // return, and callers initialize `buf[0]` and `buf[len - 1]` to 0 before the FFI call.
    let msg = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    if msg.is_empty() {
        Err(format!("{op} failed (guard rc={rc})").into())
    } else {
        Err(format!("{op}: {msg}").into())
    }
}

#[inline]
fn safe_vector_assign_string_element_len(
    vector: duckdb::ffi::duckdb_vector,
    index: usize,
    bytes: &[u8],
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let rc = unsafe {
        nano_duckdb_safe_vector_assign_string_element_len(
            vector.cast(),
            index as u64,
            bytes.as_ptr().cast(),
            bytes.len() as u64,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_vector_assign_string_element_len", rc, &err_buf)
}

#[inline]
fn safe_list_vector_reserve(
    vector: duckdb::ffi::duckdb_vector,
    required_capacity: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if (required_capacity as u64) > DUCKDB_MAX_VECTOR_SIZE {
        return Err(format!(
            "duckdb_list_vector_reserve: requested capacity {required_capacity} exceeds max {DUCKDB_MAX_VECTOR_SIZE}"
        )
        .into());
    }
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let rc = unsafe {
        nano_duckdb_safe_list_vector_reserve(
            vector.cast(),
            required_capacity as u64,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_list_vector_reserve", rc, &err_buf)
}

#[inline]
fn safe_list_vector_set_size(
    vector: duckdb::ffi::duckdb_vector,
    size: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let rc = unsafe {
        nano_duckdb_safe_list_vector_set_size(
            vector.cast(),
            size as u64,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_list_vector_set_size", rc, &err_buf)
}

#[inline]
fn safe_vector_ensure_validity_writable(
    vector: duckdb::ffi::duckdb_vector,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let rc = unsafe {
        nano_duckdb_safe_vector_ensure_validity_writable(
            vector.cast(),
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_vector_ensure_validity_writable", rc, &err_buf)
}

#[inline]
fn safe_data_chunk_set_size(
    chunk: duckdb::ffi::duckdb_data_chunk,
    size: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let rc = unsafe {
        nano_duckdb_safe_data_chunk_set_size(
            chunk.cast(),
            size as u64,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_data_chunk_set_size", rc, &err_buf)
}

#[inline]
fn safe_struct_vector_get_child(
    vector: duckdb::ffi::duckdb_vector,
    index: usize,
) -> std::result::Result<duckdb::ffi::duckdb_vector, Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let mut out_child: *mut std::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe {
        nano_duckdb_safe_struct_vector_get_child(
            vector.cast(),
            index as u64,
            &mut out_child,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_struct_vector_get_child", rc, &err_buf)?;
    if out_child.is_null() {
        return Err(format!("duckdb_struct_vector_get_child({index}) returned null").into());
    }
    Ok(out_child.cast())
}

#[inline]
fn safe_list_vector_get_child(
    vector: duckdb::ffi::duckdb_vector,
) -> std::result::Result<duckdb::ffi::duckdb_vector, Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let mut out_child: *mut std::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe {
        nano_duckdb_safe_list_vector_get_child(
            vector.cast(),
            &mut out_child,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_list_vector_get_child", rc, &err_buf)?;
    if out_child.is_null() {
        return Err("duckdb_list_vector_get_child returned null".into());
    }
    Ok(out_child.cast())
}

#[inline]
fn safe_array_vector_get_child(
    vector: duckdb::ffi::duckdb_vector,
) -> std::result::Result<duckdb::ffi::duckdb_vector, Box<dyn std::error::Error>> {
    let mut err_buf =
        [std::mem::MaybeUninit::<std::ffi::c_char>::uninit(); DUCKDB_GUARD_ERR_BUF_LEN];
    err_buf[0].write(0);
    err_buf[DUCKDB_GUARD_ERR_BUF_LEN - 1].write(0);
    let mut out_child: *mut std::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe {
        nano_duckdb_safe_array_vector_get_child(
            vector.cast(),
            &mut out_child,
            err_buf.as_mut_ptr().cast(),
            DUCKDB_GUARD_ERR_BUF_LEN,
        )
    };
    check_capi_guard_rc("duckdb_array_vector_get_child", rc, &err_buf)?;
    if out_child.is_null() {
        return Err("duckdb_array_vector_get_child returned null".into());
    }
    Ok(out_child.cast())
}

#[inline]
fn safe_set_nulls_in_vector(
    nulls: Option<&crate::arrow::buffer::NullBuffer>,
    vec_ptr: duckdb::ffi::duckdb_vector,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let Some(nulls) = nulls else {
        return Ok(());
    };
    if nulls.null_count() == 0 {
        return Ok(());
    }
    safe_vector_ensure_validity_writable(vec_ptr)?;
    let validity = unsafe { duckdb::ffi::duckdb_vector_get_validity(vec_ptr) };
    if validity.is_null() {
        return Err("duckdb_vector_get_validity returned null after ensure_validity_writable".into());
    }
    for (i, is_valid) in nulls.iter().enumerate() {
        if !is_valid {
            unsafe {
                duckdb::ffi::duckdb_validity_set_row_invalid(validity, i as u64);
            }
        }
    }
    Ok(())
}

fn copy_primitive_to_vector_safe<T: crate::arrow::datatypes::ArrowPrimitiveType>(
    array: &crate::arrow::array::PrimitiveArray<T>,
    vec_ptr: duckdb::ffi::duckdb_vector,
    capacity: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if array.len() > capacity {
        return Err(format!(
            "Arrow array length {} exceeds DuckDB vector capacity {capacity}",
            array.len()
        )
        .into());
    }
    if !array.is_empty() {
        let data_ptr = unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr) };
        if data_ptr.is_null() {
            return Err("duckdb_vector_get_data returned null for primitive vector".into());
        }
        // SAFETY: `array.len() <= capacity`, `vec_ptr` has matching physical storage for `T::Native`.
        let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<T::Native>(), array.len()) };
        out.copy_from_slice(array.values());
    }
    safe_set_nulls_in_vector(array.nulls(), vec_ptr)
}

fn copy_cast_primitive_to_vector_safe<T: crate::arrow::datatypes::ArrowPrimitiveType>(
    target_type: DataType,
    array: &dyn Array,
    vec_ptr: duckdb::ffi::duckdb_vector,
    capacity: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let casted = crate::arrow::compute::cast(array, &target_type)?;
    let prim = casted
        .as_any()
        .downcast_ref::<crate::arrow::array::PrimitiveArray<T>>()
        .ok_or_else(|| format!("failed to downcast cast Arrow array to {target_type}"))?;
    copy_primitive_to_vector_safe::<T>(prim, vec_ptr, capacity)
}

fn validate_decimal_metadata<T: crate::arrow::datatypes::DecimalType>(
    width: u8,
    scale: i8,
) -> std::result::Result<u8, Box<dyn std::error::Error>> {
    if width == 0 || width > T::MAX_PRECISION {
        return Err(format!(
            "invalid Arrow decimal width {width} (max {})",
            T::MAX_PRECISION
        )
        .into());
    }
    let scale_u8 = u8::try_from(scale)
        .map_err(|_| format!("negative Arrow decimal scale is not supported: {scale}"))?;
    duckdb::types::Decimal::new(width, scale_u8, 0)
        .map_err(|err| format!("invalid Arrow decimal({width}, {scale}): {err}"))?;
    Ok(scale_u8)
}

fn decimal_array_to_vector_safe<T>(
    array: &crate::arrow::array::PrimitiveArray<T>,
    vec_ptr: duckdb::ffi::duckdb_vector,
    capacity: usize,
    width: u8,
    scale: i8,
) -> std::result::Result<(), Box<dyn std::error::Error>>
where
    T: crate::arrow::datatypes::DecimalType,
    T::Native: Into<i128>,
{
    if array.len() > capacity {
        return Err(format!(
            "Arrow decimal array length {} exceeds DuckDB vector capacity {capacity}",
            array.len()
        )
        .into());
    }
    let scale_u8 = validate_decimal_metadata::<T>(width, scale)?;
    if !array.is_empty() {
        let data_ptr = unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr) };
        if data_ptr.is_null() {
            return Err("duckdb_vector_get_data returned null for decimal vector".into());
        }
        let validated_val = |row: usize| -> std::result::Result<i128, Box<dyn std::error::Error>> {
            if array.is_null(row) {
                return Ok(0);
            }
            let v: i128 = array.value(row).into();
            duckdb::types::Decimal::new(width, scale_u8, v)
                .map_err(|err| format!("invalid Arrow decimal value at row {row}: {err}"))?;
            Ok(v)
        };
        match width {
            1..=4 => {
                let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<i16>(), array.len()) };
                for (i, slot) in out.iter_mut().enumerate() {
                    let v = validated_val(i)?;
                    *slot = i16::try_from(v)
                        .map_err(|_| format!("decimal value {v} out of i16 range"))?;
                }
            }
            5..=9 => {
                let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<i32>(), array.len()) };
                for (i, slot) in out.iter_mut().enumerate() {
                    let v = validated_val(i)?;
                    *slot = i32::try_from(v)
                        .map_err(|_| format!("decimal value {v} out of i32 range"))?;
                }
            }
            10..=18 => {
                let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<i64>(), array.len()) };
                for (i, slot) in out.iter_mut().enumerate() {
                    let v = validated_val(i)?;
                    *slot = i64::try_from(v)
                        .map_err(|_| format!("decimal value {v} out of i64 range"))?;
                }
            }
            19..=38 => {
                let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<i128>(), array.len()) };
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = validated_val(i)?;
                }
            }
            _ => return Err(format!("invalid Arrow decimal width: {width}").into()),
        }
    }
    safe_set_nulls_in_vector(array.nulls(), vec_ptr)
}

fn list_like_array_to_vector_safe<O: crate::arrow::array::OffsetSizeTrait>(
    values: &dyn Array,
    child_field: &Field,
    offsets: &[O],
    nulls: Option<&crate::arrow::buffer::NullBuffer>,
    vec_ptr: duckdb::ffi::duckdb_vector,
    capacity: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if offsets.is_empty() {
        return Err("Arrow list-like array has empty offset buffer".into());
    }
    let n = offsets.len() - 1;
    if n > capacity {
        return Err(format!(
            "Arrow list array length {n} exceeds DuckDB vector capacity {capacity}"
        )
        .into());
    }
    let (first_off, child_len) = if n == 0 {
        (0usize, 0usize)
    } else {
        let first = offsets[0].as_usize();
        let last = offsets[n].as_usize();
        if last < first || last > values.len() {
            return Err(format!(
                "Arrow list offsets [{first}..{last}] out of bounds for child length {}",
                values.len()
            )
            .into());
        }
        (first, last - first)
    };

    safe_list_vector_reserve(vec_ptr, child_len)?;
    safe_list_vector_set_size(vec_ptr, child_len)?;

    if child_len > 0 {
        let child_ptr = safe_list_vector_get_child(vec_ptr)?;
        // Slice `values` to `[first_off..first_off + child_len]` so sliced RecordBatches never
        // re-copy the entire unsliced parent list buffer on every chunk.
        let sliced_values = values.slice(first_off, child_len);
        write_arrow_array_to_duckdb_vector_safe(
            sliced_values.as_ref(),
            child_field,
            child_ptr,
            child_len,
        )?;
    }

    if n > 0 {
        let entry_ptr =
            unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr).cast::<duckdb::ffi::duckdb_list_entry>() };
        if entry_ptr.is_null() {
            return Err("duckdb_vector_get_data returned null for list entries".into());
        }
        for i in 0..n {
            let start = offsets[i].as_usize();
            let end = offsets[i + 1].as_usize();
            if start < first_off || end < start || end > first_off + child_len {
                return Err(format!(
                    "Arrow list row {i} offsets [{start}..{end}] outside [{first_off}..{}]",
                    first_off + child_len
                )
                .into());
            }
            unsafe {
                entry_ptr.add(i).write(duckdb::ffi::duckdb_list_entry {
                    offset: (start - first_off) as u64,
                    length: (end - start) as u64,
                });
            }
        }
    }

    safe_set_nulls_in_vector(nulls, vec_ptr)
}

fn write_arrow_array_to_duckdb_vector_safe(
    col: &dyn Array,
    field: &Field,
    vec_ptr: duckdb::ffi::duckdb_vector,
    capacity: usize,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::arrow::array::{
        BinaryArray, BinaryViewArray, FixedSizeBinaryArray, FixedSizeListArray, LargeBinaryArray,
        MapArray, StructArray,
    };
    use crate::arrow::datatypes::{
        Date32Type, Decimal128Type, Decimal32Type, Decimal64Type, Float32Type, Float64Type,
        Int16Type, Int32Type, Int64Type, Int8Type, IntervalMonthDayNanoType, IntervalUnit,
        Time64MicrosecondType, TimeUnit, TimestampMicrosecondType, TimestampMillisecondType,
        TimestampNanosecondType, TimestampSecondType, UInt16Type, UInt32Type, UInt64Type,
        UInt8Type,
    };

    if col.len() > capacity {
        return Err(format!(
            "Arrow column length {} exceeds DuckDB vector capacity {capacity}",
            col.len()
        )
        .into());
    }

    match col.data_type() {
        DataType::Boolean => {
            let arr = col
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or("expected BooleanArray")?;
            if !arr.is_empty() {
                let data_ptr = unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr) };
                if data_ptr.is_null() {
                    return Err("duckdb_vector_get_data returned null for Boolean vector".into());
                }
                let out = unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<bool>(), arr.len()) };
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = arr.value(i);
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::UInt8 => copy_primitive_to_vector_safe::<UInt8Type>(
            col.as_any().downcast_ref().ok_or("expected UInt8Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::UInt16 => copy_primitive_to_vector_safe::<UInt16Type>(
            col.as_any().downcast_ref().ok_or("expected UInt16Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::UInt32 => copy_primitive_to_vector_safe::<UInt32Type>(
            col.as_any().downcast_ref().ok_or("expected UInt32Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::UInt64 => copy_primitive_to_vector_safe::<UInt64Type>(
            col.as_any().downcast_ref().ok_or("expected UInt64Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Int8 => copy_primitive_to_vector_safe::<Int8Type>(
            col.as_any().downcast_ref().ok_or("expected Int8Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Int16 => copy_primitive_to_vector_safe::<Int16Type>(
            col.as_any().downcast_ref().ok_or("expected Int16Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Int32 => copy_primitive_to_vector_safe::<Int32Type>(
            col.as_any().downcast_ref().ok_or("expected Int32Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Int64 => copy_primitive_to_vector_safe::<Int64Type>(
            col.as_any().downcast_ref().ok_or("expected Int64Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Float32 => copy_primitive_to_vector_safe::<Float32Type>(
            col.as_any().downcast_ref().ok_or("expected Float32Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Float64 => copy_primitive_to_vector_safe::<Float64Type>(
            col.as_any().downcast_ref().ok_or("expected Float64Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Decimal32(width, scale) => decimal_array_to_vector_safe::<Decimal32Type>(
            col.as_any().downcast_ref().ok_or("expected Decimal32Array")?,
            vec_ptr,
            capacity,
            *width,
            *scale,
        )?,
        DataType::Decimal64(width, scale) => decimal_array_to_vector_safe::<Decimal64Type>(
            col.as_any().downcast_ref().ok_or("expected Decimal64Array")?,
            vec_ptr,
            capacity,
            *width,
            *scale,
        )?,
        DataType::Decimal128(width, scale) => decimal_array_to_vector_safe::<Decimal128Type>(
            col.as_any().downcast_ref().ok_or("expected Decimal128Array")?,
            vec_ptr,
            capacity,
            *width,
            *scale,
        )?,
        DataType::Interval(_) | DataType::Duration(_) => {
            let casted =
                crate::arrow::compute::cast(col, &DataType::Interval(IntervalUnit::MonthDayNano))?;
            let arr = casted
                .as_any()
                .downcast_ref::<crate::arrow::array::PrimitiveArray<IntervalMonthDayNanoType>>()
                .ok_or("expected IntervalMonthDayNanoArray")?;
            if !arr.is_empty() {
                let data_ptr = unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr) };
                if data_ptr.is_null() {
                    return Err("duckdb_vector_get_data returned null for Interval vector".into());
                }
                let out = unsafe {
                    std::slice::from_raw_parts_mut(
                        data_ptr.cast::<duckdb::ffi::duckdb_interval>(),
                        arr.len(),
                    )
                };
                for (slot, v) in out.iter_mut().zip(arr.values().iter()) {
                    *slot = duckdb::ffi::duckdb_interval {
                        months: v.months,
                        days: v.days,
                        micros: v.nanoseconds / 1000,
                    };
                }
            }
            safe_set_nulls_in_vector(casted.nulls(), vec_ptr)?;
        }
        DataType::Timestamp(_, Some(tz)) => {
            copy_cast_primitive_to_vector_safe::<TimestampMicrosecondType>(
                DataType::Timestamp(TimeUnit::Microsecond, Some(tz.clone())),
                col,
                vec_ptr,
                capacity,
            )?;
        }
        DataType::Timestamp(unit, None) => match unit {
            TimeUnit::Second => copy_primitive_to_vector_safe::<TimestampSecondType>(
                col.as_any().downcast_ref().ok_or("expected TimestampSecondArray")?,
                vec_ptr,
                capacity,
            )?,
            TimeUnit::Millisecond => copy_primitive_to_vector_safe::<TimestampMillisecondType>(
                col.as_any().downcast_ref().ok_or("expected TimestampMillisecondArray")?,
                vec_ptr,
                capacity,
            )?,
            TimeUnit::Microsecond => copy_primitive_to_vector_safe::<TimestampMicrosecondType>(
                col.as_any().downcast_ref().ok_or("expected TimestampMicrosecondArray")?,
                vec_ptr,
                capacity,
            )?,
            TimeUnit::Nanosecond => copy_primitive_to_vector_safe::<TimestampNanosecondType>(
                col.as_any().downcast_ref().ok_or("expected TimestampNanosecondArray")?,
                vec_ptr,
                capacity,
            )?,
        },
        DataType::Date32 => copy_primitive_to_vector_safe::<Date32Type>(
            col.as_any().downcast_ref().ok_or("expected Date32Array")?,
            vec_ptr,
            capacity,
        )?,
        DataType::Date64 => copy_cast_primitive_to_vector_safe::<Date32Type>(
            DataType::Date32,
            col,
            vec_ptr,
            capacity,
        )?,
        DataType::Time32(_) | DataType::Time64(_) => {
            copy_cast_primitive_to_vector_safe::<Time64MicrosecondType>(
                DataType::Time64(TimeUnit::Microsecond),
                col,
                vec_ptr,
                capacity,
            )?;
        }
        DataType::Utf8 => {
            let arr = col
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or("expected StringArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i).as_bytes())?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::LargeUtf8 => {
            let arr = col
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or("expected LargeStringArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i).as_bytes())?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::Utf8View => {
            let arr = col
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or("expected StringViewArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i).as_bytes())?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::Binary => {
            let arr = col
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or("expected BinaryArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i))?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::LargeBinary => {
            let arr = col
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or("expected LargeBinaryArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i))?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::BinaryView => {
            let arr = col
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or("expected BinaryViewArray")?;
            for i in 0..arr.len() {
                if !arr.is_null(i) {
                    safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i))?;
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::FixedSizeBinary(_) => {
            let arr = col
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or("expected FixedSizeBinaryArray")?;
            // Derive UUID vs BLOB directly from the Arrow Field's extension metadata (matching
            // `to_duckdb_logical_type_for_field`) instead of calling the allocating, unguarded
            // `duckdb_vector_get_column_type` C API.
            let is_uuid = field.extension_type_name() == Some(DUCKDB_UUID_EXTENSION_NAME);
            if is_uuid {
                if arr.value_length() != DUCKDB_UUID_BYTE_WIDTH {
                    return Err(format!(
                        "{DUCKDB_UUID_EXTENSION_NAME} requires FixedSizeBinary({DUCKDB_UUID_BYTE_WIDTH}), got FixedSizeBinary({})",
                        arr.value_length()
                    )
                    .into());
                }
                if !arr.is_empty() {
                    let data_ptr = unsafe { duckdb::ffi::duckdb_vector_get_data(vec_ptr) };
                    if data_ptr.is_null() {
                        return Err("duckdb_vector_get_data returned null for UUID vector".into());
                    }
                    let out =
                        unsafe { std::slice::from_raw_parts_mut(data_ptr.cast::<i128>(), arr.len()) };
                    for (i, slot) in out.iter_mut().enumerate() {
                        if arr.is_null(i) {
                            *slot = 0;
                        } else {
                            let bytes: [u8; DUCKDB_UUID_BYTE_WIDTH as usize] = arr
                                .value(i)
                                .try_into()
                                .map_err(|_| "UUID FixedSizeBinary element length mismatch")?;
                            // DuckDB stores UUIDs as HUGEINT with MSB flipped for signed sorting.
                            *slot = i128::from_be_bytes(bytes) ^ i128::MIN;
                        }
                    }
                }
            } else {
                for i in 0..arr.len() {
                    if !arr.is_null(i) {
                        safe_vector_assign_string_element_len(vec_ptr, i, arr.value(i))?;
                    }
                }
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::List(_) => {
            let DataType::List(child_field) = field.data_type() else {
                return Err(format!(
                    "expected List field metadata for ListArray, got {}",
                    field.data_type()
                )
                .into());
            };
            let arr = col
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or("expected ListArray")?;
            list_like_array_to_vector_safe(
                arr.values().as_ref(),
                child_field.as_ref(),
                arr.value_offsets(),
                arr.nulls(),
                vec_ptr,
                capacity,
            )?;
        }
        DataType::LargeList(_) => {
            let DataType::LargeList(child_field) = field.data_type() else {
                return Err(format!(
                    "expected LargeList field metadata for LargeListArray, got {}",
                    field.data_type()
                )
                .into());
            };
            let arr = col
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or("expected LargeListArray")?;
            list_like_array_to_vector_safe(
                arr.values().as_ref(),
                child_field.as_ref(),
                arr.value_offsets(),
                arr.nulls(),
                vec_ptr,
                capacity,
            )?;
        }
        DataType::FixedSizeList(_, _) => {
            let DataType::FixedSizeList(child_field, expected_width) = field.data_type() else {
                return Err(format!(
                    "expected FixedSizeList field metadata for FixedSizeListArray, got {}",
                    field.data_type()
                )
                .into());
            };
            let arr = col
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or("expected FixedSizeListArray")?;
            let width = usize::try_from(arr.value_length())
                .map_err(|_| format!("negative FixedSizeList width {}", arr.value_length()))?;
            if arr.value_length() != *expected_width {
                return Err(format!(
                    "FixedSizeList width {} does not match bound schema width {}",
                    arr.value_length(),
                    expected_width
                )
                .into());
            }
            let expected_child_cap = capacity
                .checked_mul(width)
                .ok_or("FixedSizeList child vector capacity overflow")?;
            let expected_values_len = arr
                .len()
                .checked_mul(width)
                .ok_or("FixedSizeList values length overflow")?;
            let values = arr.values();
            if values.len() != expected_values_len || values.len() > expected_child_cap {
                return Err(format!(
                    "FixedSizeList values length {} does not match expected {} (capacity {})",
                    values.len(),
                    expected_values_len,
                    expected_child_cap
                )
                .into());
            }
            let child_ptr = safe_array_vector_get_child(vec_ptr)?;
            write_arrow_array_to_duckdb_vector_safe(
                values.as_ref(),
                child_field.as_ref(),
                child_ptr,
                expected_child_cap,
            )?;
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::Struct(_) => {
            let DataType::Struct(expected_fields) = field.data_type() else {
                return Err(format!(
                    "expected Struct field metadata for StructArray, got {}",
                    field.data_type()
                )
                .into());
            };
            let arr = col
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or("expected StructArray")?;
            if arr.num_columns() != expected_fields.len() {
                return Err(format!(
                    "StructArray field count {} does not match bound schema field count {}",
                    arr.num_columns(),
                    expected_fields.len()
                )
                .into());
            }
            for (i, child_field) in expected_fields.iter().enumerate() {
                let child_ptr = safe_struct_vector_get_child(vec_ptr, i)?;
                write_arrow_array_to_duckdb_vector_safe(
                    arr.column(i).as_ref(),
                    child_field.as_ref(),
                    child_ptr,
                    capacity,
                )?;
            }
            safe_set_nulls_in_vector(arr.nulls(), vec_ptr)?;
        }
        DataType::Map(_, _) => {
            let DataType::Map(entries_field, _) = field.data_type() else {
                return Err(format!(
                    "expected Map field metadata for MapArray, got {}",
                    field.data_type()
                )
                .into());
            };
            let arr = col
                .as_any()
                .downcast_ref::<MapArray>()
                .ok_or("expected MapArray")?;
            list_like_array_to_vector_safe(
                arr.entries(),
                entries_field.as_ref(),
                arr.value_offsets(),
                arr.nulls(),
                vec_ptr,
                capacity,
            )?;
        }
        DataType::Dictionary(_, value_type) => {
            let casted = crate::arrow::compute::cast(col, value_type)?;
            if let DataType::Dictionary(_, field_value_type) = field.data_type() {
                let value_field =
                    Field::new(field.name(), (**field_value_type).clone(), field.is_nullable());
                write_arrow_array_to_duckdb_vector_safe(
                    casted.as_ref(),
                    &value_field,
                    vec_ptr,
                    capacity,
                )?;
            } else {
                write_arrow_array_to_duckdb_vector_safe(casted.as_ref(), field, vec_ptr, capacity)?;
            }
        }
        dt => {
            return Err(format!("Arrow data_type {dt} is not supported for DuckDB conversion").into());
        }
    }
    Ok(())
}

/// Exception-safe Arrow `RecordBatch` -> DuckDB `DataChunkHandle` writer.
///
/// Mirrors `duckdb::vtab::record_batch_to_duckdb_data_chunk` across all supported Arrow types,
/// routing every throwing DuckDB C API call (`duckdb_vector_assign_string_element_len`,
/// `duckdb_list_vector_reserve`, `duckdb_list_vector_set_size`,
/// `duckdb_vector_ensure_validity_writable`, `duckdb_data_chunk_set_size`,
/// `duckdb_struct_vector_get_child`, `duckdb_list_vector_get_child`,
/// `duckdb_array_vector_get_child`) through C++ `try/catch` FFI wrappers
/// (`csrc/duckdb_capi_guard.cpp`) so `OutOfMemoryException` / `std::bad_alloc` returns a clean
/// Rust `Err` instead of aborting the process.
fn record_batch_to_duckdb_data_chunk_safe(
    batch: &RecordBatch,
    schema: &Schema,
    chunk: &mut DataChunkHandle,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let chunk_cols = chunk.num_columns();
    if batch.num_columns() != chunk_cols || schema.fields().len() != chunk_cols {
        return Err(format!(
            "RecordBatch/schema column counts ({}/{}) do not match DuckDB DataChunk column count {chunk_cols}",
            batch.num_columns(),
            schema.fields().len()
        )
        .into());
    }
    let vector_cap = unsafe { duckdb::ffi::duckdb_vector_size() } as usize;
    if batch.num_rows() > vector_cap {
        return Err(format!(
            "RecordBatch row count {} exceeds DuckDB vector size {vector_cap}",
            batch.num_rows()
        )
        .into());
    }
    let chunk_ptr = chunk.get_ptr();
    for (i, field) in schema.fields().iter().enumerate() {
        let vec_ptr = unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(chunk_ptr, i as u64) };
        if vec_ptr.is_null() {
            return Err(format!("duckdb_data_chunk_get_vector({i}) returned null").into());
        }
        write_arrow_array_to_duckdb_vector_safe(
            batch.column(i).as_ref(),
            field.as_ref(),
            vec_ptr,
            vector_cap,
        )?;
    }
    safe_data_chunk_set_size(chunk_ptr, batch.num_rows())
}

/// Inspect variable-length byte payload size of a dictionary-encoded slice `dict[start..end]`
/// by summing the referenced dictionary entry sizes without allocating.
fn dictionary_slice_varlen_bytes(
    dict: &dyn crate::arrow::array::AnyDictionaryArray,
    start: usize,
    end: usize,
) -> usize {
    let values = dict.values().as_ref();
    let values_len = values.len();
    if values_len == 0 || start >= end {
        return 0;
    }
    // Fast-path: if the dictionary values carry zero varlen bytes (e.g. primitive values or
    // all-empty strings), skip scanning the key buffer.
    if array_slice_varlen_bytes(values, 0, values_len) == 0 {
        return 0;
    }
    fn sum_keys<T>(
        keys: &crate::arrow::array::PrimitiveArray<T>,
        values: &dyn Array,
        start: usize,
        end: usize,
    ) -> usize
    where
        T: crate::arrow::datatypes::ArrowPrimitiveType,
        T::Native: TryInto<usize>,
    {
        let values_len = values.len();
        let mut total = 0usize;
        for row in start..end {
            if keys.is_null(row) {
                continue;
            }
            if let Ok(idx) = keys.value(row).try_into() {
                if idx < values_len && !values.is_null(idx) {
                    total = total.saturating_add(array_slice_varlen_bytes(values, idx, 1));
                }
            }
        }
        total
    }
    let keys = dict.keys();
    match keys.data_type() {
        DataType::Int8 => keys
            .as_any()
            .downcast_ref::<Int8Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::Int16 => keys
            .as_any()
            .downcast_ref::<Int16Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::Int32 => keys
            .as_any()
            .downcast_ref::<Int32Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::Int64 => keys
            .as_any()
            .downcast_ref::<Int64Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::UInt8 => keys
            .as_any()
            .downcast_ref::<UInt8Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::UInt16 => keys
            .as_any()
            .downcast_ref::<UInt16Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::UInt32 => keys
            .as_any()
            .downcast_ref::<UInt32Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        DataType::UInt64 => keys
            .as_any()
            .downcast_ref::<UInt64Array>()
            .map(|k| sum_keys(k, values, start, end))
            .unwrap_or(0),
        _ => 0,
    }
}

/// Inspect variable-length byte payload size of `col[start..start + len]` using Arrow offsets
/// without allocating.
fn array_slice_varlen_bytes(col: &dyn Array, start: usize, len: usize) -> usize {
    if len == 0 || start >= col.len() {
        return 0;
    }
    let end = start.saturating_add(len).min(col.len());
    let actual_len = end - start;
    if actual_len == 0 {
        return 0;
    }
    match col.data_type() {
        DataType::Utf8 => col
            .as_any()
            .downcast_ref::<StringArray>()
            .map(|a| {
                let offs = a.value_offsets();
                (offs[end].max(0) as usize).saturating_sub(offs[start].max(0) as usize)
            })
            .unwrap_or(0),
        DataType::LargeUtf8 => col
            .as_any()
            .downcast_ref::<LargeStringArray>()
            .map(|a| {
                let offs = a.value_offsets();
                (offs[end].max(0) as usize).saturating_sub(offs[start].max(0) as usize)
            })
            .unwrap_or(0),
        DataType::Utf8View => col
            .as_any()
            .downcast_ref::<StringViewArray>()
            .map(|a| {
                a.views()[start..end]
                    .iter()
                    .fold(0usize, |acc, v| acc.saturating_add((*v as u32) as usize))
            })
            .unwrap_or(0),
        DataType::Binary => col
            .as_any()
            .downcast_ref::<crate::arrow::array::BinaryArray>()
            .map(|a| {
                let offs = a.value_offsets();
                (offs[end].max(0) as usize).saturating_sub(offs[start].max(0) as usize)
            })
            .unwrap_or(0),
        DataType::LargeBinary => col
            .as_any()
            .downcast_ref::<crate::arrow::array::LargeBinaryArray>()
            .map(|a| {
                let offs = a.value_offsets();
                (offs[end].max(0) as usize).saturating_sub(offs[start].max(0) as usize)
            })
            .unwrap_or(0),
        DataType::BinaryView => col
            .as_any()
            .downcast_ref::<crate::arrow::array::BinaryViewArray>()
            .map(|a| {
                a.views()[start..end]
                    .iter()
                    .fold(0usize, |acc, v| acc.saturating_add((*v as u32) as usize))
            })
            .unwrap_or(0),
        DataType::List(_) => col
            .as_any()
            .downcast_ref::<ListArray>()
            .map(|a| {
                let offs = a.value_offsets();
                let c_start = (offs[start].max(0) as usize).min(a.values().len());
                let c_end = (offs[end].max(0) as usize).min(a.values().len());
                let c_len = c_end.saturating_sub(c_start);
                c_len
                    .saturating_mul(16)
                    .saturating_add(array_slice_varlen_bytes(a.values().as_ref(), c_start, c_len))
            })
            .unwrap_or(0),
        DataType::LargeList(_) => col
            .as_any()
            .downcast_ref::<LargeListArray>()
            .map(|a| {
                let offs = a.value_offsets();
                let c_start = (offs[start].max(0) as usize).min(a.values().len());
                let c_end = (offs[end].max(0) as usize).min(a.values().len());
                let c_len = c_end.saturating_sub(c_start);
                c_len
                    .saturating_mul(16)
                    .saturating_add(array_slice_varlen_bytes(a.values().as_ref(), c_start, c_len))
            })
            .unwrap_or(0),
        DataType::FixedSizeList(_, width) => col
            .as_any()
            .downcast_ref::<crate::arrow::array::FixedSizeListArray>()
            .map(|a| {
                let w = (*width).max(0) as usize;
                array_slice_varlen_bytes(
                    a.values().as_ref(),
                    start.saturating_mul(w),
                    actual_len.saturating_mul(w),
                )
            })
            .unwrap_or(0),
        DataType::Struct(_) => col
            .as_any()
            .downcast_ref::<crate::arrow::array::StructArray>()
            .map(|a| {
                a.columns().iter().fold(0usize, |acc, c| {
                    acc.saturating_add(array_slice_varlen_bytes(c.as_ref(), start, actual_len))
                })
            })
            .unwrap_or(0),
        DataType::Map(_, _) => col
            .as_any()
            .downcast_ref::<crate::arrow::array::MapArray>()
            .map(|a| {
                let offs = a.value_offsets();
                let c_start = (offs[start].max(0) as usize).min(a.entries().len());
                let c_end = (offs[end].max(0) as usize).min(a.entries().len());
                let c_len = c_end.saturating_sub(c_start);
                c_len
                    .saturating_mul(16)
                    .saturating_add(array_slice_varlen_bytes(a.entries(), c_start, c_len))
            })
            .unwrap_or(0),
        DataType::Dictionary(_, _) => {
            use crate::arrow::array::AsArray;
            col.as_any_dictionary_opt()
                .map(|d| dictionary_slice_varlen_bytes(d, start, end))
                .unwrap_or(0)
        }
        _ => 0,
    }
}

/// Compute row count to emit from `rb` starting at `offset`, bounded by BOTH `max_chunk` rows
/// and `max_bytes` variable-length string/binary/list bytes (always at least 1 row when
/// `offset < rb.num_rows()`).
fn compute_stream_arrow_chunk_len(
    rb: &RecordBatch,
    offset: usize,
    max_chunk: usize,
    max_bytes: usize,
) -> usize {
    let avail = rb.num_rows().saturating_sub(offset).min(max_chunk);
    if avail <= 1 {
        return avail;
    }
    let total_bytes = rb.columns().iter().fold(0usize, |acc, col| {
        acc.saturating_add(array_slice_varlen_bytes(col.as_ref(), offset, avail))
    });
    if total_bytes <= max_bytes {
        return avail;
    }
    let mut acc_bytes = 0usize;
    let mut rows = 0usize;
    while rows < avail {
        let row_bytes = rb.columns().iter().fold(0usize, |acc, col| {
            acc.saturating_add(array_slice_varlen_bytes(col.as_ref(), offset + rows, 1))
        });
        if rows > 0 && acc_bytes.saturating_add(row_bytes) > max_bytes {
            break;
        }
        acc_bytes = acc_bytes.saturating_add(row_bytes);
        rows += 1;
    }
    rows.max(1)
}

/// One Arrow stream input for multi-stream DuckDB execution (`lhs` + `rhs_0..N`).
pub struct DuckDbStreamInput {
    pub schema: Arc<Schema>,
    pub rx: std::sync::mpsc::Receiver<std::result::Result<RecordBatch, String>>,
    /// Signaled (`*locked = true; cvar.notify_all()`) on the first `StreamArrowVTab::func()`
    /// pull so producer threads start lazily on demand (deadlock-free + bounded peak RAM).
    pub first_pull: Arc<(Mutex<bool>, Condvar)>,
}

enum StreamBatchReceiver {
    Anyhow(Receiver<Result<RecordBatch>>),
    StringErr(Receiver<std::result::Result<RecordBatch, String>>),
}

impl StreamBatchReceiver {
    fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> std::result::Result<
        std::result::Result<RecordBatch, String>,
        std::sync::mpsc::RecvTimeoutError,
    > {
        match self {
            Self::Anyhow(rx) => rx
                .recv_timeout(timeout)
                .map(|item| item.map_err(|err| err.to_string())),
            Self::StringErr(rx) => rx.recv_timeout(timeout),
        }
    }
}

struct StreamSlot {
    schema: Arc<Schema>,
    rx: Arc<Mutex<StreamBatchReceiver>>,
    cancel: Option<Arc<AtomicBool>>,
    first_pull: Option<Arc<(Mutex<bool>, Condvar)>>,
}

static STREAM_SLOTS: LazyLock<Mutex<HashMap<u128, StreamSlot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Mint a cryptographically random non-zero 128-bit stream handle from the OS CSPRNG
/// (`getrandom` via `rand::rngs::OsRng`) so active Gear-2 Arrow streams are unguessable.
fn mint_csprng_stream_token() -> u128 {
    let mut buf = [0u8; 16];
    loop {
        OsRng.fill_bytes(&mut buf);
        let token = u128::from_be_bytes(buf);
        if token != 0 {
            return token;
        }
    }
}

struct StreamRegistrationGuard {
    token: u128,
}

impl StreamRegistrationGuard {
    #[allow(dead_code)]
    fn register(schema: Arc<Schema>, rx: Receiver<Result<RecordBatch>>) -> Self {
        Self::register_with_cancel(schema, rx, None)
    }

    fn register_with_cancel(
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self::register_inner(schema, StreamBatchReceiver::Anyhow(rx), cancel, None)
    }

    fn register_stream_input(
        input: DuckDbStreamInput,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self::register_inner(
            input.schema,
            StreamBatchReceiver::StringErr(input.rx),
            cancel,
            Some(input.first_pull),
        )
    }

    fn register_inner(
        schema: Arc<Schema>,
        rx: StreamBatchReceiver,
        cancel: Option<Arc<AtomicBool>>,
        first_pull: Option<Arc<(Mutex<bool>, Condvar)>>,
    ) -> Self {
        let mut guard = STREAM_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut token = mint_csprng_stream_token();
        while guard.contains_key(&token) {
            token = mint_csprng_stream_token();
        }
        guard.insert(
            token,
            StreamSlot {
                schema,
                rx: Arc::new(Mutex::new(rx)),
                cancel,
                first_pull,
            },
        );
        Self { token }
    }

    #[inline]
    fn split_u64(&self) -> (u64, u64) {
        ((self.token >> 64) as u64, self.token as u64)
    }
}

impl Drop for StreamRegistrationGuard {
    fn drop(&mut self) {
        STREAM_SLOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.token);
    }
}

struct StreamBindData {
    schema: Arc<Schema>,
    rx: Arc<Mutex<StreamBatchReceiver>>,
    cancel: Option<Arc<AtomicBool>>,
    first_pull: Option<Arc<(Mutex<bool>, Condvar)>>,
    first_pull_notified: AtomicBool,
}

struct StreamInitData {
    current: Mutex<Option<(RecordBatch, usize)>>,
    vector_size: usize,
}

/// Zero-copy pull-based Arrow streaming `VTab` for trusted internal Gear-2 DuckDB queries
/// (`ocsf_stream_arrow(token_hi, token_lo)`).
///
/// Pulls stripe `RecordBatch`es lazily on demand from a bounded channel directly into DuckDB's
/// vectorized operators — NEVER materializing a pinned `_scan` table in `:memory:` so 100% of
/// `memory_limit` is available to hash-aggregation / `DISTINCT` / `SORT` / `ASOF JOIN` and
/// DuckDB spills cleanly to NVMe `temp_directory`!
///
/// Security:
/// - NEVER registered on [`DuckDbExecutor::open_sandboxed`] (untrusted Agent Lane SQL).
/// - Uses a 128-bit OS CSPRNG `(token_hi, token_lo)` handle consumed once at `bind()`.
struct StreamArrowVTab;

impl VTab for StreamArrowVTab {
    type BindData = StreamBindData;
    type InitData = StreamInitData;

    fn bind(bind: &BindInfo) -> std::result::Result<Self::BindData, Box<dyn std::error::Error>> {
        let val_hi = bind.get_parameter(0);
        let val_lo = bind.get_parameter(1);
        if val_hi.is_null() || val_lo.is_null() {
            return Err("ocsf_stream_arrow token parameters must not be NULL".into());
        }
        let token = ((val_hi.to_uint64() as u128) << 64) | (val_lo.to_uint64() as u128);
        let (schema, rx, cancel, first_pull) = {
            let guard = STREAM_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
            let slot = guard
                .get(&token)
                .ok_or_else(|| "ocsf_stream_arrow handle is not registered".to_string())?;
            (
                Arc::clone(&slot.schema),
                Arc::clone(&slot.rx),
                slot.cancel.as_ref().map(Arc::clone),
                slot.first_pull.as_ref().map(Arc::clone),
            )
        };
        for f in schema.fields() {
            let logical_type = to_duckdb_logical_type_for_field(f)?;
            bind.add_result_column(f.name(), logical_type);
        }
        Ok(StreamBindData {
            schema,
            rx,
            cancel,
            first_pull,
            first_pull_notified: AtomicBool::new(false),
        })
    }

    fn init(_: &InitInfo) -> std::result::Result<Self::InitData, Box<dyn std::error::Error>> {
        let vector_size = unsafe { duckdb::ffi::duckdb_vector_size() } as usize;
        if vector_size == 0 {
            return Err("DuckDB vector size must be > 0".into());
        }
        Ok(StreamInitData {
            current: Mutex::new(None),
            vector_size,
        })
    }

    fn func(
        func: &TableFunctionInfo<Self>,
        output: &mut DataChunkHandle,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let init = func.get_init_data();
        let bind = func.get_bind_data();
        if bind
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire))
        {
            return Err("query cancelled".into());
        }
        if let Some(fp) = &bind.first_pull {
            if !bind.first_pull_notified.load(Ordering::Acquire)
                && !bind.first_pull_notified.swap(true, Ordering::AcqRel)
            {
                let (lock, cvar) = &**fp;
                let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
                *started = true;
                cvar.notify_all();
            }
        }
        let mut cur_guard = init.current.lock().unwrap_or_else(|e| e.into_inner());

        loop {
            if bind
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Acquire))
            {
                return Err("query cancelled".into());
            }
            if let Some((rb, offset)) = cur_guard.as_mut() {
                let num_rows = rb.num_rows();
                if *offset < num_rows {
                    // Cap emitted rows per DataChunk by BOTH column-scaled row cap and a
                    // 512 KiB variable-length payload budget so wide `raw_data` strings never
                    // spike DuckDB's `StringHeap`, while narrow columns still emit full 2,048-row
                    // vectors in O(num_cols) time.
                    let num_cols = rb.num_columns().max(1);
                    let max_chunk = (16_384 / num_cols)
                        .min(init.vector_size)
                        .max(64.min(init.vector_size));
                    let len = compute_stream_arrow_chunk_len(
                        rb,
                        *offset,
                        max_chunk,
                        STREAM_ARROW_CHUNK_MAX_BYTES,
                    );
                    let slice = rb.slice(*offset, len);
                    *offset += len;
                    if *offset >= num_rows {
                        *cur_guard = None;
                    }
                    drop(cur_guard);
                    record_batch_to_duckdb_data_chunk_safe(&slice, bind.schema.as_ref(), output)?;
                    return Ok(());
                }
                *cur_guard = None;
            }

            // Poll with bounded 25ms timeout so `cancel` unblocks a DuckDB worker thread
            // even when `producer` is stalled on S3/cold fetches (duckdb_interrupt cannot
            // wake a thread blocked inside `extern "C" fn func` on `rx.recv()`).
            let next_batch = loop {
                if bind
                    .cancel
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Acquire))
                {
                    return Err("query cancelled".into());
                }
                let rx = bind.rx.lock().unwrap_or_else(|e| e.into_inner());
                match rx.recv_timeout(Duration::from_millis(25)) {
                    Ok(item) => break Ok(item),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Err(()),
                }
            };
            match next_batch {
                Ok(Ok(rb)) => {
                    if rb.num_rows() > 0 {
                        *cur_guard = Some((rb, 0));
                    }
                }
                Ok(Err(err)) => {
                    return Err(err.into());
                }
                Err(()) => {
                    safe_data_chunk_set_size(output.get_ptr(), 0)?;
                    return Ok(());
                }
            }
        }
    }

    fn parameters() -> Option<Vec<LogicalTypeHandle>> {
        Some(vec![
            LogicalTypeHandle::from(LogicalTypeId::UBigint),
            LogicalTypeHandle::from(LogicalTypeId::UBigint),
        ])
    }
}

/// Environment variable providing a dedicated writable scratch root for DuckDB spill and bounded
/// cold Parquet caches when `NANO_OCSF_DATA_DIR` is mounted read-only (`:ro`).
pub const DUCKDB_SCRATCH_DIR_ENV: &str = "NANO_OCSF_SCRATCH_DIR";

/// Process-boot-unique 8-hex-char spill directory nonce (`b<hex8>`, D30-8).
///
/// Kubernetes containers always run as PID 1, so stamping DuckDB scratch spill subdirectories
/// with `std::process::id()` caused crashed pods' orphaned spill directories to match the new
/// pod's PID 1 and escape orphan sweeping indefinitely. Every spill subdir created by this
/// process stamps this boot-unique nonce instead so restarted pods immediately identify and
/// reclaim all foreign-boot and legacy numeric-PID spill directories.
pub fn process_spill_boot_id() -> &'static str {
    static BOOT_ID: OnceLock<String> = OnceLock::new();
    BOOT_ID.get_or_init(|| {
        let mut bytes = [0u8; 4];
        OsRng.fill_bytes(&mut bytes);
        format!(
            "b{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3]
        )
    })
}

static SCRATCH_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

fn ensure_dir_writable(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let probe = dir.join(format!(
        ".nano_write_probe_{}_{}",
        std::process::id(),
        SCRATCH_PROBE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn sanitize_scratch_leaf(path: &Path, default_subdir: &str) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != "..")
        .unwrap_or(default_subdir)
        .to_string()
}

fn resolve_writable_dir_with_lookup<F>(
    preferred: &Path,
    default_subdir: &str,
    lookup_env: F,
) -> Result<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    match ensure_dir_writable(preferred) {
        Ok(()) => Ok(preferred.to_path_buf()),
        Err(first_err) => {
            let leaf = sanitize_scratch_leaf(preferred, default_subdir);
            if let Some(scratch_root) = lookup_env(DUCKDB_SCRATCH_DIR_ENV)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let candidate = PathBuf::from(&scratch_root).join(&leaf);
                if ensure_dir_writable(&candidate).is_ok() {
                    tracing::warn!(
                        preferred = %preferred.display(),
                        fallback = %candidate.display(),
                        error = %first_err,
                        "preferred directory is not writable; using NANO_OCSF_SCRATCH_DIR fallback"
                    );
                    return Ok(candidate);
                }
            }
            let tmp_fallback = std::env::temp_dir()
                .join(format!("nanostore-scratch-{}", std::process::id()))
                .join(&leaf);
            if ensure_dir_writable(&tmp_fallback).is_ok() {
                tracing::warn!(
                    preferred = %preferred.display(),
                    fallback = %tmp_fallback.display(),
                    error = %first_err,
                    "preferred directory is not writable; using process temp scratch fallback"
                );
                return Ok(tmp_fallback);
            }
            Err(anyhow!(
                "directory {} is not writable ({first_err}) and scratch fallback {} also failed",
                preferred.display(),
                tmp_fallback.display()
            ))
        }
    }
}

/// Resolve a writable directory for DuckDB spill / cold Parquet cache, falling back cleanly to
/// `NANO_OCSF_SCRATCH_DIR/<subdir>` or `<temp_dir>/nanostore-scratch-<pid>/<subdir>` when
/// `preferred` resides on a read-only (`:ro` / `EROFS`) mount!
pub fn resolve_writable_scratch_dir(preferred: &Path, default_subdir: &str) -> Result<PathBuf> {
    resolve_writable_dir_with_lookup(preferred, default_subdir, |k| std::env::var(k).ok())
}

fn resolve_duckdb_temp_dir_with_lookup<F>(
    requested: Option<&Path>,
    lookup_env: F,
) -> Result<Option<PathBuf>>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(dir) = requested {
        return Ok(Some(resolve_writable_dir_with_lookup(
            dir,
            "duckdb_spill",
            lookup_env,
        )?));
    }
    if let Some(scratch_root) = lookup_env(DUCKDB_SCRATCH_DIR_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let candidate = PathBuf::from(scratch_root).join("duckdb_spill");
        if ensure_dir_writable(&candidate).is_ok() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Safety cap on materialized result rows to prevent unbounded queries from OOMing Rust heap
/// (mirrors `CLAUDE.md`'s `DEFAULT_RESULT_LIMIT`).
pub const DEFAULT_RESULT_LIMIT: usize = 1_000_000;

/// Internal column name carrying per-row JSON leaf strings when a Gear-2 post-scan `where` uses `Keyword`.
pub const ALL_TEXT_LEAVES_COL: &str = "_all_text_leaves";

/// Default maximum NVMe spill size allowed in DuckDB's `temp_directory` before failing the query.
/// `2GiB` (was `10GB`): aligned 1:1 with the search node's per-query interactive scratch
/// reservation so a 32 GiB scratch budget fits many concurrent queries (kestrel P0, 2026-12-05).
/// Heavy Long-Haul keeps `12GiB` via `NANO_OCSF_BG_DUCKDB_MAX_TEMP_SIZE`.
pub const DEFAULT_DUCKDB_MAX_TEMP_DIRECTORY_SIZE: &str = "2GiB";
/// Environment variable overriding [`DuckDbConfig::max_temp_directory_size`].
pub const DUCKDB_MAX_TEMP_SIZE_ENV: &str = "NANO_OCSF_DUCKDB_MAX_TEMP_SIZE";

/// Resolve DuckDB `max_temp_directory_size` from `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE` (default `"2GiB"`).
pub fn default_max_temp_directory_size() -> String {
    std::env::var(DUCKDB_MAX_TEMP_SIZE_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DUCKDB_MAX_TEMP_DIRECTORY_SIZE.to_string())
}

/// Resource governance config for Embedded MIT DuckDB (explicit memory cap + NVMe disk spill).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DuckDbConfig {
    /// DuckDB `memory_limit` setting (e.g. `"256MB"`, `"512MB"`, `"1GB"`).
    pub memory_limit: String,
    /// Optional NVMe spill directory (`SET temp_directory = '...'`).
    pub temp_directory: Option<PathBuf>,
    /// Maximum NVMe spill size allowed in `temp_directory` (`SET max_temp_directory_size = '...'`,
    /// env `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE`, default `"2GiB"`).
    pub max_temp_directory_size: String,
    /// Worker threads for DuckDB vectorized execution.
    pub threads: usize,
    /// Disable insertion-order preservation to reduce peak RAM during high-NDV spills.
    pub preserve_insertion_order: bool,
}

impl Default for DuckDbConfig {
    fn default() -> Self {
        Self {
            memory_limit: "512MB".to_string(),
            temp_directory: None,
            max_temp_directory_size: default_max_temp_directory_size(),
            threads: 4,
            preserve_insertion_order: false,
        }
    }
}

/// Identity DHCP/auth lease record for temporal `ASOF JOIN` (`resolve_identity`).
#[derive(Debug, Clone)]
pub struct IdentityLease {
    pub ip: String,
    pub host_name: String,
    pub user_name: String,
    pub lease_start_ms: i64,
}

/// Typed column builder payload for constructing Arrow `RecordBatch`es.
/// - UTF-8 strings are strictly non-nullable (`""` for missing values — zero SQL NULL drift!).
/// - Typed numeric/bool columns preserve physical `Int64`/`UInt64`/`Float64`/`Bool` types (using
///   `Opt*` variants when rows may omit a numeric field so `MIN`/`MAX`/`ORDER BY` remain exact!).
#[derive(Debug, Clone)]
pub enum ColumnBuffer {
    /// Non-null UTF-8 strings (`""` for missing values — zero SQL NULLs!).
    Utf8(Vec<String>),
    Int64(Vec<i64>),
    UInt64(Vec<u64>),
    Float64(Vec<f64>),
    Bool(Vec<bool>),
    OptInt64(Vec<Option<i64>>),
    OptUInt64(Vec<Option<u64>>),
    OptFloat64(Vec<Option<f64>>),
    OptBool(Vec<Option<bool>>),
}

impl ColumnBuffer {
    pub fn len(&self) -> usize {
        match self {
            Self::Utf8(v) => v.len(),
            Self::Int64(v) => v.len(),
            Self::UInt64(v) => v.len(),
            Self::Float64(v) => v.len(),
            Self::Bool(v) => v.len(),
            Self::OptInt64(v) => v.len(),
            Self::OptUInt64(v) => v.len(),
            Self::OptFloat64(v) => v.len(),
            Self::OptBool(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_nullable(&self) -> bool {
        matches!(
            self,
            Self::OptInt64(_) | Self::OptUInt64(_) | Self::OptFloat64(_) | Self::OptBool(_)
        )
    }

    pub fn data_type(&self) -> DataType {
        match self {
            Self::Utf8(_) => DataType::Utf8,
            Self::Int64(_) | Self::OptInt64(_) => DataType::Int64,
            Self::UInt64(_) | Self::OptUInt64(_) => DataType::UInt64,
            Self::Float64(_) | Self::OptFloat64(_) => DataType::Float64,
            Self::Bool(_) | Self::OptBool(_) => DataType::Boolean,
        }
    }

    pub fn into_array(self) -> ArrayRef {
        match self {
            Self::Utf8(v) => Arc::new(StringArray::from(v)),
            Self::Int64(v) => Arc::new(Int64Array::from(v)),
            Self::UInt64(v) => Arc::new(UInt64Array::from(v)),
            Self::Float64(v) => Arc::new(Float64Array::from(v)),
            Self::Bool(v) => Arc::new(BooleanArray::from(v)),
            Self::OptInt64(v) => Arc::new(Int64Array::from(v)),
            Self::OptUInt64(v) => Arc::new(UInt64Array::from(v)),
            Self::OptFloat64(v) => Arc::new(Float64Array::from(v)),
            Self::OptBool(v) => Arc::new(BooleanArray::from(v)),
        }
    }
}

/// Build an Arrow `RecordBatch` from named column buffers (non-nullable `""` for `Utf8`; nullable for `Opt*`).
pub fn build_arrow_batch(columns: Vec<(String, ColumnBuffer)>) -> Result<RecordBatch> {
    if columns.is_empty() {
        bail!("cannot build RecordBatch with 0 columns");
    }
    let expected_len = columns[0].1.len();
    let mut fields = Vec::with_capacity(columns.len());
    let mut arrays = Vec::with_capacity(columns.len());
    for (name, buf) in columns {
        if buf.len() != expected_len {
            bail!(
                "column `{name}` length {} != expected {expected_len}",
                buf.len()
            );
        }
        fields.push(Field::new(name, buf.data_type(), buf.is_nullable()));
        arrays.push(buf.into_array());
    }
    let schema = Arc::new(Schema::new(fields));
    Ok(RecordBatch::try_new(schema, arrays)?)
}

/// Canonical executed-gear trace labels reported on `QueryResult.executed_gear`.
pub const EXECUTED_GEAR_HEADER_ONLY: &str = "header-only";
pub const EXECUTED_GEAR_GEAR1_RUST: &str = "gear1-rust";
pub const EXECUTED_GEAR_GEAR2_DUCKDB: &str = "gear2-duckdb";

/// Unified query execution result returned by both Gear-1 and Gear-2.
#[derive(Debug, Clone)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, Value>>,
    pub arrow_batches: Vec<RecordBatch>,
    pub gear: ExecutionGear,
    /// Concrete execution tier label: `"header-only"`, `"gear1-rust"`, or `"gear2-duckdb"`.
    pub executed_gear: String,
    pub rows_scanned: usize,
    pub elapsed_ms: f64,
    pub generated_sql: Option<String>,
    /// `true` when an internal result/scan cap (such as `DEFAULT_RESULT_LIMIT` or `result_limit`)
    /// truncated output rows (distinct from an explicit user `| head N` limit).
    pub truncated: bool,
}

/// Streaming Arrow -> DuckDB table writer that appends one stripe `RecordBatch` at a time and
/// immediately drops the Rust batch (zero `Vec<RecordBatch>` accumulation in Rust heap!).
pub struct ArrowTableStream<'conn> {
    app: Appender<'conn>,
    rows_appended: usize,
}

impl<'conn> ArrowTableStream<'conn> {
    pub fn append_batch(&mut self, batch: RecordBatch) -> Result<usize> {
        let n = batch.num_rows();
        if n == 0 {
            return Ok(0);
        }
        self.app.append_record_batch(batch)?;
        self.rows_appended += n;
        Ok(n)
    }

    pub fn rows_appended(&self) -> usize {
        self.rows_appended
    }

    pub fn finish(mut self) -> Result<usize> {
        self.app.flush()?;
        Ok(self.rows_appended)
    }
}

/// Default hard concurrency cap on simultaneous active DuckDB executions so concurrent analysts
/// never spawn dozens of uncapped `:memory:` DuckDB instances (`NANO_OCSF_MAX_CONCURRENT_DUCKDB`).
pub const DEFAULT_MAX_CONCURRENT_DUCKDB: usize = 6;
/// Environment variable overriding [`DEFAULT_MAX_CONCURRENT_DUCKDB`].
pub const MAX_CONCURRENT_DUCKDB_ENV: &str = "NANO_OCSF_MAX_CONCURRENT_DUCKDB";

/// Resolve the configured maximum concurrent DuckDB executions (`NANO_OCSF_MAX_CONCURRENT_DUCKDB`,
/// explicit or `"auto"` / unset cgroup-aware hardware sizing, clamped to `1..=64`).
pub fn max_concurrent_duckdb() -> usize {
    crate::sizing::resolved_max_concurrent_duckdb()
}

/// Hard semaphore/condvar gate bounding simultaneous active DuckDB executions across Gear-2,
/// federated Hot+Cold queries, and Agent Lane executors.
///
/// Supports both synchronous (`acquire` / `acquire_timeout_for`) and non-blocking async
/// (`acquire_async` / `acquire_timeout_for_async`, `FP-11`) waiters over the SAME unified
/// `max_concurrent` + per-tenant capacity state.
pub struct DuckDbConcurrencyGate {
    max_concurrent: usize,
    enforce_per_tenant_cap: bool,
    active: Mutex<GateState>,
    cvar: Condvar,
    peak_active: AtomicU64,
    total_waits: AtomicU64,
}

/// Slots in use, in total and per tenant (R3-a5-11), plus fair FIFO per-waiter async
/// notifications (`Opus M1`: wakes ONLY the first eligible waiter instead of a thundering herd!)
/// and active sync/async waiter tracking for work-conserving `per_tenant_cap` fairness.
#[derive(Default)]
struct GateState {
    active: usize,
    per_tenant: HashMap<String, usize>,
    /// Counts of currently waiting sync + async callers per tenant (including woken async
    /// waiters that have not yet re-acquired the mutex to call `take_slot`). Drives
    /// work-conserving `per_tenant_cap` fairness without any barging race.
    waiting_tenants: HashMap<Option<String>, usize>,
    next_waiter_id: u64,
    async_waiters: VecDeque<(u64, Option<String>, Arc<tokio::sync::Notify>)>,
}

impl GateState {
    fn tenant_held(&self, tenant: Option<&str>) -> usize {
        tenant.and_then(|t| self.per_tenant.get(t).copied()).unwrap_or(0)
    }

    fn register_waiter(&mut self, tenant: Option<&str>) {
        *self
            .waiting_tenants
            .entry(tenant.map(str::to_string))
            .or_insert(0) += 1;
    }

    fn unregister_waiter(&mut self, tenant: Option<&str>) {
        let key = tenant.map(str::to_string);
        if let Some(n) = self.waiting_tenants.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.waiting_tenants.remove(&key);
            }
        }
    }

    /// Returns `true` iff any sibling tenant (or unscoped caller) holds an active slot OR is
    /// currently waiting for a slot.
    fn has_sibling_activity(&self, tenant: &str) -> bool {
        if self.active > self.tenant_held(Some(tenant)) {
            return true;
        }
        self.waiting_tenants
            .iter()
            .any(|(wt, &count)| count > 0 && wt.as_deref() != Some(tenant))
    }
}

/// RAII execution permit issued by [`DuckDbConcurrencyGate`]; releases the slot on drop.
pub struct DuckDbExecutionPermit {
    gate: Arc<DuckDbConcurrencyGate>,
    tenant: Option<String>,
}

impl Drop for DuckDbExecutionPermit {
    fn drop(&mut self) {
        let next_async = {
            let mut st = self
                .gate
                .active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.active = st.active.saturating_sub(1);
            if let Some(t) = self.tenant.take() {
                if let Some(n) = st.per_tenant.get_mut(&t) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        st.per_tenant.remove(&t);
                    }
                }
            }
            // A sync waiter blocked on its tenant share may be the one that can go now.
            self.gate.cvar.notify_all();
            // Wake AT MOST ONE eligible FIFO async waiter (avoiding thundering herd — Opus M1).
            self.gate.pop_next_eligible_async_waiter(&mut st)
        };
        if let Some(notify) = next_async {
            notify.notify_one();
        }
    }
}

/// Cancellation/timeout-safe RAII cleanup for a synchronous waiter parked on
/// [`DuckDbConcurrencyGate`]. MUST be declared BEFORE locking `gate.active` so the mutex
/// guard drops first.
struct SyncWaiterGuard<'a> {
    gate: &'a Arc<DuckDbConcurrencyGate>,
    tenant: Option<String>,
    registered: bool,
}

impl Drop for SyncWaiterGuard<'_> {
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        let next_async = {
            let mut st = self.gate.active.lock().unwrap_or_else(|e| e.into_inner());
            st.unregister_waiter(self.tenant.as_deref());
            // Removing a sibling waiter can immediately unblock a lone tenant under
            // work-conserving `per_tenant_cap`.
            self.gate.cvar.notify_all();
            self.gate.pop_next_eligible_async_waiter(&mut st)
        };
        if let Some(notify) = next_async {
            notify.notify_one();
        }
    }
}

/// Cancellation-safe RAII cleanup for an async waiter queued on [`DuckDbConcurrencyGate`].
/// If the async future is cancelled/dropped after its queue entry was already popped & handed a
/// wakeup by a `Permit::drop`, forwards the wakeup to the next eligible waiter so no slot stalls!
struct AsyncWaiterGuard<'a> {
    gate: &'a Arc<DuckDbConcurrencyGate>,
    tenant: Option<String>,
    waiter_id: u64,
    queued: bool,
    acquired: bool,
}

impl Drop for AsyncWaiterGuard<'_> {
    fn drop(&mut self) {
        if self.acquired || !self.queued {
            return;
        }
        let next_async = {
            let mut st = self.gate.active.lock().unwrap_or_else(|e| e.into_inner());
            st.unregister_waiter(self.tenant.as_deref());
            if let Some(pos) = st
                .async_waiters
                .iter()
                .position(|(id, _, _)| *id == self.waiter_id)
            {
                st.async_waiters.remove(pos);
            }
            // Forward wakeup whether popped already OR removed while queued (removing a sibling
            // waiter can immediately unblock another waiting tenant under work-conserving cap).
            self.gate.cvar.notify_all();
            self.gate.pop_next_eligible_async_waiter(&mut st)
        };
        if let Some(notify) = next_async {
            notify.notify_one();
        }
    }
}

/// Default bounded wait timeout (ms) when acquiring a DuckDB concurrency gate slot so callers
/// never block indefinitely when all slots are saturated (`NANO_OCSF_DUCKDB_ACQUIRE_TIMEOUT_MS`).
pub const DEFAULT_DUCKDB_ACQUIRE_TIMEOUT_MS: u64 = 30_000;
/// Environment variable overriding [`DEFAULT_DUCKDB_ACQUIRE_TIMEOUT_MS`].
pub const DUCKDB_ACQUIRE_TIMEOUT_ENV: &str = "NANO_OCSF_DUCKDB_ACQUIRE_TIMEOUT_MS";

/// Resolve the configured DuckDB concurrency-gate wait timeout (default `30s`, clamped `100ms..=300s`).
pub fn default_duckdb_acquire_timeout() -> Duration {
    let ms = std::env::var(DUCKDB_ACQUIRE_TIMEOUT_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_DUCKDB_ACQUIRE_TIMEOUT_MS)
        .clamp(100, 300_000);
    Duration::from_millis(ms)
}

impl DuckDbConcurrencyGate {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            enforce_per_tenant_cap: true,
            active: Mutex::new(GateState::default()),
            cvar: Condvar::new(),
            peak_active: AtomicU64::new(0),
            total_waits: AtomicU64::new(0),
        }
    }

    /// Disable per-tenant slot subdivision on this gate (used by the reserved `Priority0`
    /// internal detection/scorer gate so scheduled rules carrying `tenant_id` can use all
    /// `max_concurrent` Priority 0 DuckDB slots instead of being halved to 1 on 2-slot nodes).
    pub fn without_per_tenant_cap(mut self) -> Self {
        self.enforce_per_tenant_cap = false;
        self
    }

    /// Pop the oldest queued async waiter whose tenant is NOT currently blocked (`Opus M1`).
    fn pop_next_eligible_async_waiter(
        &self,
        st: &mut GateState,
    ) -> Option<Arc<tokio::sync::Notify>> {
        if st.active >= self.max_concurrent {
            return None;
        }
        let pos = st
            .async_waiters
            .iter()
            .position(|(_, t, _)| !self.blocked(st, t.as_deref()))?;
        st.async_waiters.remove(pos).map(|(_, _, n)| n)
    }

    /// Chain-wake the next eligible waiter after a slot acquisition whenever `st.active < max_concurrent`.
    /// Prevents lost wakeups when releasing a sibling tenant simultaneously unlocks >= 2 burst slots
    /// under work-conserving `per_tenant_cap()`.
    fn chain_next_waiter(&self, st: &mut GateState) -> Option<Arc<tokio::sync::Notify>> {
        if st.active >= self.max_concurrent {
            return None;
        }
        let total_waiters: usize = st.waiting_tenants.values().sum();
        if total_waiters > st.async_waiters.len() {
            self.cvar.notify_all();
        }
        self.pop_next_eligible_async_waiter(st)
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub fn active_count(&self) -> usize {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).active
    }

    /// Most slots one tenant may hold while competing with sibling tenants (R3-a5-11): all but
    /// a quarter (at least one) of the gate, so one tenant's heavy queries cannot starve peers.
    ///
    /// Work-conserving: when NO sibling tenant is active or waiting, a lone tenant may burst up
    /// to `max_concurrent` (eliminating idle DuckDB slots on 2–4 slot single-tenant pods). As
    /// soon as any sibling tenant becomes active or queues as a waiter, `per_tenant_cap()`
    /// engages immediately.
    ///
    /// Returns `max_concurrent` when per-tenant subdivision is disabled (`without_per_tenant_cap`).
    pub fn per_tenant_cap(&self) -> usize {
        if !self.enforce_per_tenant_cap {
            return self.max_concurrent;
        }
        if self.max_concurrent < 2 {
            1
        } else {
            self.max_concurrent - (self.max_concurrent / 4).max(1)
        }
    }

    fn blocked(&self, st: &GateState, tenant: Option<&str>) -> bool {
        if st.active >= self.max_concurrent {
            return true;
        }
        if self.enforce_per_tenant_cap {
            if let Some(t) = tenant {
                if st.tenant_held(Some(t)) >= self.per_tenant_cap()
                    && st.has_sibling_activity(t)
                {
                    return true;
                }
            }
        }
        false
    }

    fn take_slot(self: &Arc<Self>, st: &mut GateState, tenant: Option<&str>) -> DuckDbExecutionPermit {
        st.active += 1;
        if let Some(t) = tenant {
            *st.per_tenant.entry(t.to_string()).or_insert(0) += 1;
        }
        self.peak_active.fetch_max(st.active as u64, Ordering::Relaxed);
        DuckDbExecutionPermit {
            gate: Arc::clone(self),
            tenant: tenant.map(str::to_string),
        }
    }

    /// [`Self::try_acquire`] charged to `tenant` (work-conserving: bursts when lone tenant,
    /// refused at the tenant's share whenever any sibling tenant is active or waiting).
    pub fn try_acquire_for(self: &Arc<Self>, tenant: Option<&str>) -> Option<DuckDbExecutionPermit> {
        let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if self.blocked(&st, tenant) {
            return None;
        }
        Some(self.take_slot(&mut st, tenant))
    }

    pub fn peak_active(&self) -> usize {
        self.peak_active.load(Ordering::Relaxed) as usize
    }

    pub fn total_waits(&self) -> u64 {
        self.total_waits.load(Ordering::Relaxed)
    }

    /// Non-blocking attempt to acquire a DuckDB execution slot.
    pub fn try_acquire(self: &Arc<Self>) -> Option<DuckDbExecutionPermit> {
        self.try_acquire_for(None)
    }

    /// Block on the gate's condvar until an active DuckDB execution slot is available.
    pub fn acquire(self: &Arc<Self>) -> DuckDbExecutionPermit {
        let mut sync_guard = SyncWaiterGuard {
            gate: self,
            tenant: None,
            registered: false,
        };
        let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let mut counted_wait = false;
        while self.blocked(&st, None) {
            if !counted_wait {
                self.total_waits.fetch_add(1, Ordering::Relaxed);
                counted_wait = true;
            }
            if !sync_guard.registered {
                st.register_waiter(None);
                sync_guard.registered = true;
            }
            st = self.cvar.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if sync_guard.registered {
            st.unregister_waiter(None);
            sync_guard.registered = false;
        }
        let permit = self.take_slot(&mut st, None);
        let chain = self.chain_next_waiter(&mut st);
        drop(st);
        if let Some(notify) = chain {
            notify.notify_one();
        }
        permit
    }

    /// Bounded, cancellation-aware acquisition of a DuckDB execution slot (A3.1).
    ///
    /// Waits at most `timeout` on the gate's condvar, polling `cancel` every <= 25ms when
    /// provided so cancelled or timed-out queries fail promptly instead of blocking indefinitely
    /// behind saturated DuckDB slots.
    pub fn acquire_timeout(
        self: &Arc<Self>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<DuckDbExecutionPermit> {
        self.acquire_timeout_for(None, timeout, cancel)
    }

    /// [`Self::acquire_timeout`] charged to `tenant`: work-conserving when lone tenant, and
    /// immediately enforces `per_tenant_cap()` whenever a sibling tenant is active or waiting
    /// (R3-a5-11).
    pub fn acquire_timeout_for(
        self: &Arc<Self>,
        tenant: Option<&str>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<DuckDbExecutionPermit> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("query cancelled while waiting for DuckDB execution slot");
        }
        // L3: Use checked_add so very large timeouts (e.g. Duration::MAX) never panic.
        let deadline = Instant::now().checked_add(timeout);
        // MUST be declared BEFORE locking `self.active` so `active` drops first on early return.
        let mut sync_guard = SyncWaiterGuard {
            gate: self,
            tenant: None,
            registered: false,
        };
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let mut counted_wait = false;
        while self.blocked(&active, tenant) {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("query cancelled while waiting for DuckDB execution slot");
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if remaining.is_some_and(|r| r.is_zero()) {
                bail!(
                    "timed out after {}ms waiting for DuckDB execution slot (max_concurrent={})",
                    timeout.as_millis(),
                    self.max_concurrent
                );
            }
            if !counted_wait {
                self.total_waits.fetch_add(1, Ordering::Relaxed);
                counted_wait = true;
            }
            if !sync_guard.registered {
                active.register_waiter(tenant);
                sync_guard.tenant = tenant.map(str::to_string);
                sync_guard.registered = true;
            }
            let wait_step = match (cancel.is_some(), remaining) {
                (true, Some(r)) => r.min(Duration::from_millis(25)),
                (true, None) => Duration::from_millis(25),
                (false, Some(r)) => r,
                (false, None) => Duration::from_secs(60),
            };
            let (guard, _) = self
                .cvar
                .wait_timeout(active, wait_step)
                .unwrap_or_else(|e| e.into_inner());
            active = guard;
        }
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("query cancelled while waiting for DuckDB execution slot");
        }
        if sync_guard.registered {
            active.unregister_waiter(tenant);
            sync_guard.registered = false;
        }
        let permit = self.take_slot(&mut active, tenant);
        let chain = self.chain_next_waiter(&mut active);
        drop(active);
        if let Some(notify) = chain {
            notify.notify_one();
        }
        Ok(permit)
    }

    /// Non-blocking async acquisition of a DuckDB execution slot (`FP-11`).
    ///
    /// Shares the exact same `max_concurrent` and per-tenant accounting as sync [`Self::acquire`],
    /// but parks the caller on a per-waiter FIFO [`tokio::sync::Notify`] instead of occupying a
    /// Tokio blocking thread while waiting for a DuckDB slot to become free.
    pub async fn acquire_async(self: &Arc<Self>) -> DuckDbExecutionPermit {
        self.acquire_for_async(None).await
    }

    /// Async [`Self::acquire_async`] charged to `tenant` (work-conserving `per_tenant_cap()`).
    pub async fn acquire_for_async(
        self: &Arc<Self>,
        tenant: Option<&str>,
    ) -> DuckDbExecutionPermit {
        // Fast uncontended path: zero allocations.
        {
            let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if !self.blocked(&st, tenant) {
                return self.take_slot(&mut st, tenant);
            }
        }
        let notify = Arc::new(tokio::sync::Notify::new());
        let mut guard = AsyncWaiterGuard {
            gate: self,
            tenant: tenant.map(str::to_string),
            waiter_id: 0,
            queued: false,
            acquired: false,
        };
        let mut counted_wait = false;
        loop {
            {
                let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
                if !self.blocked(&st, tenant) {
                    if guard.queued {
                        st.unregister_waiter(tenant);
                        if let Some(pos) = st
                            .async_waiters
                            .iter()
                            .position(|(id, _, _)| *id == guard.waiter_id)
                        {
                            st.async_waiters.remove(pos);
                        }
                    }
                    guard.acquired = true;
                    let permit = self.take_slot(&mut st, tenant);
                    let chain = self.chain_next_waiter(&mut st);
                    drop(st);
                    if let Some(next_notify) = chain {
                        next_notify.notify_one();
                    }
                    return permit;
                }
                if !counted_wait {
                    self.total_waits.fetch_add(1, Ordering::Relaxed);
                    counted_wait = true;
                }
                if !guard.queued {
                    st.next_waiter_id = st.next_waiter_id.wrapping_add(1).max(1);
                    guard.waiter_id = st.next_waiter_id;
                    guard.queued = true;
                    st.register_waiter(tenant);
                    st.async_waiters.push_back((
                        guard.waiter_id,
                        tenant.map(str::to_string),
                        Arc::clone(&notify),
                    ));
                } else if !st
                    .async_waiters
                    .iter()
                    .any(|(id, _, _)| *id == guard.waiter_id)
                {
                    // Re-queue at front to preserve FIFO fairness if a sync waiter took the slot first.
                    st.async_waiters.push_front((
                        guard.waiter_id,
                        tenant.map(str::to_string),
                        Arc::clone(&notify),
                    ));
                }
            }
            notify.notified().await;
        }
    }

    /// Bounded, cancellation-aware async acquisition of a DuckDB execution slot (`FP-11`).
    pub async fn acquire_timeout_async(
        self: &Arc<Self>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<DuckDbExecutionPermit> {
        self.acquire_timeout_for_async(None, timeout, cancel).await
    }

    /// Bounded, cancellation-aware async acquisition charged to `tenant` (`FP-11` + `R3-a5-11`).
    pub async fn acquire_timeout_for_async(
        self: &Arc<Self>,
        tenant: Option<&str>,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<DuckDbExecutionPermit> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("query cancelled while waiting for DuckDB execution slot");
        }
        // Fast uncontended path: zero allocations.
        {
            let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("query cancelled while waiting for DuckDB execution slot");
            }
            if !self.blocked(&st, tenant) {
                return Ok(self.take_slot(&mut st, tenant));
            }
        }
        // L3: Use checked_add so very large timeouts (e.g. Duration::MAX) never panic.
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        let notify = Arc::new(tokio::sync::Notify::new());
        let mut guard = AsyncWaiterGuard {
            gate: self,
            tenant: tenant.map(str::to_string),
            waiter_id: 0,
            queued: false,
            acquired: false,
        };
        let mut counted_wait = false;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("query cancelled while waiting for DuckDB execution slot");
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(tokio::time::Instant::now()));
            {
                let mut st = self.active.lock().unwrap_or_else(|e| e.into_inner());
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    bail!("query cancelled while waiting for DuckDB execution slot");
                }
                if !self.blocked(&st, tenant) {
                    if guard.queued {
                        st.unregister_waiter(tenant);
                        if let Some(pos) = st
                            .async_waiters
                            .iter()
                            .position(|(id, _, _)| *id == guard.waiter_id)
                        {
                            st.async_waiters.remove(pos);
                        }
                    }
                    guard.acquired = true;
                    let permit = self.take_slot(&mut st, tenant);
                    let chain = self.chain_next_waiter(&mut st);
                    drop(st);
                    if let Some(next_notify) = chain {
                        next_notify.notify_one();
                    }
                    return Ok(permit);
                }
                if remaining.is_some_and(|r| r.is_zero()) {
                    bail!(
                        "timed out after {}ms waiting for DuckDB execution slot (max_concurrent={})",
                        timeout.as_millis(),
                        self.max_concurrent
                    );
                }
                if !counted_wait {
                    self.total_waits.fetch_add(1, Ordering::Relaxed);
                    counted_wait = true;
                }
                if !guard.queued {
                    st.next_waiter_id = st.next_waiter_id.wrapping_add(1).max(1);
                    guard.waiter_id = st.next_waiter_id;
                    guard.queued = true;
                    st.register_waiter(tenant);
                    st.async_waiters.push_back((
                        guard.waiter_id,
                        tenant.map(str::to_string),
                        Arc::clone(&notify),
                    ));
                } else if !st
                    .async_waiters
                    .iter()
                    .any(|(id, _, _)| *id == guard.waiter_id)
                {
                    st.async_waiters.push_front((
                        guard.waiter_id,
                        tenant.map(str::to_string),
                        Arc::clone(&notify),
                    ));
                }
            }
            let step = match (cancel.is_some(), remaining) {
                (true, Some(r)) => r.min(Duration::from_millis(25)),
                (true, None) => Duration::from_millis(25),
                (false, Some(r)) => r,
                (false, None) => Duration::from_secs(60),
            };
            let _ = tokio::time::timeout(step, notify.notified()).await;
        }
    }
}

static GLOBAL_DUCKDB_CONCURRENCY_GATE: LazyLock<Arc<DuckDbConcurrencyGate>> =
    LazyLock::new(|| Arc::new(DuckDbConcurrencyGate::new(max_concurrent_duckdb())));

/// Return the process-wide bounded DuckDB concurrency gate (`NANO_OCSF_MAX_CONCURRENT_DUCKDB`, default `6`).
pub fn global_duckdb_concurrency_gate() -> &'static Arc<DuckDbConcurrencyGate> {
    &GLOBAL_DUCKDB_CONCURRENCY_GATE
}

static COLD_FETCH_GATE: LazyLock<Arc<DuckDbConcurrencyGate>> =
    LazyLock::new(|| Arc::new(DuckDbConcurrencyGate::new(max_concurrent_duckdb())));

/// Process-wide gate bounding federated queries that download cold Parquet objects at the same
/// time (FABLE wave 2). Sized like the DuckDB gate, it keeps in-memory downloads bounded while
/// letting a fetch stuck on the object store wait outside the DuckDB execution lane.
pub fn cold_fetch_gate() -> &'static Arc<DuckDbConcurrencyGate> {
    &COLD_FETCH_GATE
}

type FederatedInterruptSlot = Arc<Mutex<Option<(Arc<InterruptHandle>, Arc<AtomicBool>)>>>;

/// Cooperative cancellation & DuckDB `InterruptHandle` context for federated / cold-Parquet
/// Gear-2 execution paths (`execute_federated_plan_*`, `stream_cold_parquet_plan_*`).
///
/// Couples a [`QueryCancelContext`] (passed into hot Gear-1 scans and gate waits) with a
/// pruned list of active DuckDB `InterruptHandle` + pooled-dirty slots so cancelling a request
/// interrupts active cold Parquet scans AND unblocks `StreamArrowVTab::func` immediately.
#[derive(Clone, Default)]
pub struct FederatedCancel {
    ctx: QueryCancelContext,
    interrupt_slots: Arc<Mutex<Vec<FederatedInterruptSlot>>>,
}

/// RAII guard that disarms a registered DuckDB interrupt handle BEFORE the pooled executor
/// returns to its idle pool.
pub struct FederatedInterruptGuard {
    slot: FederatedInterruptSlot,
}

impl Drop for FederatedInterruptGuard {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl FederatedCancel {
    pub fn new() -> Self {
        Self {
            ctx: QueryCancelContext::new(),
            interrupt_slots: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_cancel_flag(cancel: Arc<AtomicBool>) -> Self {
        Self {
            ctx: QueryCancelContext::with_cancel_flag(cancel),
            interrupt_slots: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.ctx = self.ctx.with_timeout(timeout);
        self
    }

    #[inline]
    pub fn cancel_flag(&self) -> &Arc<AtomicBool> {
        self.ctx.cancel_flag()
    }

    #[inline]
    pub fn query_cancel_ctx(&self) -> &QueryCancelContext {
        &self.ctx
    }

    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.ctx.is_cancelled()
    }

    #[inline]
    pub fn is_aborted(&self) -> bool {
        self.ctx.is_aborted()
    }

    #[inline]
    pub fn check(&self) -> Result<()> {
        self.ctx.check()
    }

    #[inline]
    pub fn remaining_timeout(&self, default_timeout: Duration) -> Duration {
        self.ctx.remaining_timeout(default_timeout)
    }

    /// Cancel the underlying [`QueryCancelContext`] and interrupt every currently registered
    /// DuckDB `InterruptHandle` (marking its pooled lease dirty).
    pub fn cancel(&self) {
        self.ctx.cancel();
        let slots = {
            let guard = self
                .interrupt_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        for slot in slots {
            if let Some((ih, dirty)) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                dirty.store(true, Ordering::Release);
                ih.interrupt();
            }
        }
    }

    /// Register a DuckDB `InterruptHandle` + pooled dirty flag; prunes disarmed slots and
    /// immediately interrupts & errors if already cancelled/timed out.
    pub fn register_interrupt_handle(
        &self,
        ih: Arc<InterruptHandle>,
        dirty: Arc<AtomicBool>,
    ) -> Result<FederatedInterruptGuard> {
        let slot: FederatedInterruptSlot =
            Arc::new(Mutex::new(Some((Arc::clone(&ih), Arc::clone(&dirty)))));
        {
            let mut slots = self
                .interrupt_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            slots.retain(|s| s.lock().unwrap_or_else(|e| e.into_inner()).is_some());
            slots.push(Arc::clone(&slot));
        }
        let guard = FederatedInterruptGuard { slot };
        if let Err(err) = self.check() {
            dirty.store(true, Ordering::Release);
            ih.interrupt();
            drop(guard);
            return Err(err);
        }
        Ok(guard)
    }
}

/// Default hard concurrency cap on simultaneous heavy long-haul DuckDB executions
/// (`NANO_OCSF_MAX_HEAVY_DUCKDB`), isolated from the interactive search gate.
pub const DEFAULT_MAX_HEAVY_DUCKDB: usize = 2;
/// Environment variable overriding [`DEFAULT_MAX_HEAVY_DUCKDB`].
pub const MAX_HEAVY_DUCKDB_ENV: &str = "NANO_OCSF_MAX_HEAVY_DUCKDB";

/// Resolve the configured maximum concurrent heavy long-haul DuckDB executions
/// (`NANO_OCSF_MAX_HEAVY_DUCKDB`, explicit or `"auto"` / unset cgroup-aware sizing, clamped `1..=32`).
pub fn max_heavy_duckdb() -> usize {
    crate::sizing::resolved_max_heavy_duckdb()
}

static HEAVY_DUCKDB_CONCURRENCY_GATE: LazyLock<Arc<DuckDbConcurrencyGate>> =
    LazyLock::new(|| Arc::new(DuckDbConcurrencyGate::new(max_heavy_duckdb())));

/// Return the process-wide isolated heavy long-haul DuckDB concurrency gate
/// (`NANO_OCSF_MAX_HEAVY_DUCKDB`, default `2`).
pub fn heavy_duckdb_concurrency_gate() -> &'static Arc<DuckDbConcurrencyGate> {
    &HEAVY_DUCKDB_CONCURRENCY_GATE
}

/// Resource lane tag separating Interactive, HeavyLongHaul, and Cold Parquet DuckDB pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DuckDbPoolLane {
    Interactive,
    HeavyLongHaul,
    ColdParquet,
}

/// Exact isolation key for a pooled [`DuckDbExecutor`] instance.
///
/// Separates Interactive vs HeavyLongHaul [`DuckDbConfig`]s, stream-VTab vs sandboxed modes, and
/// locked-down (`allow_external_access = false`) vs internal federated Parquet connections so two
/// security or resource profiles can NEVER share a DuckDB instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DuckDbPoolKey {
    pub config: DuckDbConfig,
    pub allow_external_access: bool,
    pub register_stream_vtab: bool,
    /// Scoped directories permitted when `allow_external_access` is true for internal federated
    /// Parquet reads (canonicalized & sorted so identical allowlists share pooled connections).
    pub allowed_directories: Vec<PathBuf>,
}

/// Default idle TTL (seconds) after which pooled DuckDB connections are evicted
/// so idle `:memory:` DuckDB arenas are released promptly after bursts (`FP-7`).
pub const DEFAULT_DUCKDB_IDLE_TTL_SECS: u64 = 60;
/// Environment variable overriding [`DEFAULT_DUCKDB_IDLE_TTL_SECS`].
/// Values of `0` or unparseable strings fall back to [`DEFAULT_DUCKDB_IDLE_TTL_SECS`] (`60s`);
/// positive values are clamped to `1..=3600` seconds (`FP-7`, `Opus L4`).
pub const DUCKDB_IDLE_TTL_ENV: &str = "NANO_OCSF_DUCKDB_IDLE_TTL_SECS";

/// Default idle TTL (seconds) for DuckDB pools scaled by container memory envelope when
/// `NANO_OCSF_DUCKDB_IDLE_TTL_SECS` is unset: `15s` on `<= 2.5 GiB`, `20s` on `<= 5 GiB`,
/// `60s` on larger hosts.
pub fn auto_duckdb_idle_ttl_secs(mem_mib: u64) -> u64 {
    if mem_mib <= 2_560 {
        15
    } else if mem_mib <= 5_120 {
        20
    } else {
        DEFAULT_DUCKDB_IDLE_TTL_SECS
    }
}

/// Cap idle pooled DuckDB connection count on small (`<= 4 GiB`) containers so multiple disjoint
/// pools cannot retain grown C++ arenas simultaneously past cgroup RAM.
pub fn auto_duckdb_pool_max_idle_for_mem_mib(base: usize, mem_mib: u64, cap_4g: usize) -> usize {
    if mem_mib <= 2_560 {
        1
    } else if mem_mib <= 5_120 {
        base.min(cap_4g).max(1)
    } else {
        base.max(1)
    }
}

/// Resolve the configured DuckDB connection-pool idle TTL (`NANO_OCSF_DUCKDB_IDLE_TTL_SECS`,
/// default cgroup-scaled `15s` on `<=2.5 GiB`, `20s` on `<=5 GiB`, `60s` otherwise; `0` or
/// invalid falls back to the cgroup default; clamped `1..=3600`s).
pub fn duckdb_idle_ttl() -> Duration {
    let default_secs = auto_duckdb_idle_ttl_secs(crate::sizing::effective_container_memory_mib());
    let secs = std::env::var(DUCKDB_IDLE_TTL_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default_secs)
        .clamp(1, 3_600);
    Duration::from_secs(secs)
}

/// Snapshot of [`DuckDbConnectionPool`] reuse & discard counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DuckDbPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub returned: u64,
    pub discarded: u64,
    pub evicted_idle: u64,
    pub idle_count: usize,
}

/// Reusable, bounded, thread-safe pool of configured [`DuckDbExecutor`] connections.
///
/// - Separates Interactive vs HeavyLongHaul [`DuckDbConfig`]s and external-access modes cleanly
///   via [`DuckDbPoolKey`].
/// - Resets all user/temporary tables and views between borrows (`reset_for_pool_reuse`).
/// - Preserves `SET disabled_optimizers = 'window_self_join'` on every stream-VTab connection.
/// - Drops dirty, errored, or cancelled/interrupted connections instead of returning them.
/// - Evicts idle connections older than `idle_ttl` (`NANO_OCSF_DUCKDB_IDLE_TTL_SECS`, default `60s`,
///   `FP-7`) on acquire/return and via a lightweight background reaper on shared static pools.
pub struct DuckDbConnectionPool {
    max_idle: usize,
    idle_ttl: Duration,
    idle: Mutex<VecDeque<(DuckDbPoolKey, DuckDbExecutor, Instant)>>,
    hits: AtomicU64,
    misses: AtomicU64,
    returned: AtomicU64,
    discarded: AtomicU64,
    evicted_idle: AtomicU64,
}

/// RAII lease for a [`DuckDbExecutor`] checked out from a [`DuckDbConnectionPool`].
///
/// Automatically resets temp views/tables and returns the executor to the pool on `Drop` unless
/// [`Self::mark_dirty`] was called (or the shared interrupt flag was tripped, or reset fails).
pub struct PooledDuckDbConn<'a> {
    pool: &'a DuckDbConnectionPool,
    key: DuckDbPoolKey,
    exec: Option<DuckDbExecutor>,
    dirty: Arc<AtomicBool>,
}

impl<'a> PooledDuckDbConn<'a> {
    #[inline]
    pub fn executor(&self) -> &DuckDbExecutor {
        self.exec.as_ref().expect("PooledDuckDbConn active until Drop")
    }

    #[inline]
    pub fn executor_mut(&mut self) -> &mut DuckDbExecutor {
        self.exec.as_mut().expect("PooledDuckDbConn active until Drop")
    }

    /// Poison this lease so the underlying DuckDB connection is dropped instead of returned to the
    /// pool (MUST be called on query errors, OOM, or cancellation/interrupt!).
    #[inline]
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Clone the atomic dirty flag so cancellation callbacks (`InterruptHandle`) can poison the
    /// lease atomically from another thread before calling `interrupt()`.
    #[inline]
    pub fn dirty_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dirty)
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }
}

/// Return freed glibc C++ heap pages (allocated by embedded DuckDB outside Rust's jemalloc
/// `_rjem_` prefix) promptly back to the Linux kernel after dropping/evicting heavy DuckDB
/// executors so multi-million-row analytical queries do not leave idle arenas pinned against
/// container cgroup limits.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[inline]
pub fn trim_duckdb_allocator() {
    extern "C" {
        fn malloc_trim(pad: usize) -> core::ffi::c_int;
    }
    // SAFETY: `malloc_trim(0)` only asks glibc to madvise/release unused free pages back to the
    // OS; it does not invalidate live allocations or touch application state.
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[inline]
pub fn trim_duckdb_allocator() {}

impl Drop for PooledDuckDbConn<'_> {
    fn drop(&mut self) {
        let Some(mut exec) = self.exec.take() else {
            return;
        };
        if self.dirty.load(Ordering::Acquire) || std::thread::panicking() {
            self.pool.discarded.fetch_add(1, Ordering::Relaxed);
            drop(exec);
            trim_duckdb_allocator();
            return;
        }
        exec.set_result_limit(DEFAULT_RESULT_LIMIT);
        exec.set_result_byte_cap(configured_gear2_max_result_bytes());
        let _ = exec.take_result_bytes_capped();
        if exec.reset_for_pool_reuse().is_err() {
            self.pool.discarded.fetch_add(1, Ordering::Relaxed);
            drop(exec);
            trim_duckdb_allocator();
            return;
        }
        let evicted = {
            let mut idle = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            let mut to_drop: Vec<DuckDbExecutor> = Vec::new();
            let now = Instant::now();
            self.pool
                .drain_expired_locked(&mut idle, now, &mut to_drop);
            if self.pool.max_idle == 0 {
                self.pool.discarded.fetch_add(1, Ordering::Relaxed);
                to_drop.push(exec);
            } else {
                while idle.len() >= self.pool.max_idle {
                    if let Some((_, oldest, _)) = idle.pop_front() {
                        to_drop.push(oldest);
                    }
                }
                idle.push_back((self.key.clone(), exec, now));
                self.pool.returned.fetch_add(1, Ordering::Relaxed);
            }
            to_drop
        };
        // Drop evicted DuckDB instances outside `self.pool.idle` lock.
        let had_evicted = !evicted.is_empty();
        drop(evicted);
        if had_evicted {
            trim_duckdb_allocator();
        }
    }
}

impl DuckDbConnectionPool {
    /// Create a new bounded DuckDB connection pool holding at most `max_idle` idle executors,
    /// evicting idle entries older than [`duckdb_idle_ttl()`] (`NANO_OCSF_DUCKDB_IDLE_TTL_SECS`,
    /// default `60s`).
    pub fn new(max_idle: usize) -> Self {
        Self::with_idle_ttl(max_idle, duckdb_idle_ttl())
    }

    /// Create a new bounded DuckDB connection pool with an explicit idle eviction TTL (`FP-7`).
    pub fn with_idle_ttl(max_idle: usize, idle_ttl: Duration) -> Self {
        crate::query::spill_cleanup::sweep_configured_scratch_dir_once(None);
        Self {
            max_idle: max_idle.clamp(1, 32),
            idle_ttl: idle_ttl.max(Duration::from_millis(1)),
            idle: Mutex::new(VecDeque::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
            evicted_idle: AtomicU64::new(0),
        }
    }

    /// Configured idle-eviction TTL for this pool.
    pub fn idle_ttl(&self) -> Duration {
        self.idle_ttl
    }

    /// Remove and collect expired idle connections while `idle` lock is held.
    fn drain_expired_locked(
        &self,
        idle: &mut VecDeque<(DuckDbPoolKey, DuckDbExecutor, Instant)>,
        now: Instant,
        expired_out: &mut Vec<DuckDbExecutor>,
    ) {
        let mut evicted_count = 0u64;
        let mut i = 0;
        while i < idle.len() {
            if now.saturating_duration_since(idle[i].2) >= self.idle_ttl {
                if let Some((_, exec, _)) = idle.remove(i) {
                    expired_out.push(exec);
                    evicted_count += 1;
                }
            } else {
                i += 1;
            }
        }
        if evicted_count > 0 {
            self.evicted_idle
                .fetch_add(evicted_count, Ordering::Relaxed);
        }
    }

    /// Evict all idle connections older than `idle_ttl`, releasing their DuckDB memory arenas
    /// outside the pool mutex (`FP-7`). Returns the number of evicted connections.
    pub fn evict_expired(&self) -> usize {
        let expired = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let mut to_drop = Vec::new();
            self.drain_expired_locked(&mut idle, Instant::now(), &mut to_drop);
            to_drop
        };
        let n = expired.len();
        drop(expired);
        if n > 0 {
            trim_duckdb_allocator();
        }
        n
    }

    /// Borrow a pooled trusted stream-VTab executor (`enable_external_access = false`,
    /// `window_self_join` disabled, `ocsf_stream_arrow` registered).
    pub fn acquire_stream(&self, config: DuckDbConfig) -> Result<PooledDuckDbConn<'_>> {
        self.acquire_with_mode(config, false, true, Vec::new())
    }

    /// Borrow a pooled internal federated Parquet executor scoped strictly to `allowed_directories`
    /// (`allowed_directories = [...]`, `enable_external_access = false`, `lock_configuration = true`,
    /// `window_self_join` disabled, `ocsf_stream_arrow` registered).
    ///
    /// Security: crate-internal only; NEVER exposed to untrusted user SQL.
    pub(crate) fn acquire_federated_parquet(
        &self,
        config: DuckDbConfig,
        allowed_directories: Vec<PathBuf>,
    ) -> Result<PooledDuckDbConn<'_>> {
        self.acquire_with_mode(config, true, true, allowed_directories)
    }

    /// Borrow a pooled executor matching `(config, allow_external_access, register_stream_vtab, allowed_directories)`.
    pub(crate) fn acquire_with_mode(
        &self,
        config: DuckDbConfig,
        allow_external_access: bool,
        register_stream_vtab: bool,
        allowed_directories: Vec<PathBuf>,
    ) -> Result<PooledDuckDbConn<'_>> {
        let normalized_dirs = normalize_allowed_directories(&allowed_directories);
        // Carbon-40 P0-1: exclude `temp_directory` from the pool key so pooled connections reuse
        // across queries while each opened `DuckDbExecutor` owns its own isolated spill subdir
        // for its entire lifetime (zero sibling contention or `~TemporaryDirectoryHandle()` race!).
        let mut key_config = config.clone();
        key_config.temp_directory = None;
        let key = DuckDbPoolKey {
            config: key_config,
            allow_external_access,
            register_stream_vtab,
            allowed_directories: normalized_dirs,
        };
        let (reused, expired) = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let mut to_drop = Vec::new();
            self.drain_expired_locked(&mut idle, Instant::now(), &mut to_drop);
            let found = idle
                .iter()
                .rposition(|(k, _, _)| k == &key)
                .and_then(|idx| idle.remove(idx))
                .map(|(_, exec, _)| exec);
            (found, to_drop)
        };
        // Drop expired DuckDB connections outside `self.idle` lock.
        drop(expired);
        let exec = match reused {
            Some(exec) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                // P2-08: Always refresh the per-query byte cap on checkout from the single
                // canonical `sizing` parser so env updates and pool reuse never drift.
                exec.set_result_byte_cap(configured_gear2_max_result_bytes());
                let _ = exec.take_result_bytes_capped();
                exec
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                // Derive a unique per-executor spill subdir under the caller's configured temp
                // root so concurrent pooled DuckDB connections never share a `temp_directory`.
                let mut open_config = config;
                let mut owned_dir: Option<OwnedExecutorTempDir> = None;
                if let Some(base_dir) = open_config.temp_directory.clone() {
                    crate::query::spill_cleanup::sweep_configured_scratch_dir_once(Some(&base_dir));
                    static EXEC_SPILL_SEQ: AtomicU64 = AtomicU64::new(1);
                    let seq = EXEC_SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
                    // D30-8: stamp boot-unique nonce instead of PID (K8s pods always run as PID 1).
                    let unique = base_dir.join(format!("exec_{}_{}", process_spill_boot_id(), seq));
                    let guarded =
                        crate::query::spill_cleanup::OwnedSpillDir::wrap_existing(unique.clone())?;
                    open_config.temp_directory = Some(unique);
                    owned_dir = Some(OwnedExecutorTempDir { _dir: guarded });
                }
                let mut opened = match (register_stream_vtab, allow_external_access) {
                    (true, false) => DuckDbExecutor::open(open_config)?,
                    (true, true) => DuckDbExecutor::open_for_federated_parquet(
                        open_config,
                        &key.allowed_directories,
                    )?,
                    (false, false) => DuckDbExecutor::open_sandboxed(open_config)?,
                    (false, true) => DuckDbExecutor::open_inner(
                        open_config,
                        false,
                        &key.allowed_directories,
                    )?,
                };
                opened.owned_temp_dir = owned_dir;
                opened
            }
        };
        Ok(PooledDuckDbConn {
            pool: self,
            key,
            exec: Some(exec),
            dirty: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Current reuse/discard telemetry counters and idle connection count.
    pub fn stats(&self) -> DuckDbPoolStats {
        let idle_count = self.idle.lock().unwrap_or_else(|e| e.into_inner()).len();
        DuckDbPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            returned: self.returned.load(Ordering::Relaxed),
            discarded: self.discarded.load(Ordering::Relaxed),
            evicted_idle: self.evicted_idle.load(Ordering::Relaxed),
            idle_count,
        }
    }

    /// Drop all idle pooled connections immediately (useful in tests or shutdown).
    pub fn clear(&self) {
        let drained: Vec<_> = self
            .idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        let had_drained = !drained.is_empty();
        drop(drained);
        if had_drained {
            trim_duckdb_allocator();
        }
    }
}

static INTERACTIVE_DUCKDB_POOL: OnceLock<DuckDbConnectionPool> = OnceLock::new();
static HEAVY_DUCKDB_POOL: OnceLock<DuckDbConnectionPool> = OnceLock::new();
static COLD_PARQUET_DUCKDB_POOL: OnceLock<DuckDbConnectionPool> = OnceLock::new();
static DUCKDB_POOL_REAPER_STARTED: AtomicBool = AtomicBool::new(false);

pub(crate) type QueryEngineDuckDbPool = Mutex<VecDeque<(DuckDbExecutor, u64, Instant)>>;

static QUERY_ENGINE_DUCKDB_POOLS: OnceLock<Mutex<Vec<Weak<QueryEngineDuckDbPool>>>> =
    OnceLock::new();

/// Register a [`QueryEngine`] idle DuckDB pool with the shared background reaper so idle
/// executors are evicted and `malloc_trim(0)`'d promptly even when no subsequent Gear-2
/// queries run (Fable H2).
pub(crate) fn register_query_engine_duckdb_pool(pool: Weak<QueryEngineDuckDbPool>) {
    let reg = QUERY_ENGINE_DUCKDB_POOLS.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|w| w.strong_count() > 0);
    guard.push(pool);
    drop(guard);
    ensure_static_duckdb_pool_reaper();
}

/// Evict expired idle executors from a [`QueryEngine`] pool, dropping them outside the lock
/// and trimming glibc C++ arenas if any were freed.
pub(crate) fn evict_expired_query_engine_pool(pool_mutex: &QueryEngineDuckDbPool) -> usize {
    let idle_ttl = duckdb_idle_ttl();
    let now = Instant::now();
    let expired: Vec<DuckDbExecutor> = {
        let mut pool = pool_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let mut to_drop = Vec::new();
        let mut i = 0;
        while i < pool.len() {
            if now.saturating_duration_since(pool[i].2) >= idle_ttl {
                if let Some((old, _, _)) = pool.remove(i) {
                    to_drop.push(old);
                }
            } else {
                i += 1;
            }
        }
        to_drop
    };
    let count = expired.len();
    if count > 0 {
        drop(expired);
        trim_duckdb_allocator();
    }
    count
}

/// Spawn ONE lightweight daemon reaper thread (on first static pool use) that sweeps expired
/// idle connections out of the 3 shared pools (and any registered `QueryEngine` pools) so
/// DuckDB memory arenas are released promptly after bursts even when query traffic goes
/// completely quiet (`FP-7`).
///
/// Uses an 8 MiB stack (matching NAN-4917 for safe DuckDB C++ destructor teardown — `Opus M3`)
/// and retries startup on the next pool access if OS thread creation fails transiently (`Opus L4`).
fn ensure_static_duckdb_pool_reaper() {
    if DUCKDB_POOL_REAPER_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let sweep_interval =
        (duckdb_idle_ttl() / 2).clamp(Duration::from_secs(1), Duration::from_secs(15));
    if std::thread::Builder::new()
        .name("duckdb-pool-reaper".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || loop {
            std::thread::sleep(sweep_interval);
            if let Some(p) = INTERACTIVE_DUCKDB_POOL.get() {
                p.evict_expired();
            }
            if let Some(p) = HEAVY_DUCKDB_POOL.get() {
                p.evict_expired();
            }
            if let Some(p) = COLD_PARQUET_DUCKDB_POOL.get() {
                p.evict_expired();
            }
            if let Some(reg) = QUERY_ENGINE_DUCKDB_POOLS.get() {
                let live_pools: Vec<Arc<QueryEngineDuckDbPool>> = {
                    let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
                    let mut out = Vec::with_capacity(guard.len());
                    guard.retain(|w| match w.upgrade() {
                        Some(arc) => {
                            out.push(arc);
                            true
                        }
                        None => false,
                    });
                    out
                };
                for pool in live_pools {
                    let _ = evict_expired_query_engine_pool(&pool);
                }
            }
        })
        .is_err()
    {
        DUCKDB_POOL_REAPER_STARTED.store(false, Ordering::Release);
    }
}

/// Drop every idle DuckDB executor across all initialized static pools AND all live registered
/// `QueryEngine` pools immediately, followed by `malloc_trim(0)` on Linux glibc.
///
/// Called by `WorkloadMonitor` when memory pressure enters `Warm` or `Hot` so idle DuckDB
/// `BufferManager` block pools are returned to the OS before approaching the cgroup ceiling.
pub fn evict_all_idle_duckdb_pools() -> usize {
    let mut evicted = 0usize;
    for pool in [
        INTERACTIVE_DUCKDB_POOL.get(),
        HEAVY_DUCKDB_POOL.get(),
        COLD_PARQUET_DUCKDB_POOL.get(),
    ]
    .into_iter()
    .flatten()
    {
        let before = pool.stats().idle_count;
        if before > 0 {
            pool.clear();
            evicted = evicted.saturating_add(before);
        }
    }
    if let Some(reg) = QUERY_ENGINE_DUCKDB_POOLS.get() {
        let live_pools: Vec<Arc<QueryEngineDuckDbPool>> = {
            let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::with_capacity(guard.len());
            guard.retain(|w| match w.upgrade() {
                Some(arc) => {
                    out.push(arc);
                    true
                }
                None => false,
            });
            out
        };
        for pool_mutex in live_pools {
            let drained: Vec<DuckDbExecutor> = {
                let mut pool = pool_mutex.lock().unwrap_or_else(|e| e.into_inner());
                pool.drain(..).map(|(exec, _, _)| exec).collect()
            };
            let n = drained.len();
            if n > 0 {
                drop(drained);
                evicted = evicted.saturating_add(n);
            }
        }
    }
    if evicted > 0 {
        trim_duckdb_allocator();
    }
    evicted
}

/// Return the shared Interactive-lane [`DuckDbConnectionPool`].
pub fn interactive_duckdb_pool() -> &'static DuckDbConnectionPool {
    let pool = INTERACTIVE_DUCKDB_POOL.get_or_init(|| {
        let mem_mib = crate::sizing::effective_container_memory_mib();
        let max_idle = auto_duckdb_pool_max_idle_for_mem_mib(
            crate::query::gear1::max_pooled_duckdb_conns(),
            mem_mib,
            2,
        );
        DuckDbConnectionPool::new(max_idle)
    });
    ensure_static_duckdb_pool_reaper();
    pool
}

/// Return the shared Heavy Long-Haul [`DuckDbConnectionPool`] (isolated from Interactive configs).
pub fn heavy_duckdb_pool() -> &'static DuckDbConnectionPool {
    let pool = HEAVY_DUCKDB_POOL.get_or_init(|| {
        let mem_mib = crate::sizing::effective_container_memory_mib();
        let max_idle =
            auto_duckdb_pool_max_idle_for_mem_mib(max_heavy_duckdb().min(8), mem_mib, 1);
        DuckDbConnectionPool::new(max_idle)
    });
    ensure_static_duckdb_pool_reaper();
    pool
}

/// Return the shared internal cold Parquet [`DuckDbConnectionPool`].
pub fn cold_parquet_duckdb_pool() -> &'static DuckDbConnectionPool {
    let pool = COLD_PARQUET_DUCKDB_POOL.get_or_init(|| {
        let mem_mib = crate::sizing::effective_container_memory_mib();
        let max_idle =
            auto_duckdb_pool_max_idle_for_mem_mib(max_concurrent_duckdb().min(4), mem_mib, 1);
        DuckDbConnectionPool::new(max_idle)
    });
    ensure_static_duckdb_pool_reaper();
    pool
}

/// Return the shared [`DuckDbConnectionPool`] bound to `lane`.
pub fn duckdb_pool_for_lane(lane: DuckDbPoolLane) -> &'static DuckDbConnectionPool {
    match lane {
        DuckDbPoolLane::Interactive => interactive_duckdb_pool(),
        DuckDbPoolLane::HeavyLongHaul => heavy_duckdb_pool(),
        DuckDbPoolLane::ColdParquet => cold_parquet_duckdb_pool(),
    }
}

/// Normalize & deduplicate directories permitted in DuckDB's `allowed_directories`, including
/// both the original path and its canonicalized form (so symlinks such as macOS `/var` ->
/// `/private/var` match reliably under `enable_external_access = false`).
fn normalize_allowed_directories(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut set: BTreeSet<PathBuf> = BTreeSet::new();
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        set.insert(dir.clone());
        if let Ok(canon) = std::fs::canonicalize(dir) {
            set.insert(canon);
        }
    }
    set.into_iter().collect()
}

/// Format DuckDB `SET allowed_directories = [...];` SQL for a normalized non-empty directory list.
fn format_allowed_directories_pragma(dirs: &[PathBuf]) -> Option<String> {
    if dirs.is_empty() {
        return None;
    }
    let items: Vec<String> = dirs
        .iter()
        .map(|p| sql_string_lit(&p.to_string_lossy()))
        .collect();
    Some(format!("SET allowed_directories = [{}];\n", items.join(", ")))
}

/// Defense-in-depth extension lockdown pragmas applied unconditionally to every DuckDB connection
/// opened in this crate (A9.1).
const DUCKDB_EXTENSION_LOCKDOWN_PRAGMAS: &str = "\
SET autoinstall_known_extensions = false;\n\
SET autoload_known_extensions = false;\n\
SET allow_community_extensions = false;\n\
SET allow_unsigned_extensions = false;\n";

/// RAII cleanup handle for a per-executor DuckDB spill directory.
/// Placed AFTER `conn: Connection` on [`DuckDbExecutor`] so Rust drops DuckDB's `Connection`
/// (and `~TemporaryDirectoryHandle()`) BEFORE removing the directory and releasing its `.active`
/// advisory lock.
struct OwnedExecutorTempDir {
    _dir: crate::query::spill_cleanup::OwnedSpillDir,
}

/// Embedded MIT DuckDB relational executor backed by zero-copy streaming Arrow ingestion.
pub struct DuckDbExecutor {
    conn: Connection,
    config: DuckDbConfig,
    result_limit: usize,
    sandboxed: bool,
    config_locked: bool,
    /// Fail-closed allowlist of in-memory tables explicitly registered on this connection
    /// (prevents nPL `join`/`asof_join` from ever targeting arbitrary filesystem paths!).
    registered_tables: Mutex<HashSet<String>>,
    /// Set when the last result read stopped at the result byte budget (R2 A-4).
    result_bytes_capped: std::sync::atomic::AtomicBool,
    result_byte_cap: std::sync::atomic::AtomicUsize,
    /// Optional per-executor spill directory removed on Drop after `conn` closes (Carbon-40 P0-1).
    owned_temp_dir: Option<OwnedExecutorTempDir>,
}

/// Environment variable for the per-query Gear-2 result byte budget (R2 A-4).
pub const GEAR2_MAX_RESULT_BYTES_ENV: &str = "NANO_OCSF_GEAR2_MAX_RESULT_BYTES";
/// Most columns a cross-tenant select-all Gear-2 query may union (R2 A-5).
pub const MAX_CROSS_TENANT_SELECT_ALL_COLS: usize = 512;

/// R2 A-5: refuse a cross-tenant select-all whose unioned column set is too wide to run.
/// Shared by the engine's federated plan and the search service's Gear-2 pushdown.
pub fn check_cross_tenant_select_all_width(
    select_all_fields: bool,
    cross_tenant: bool,
    columns: usize,
) -> std::result::Result<(), String> {
    if select_all_fields && cross_tenant && columns > MAX_CROSS_TENANT_SELECT_ALL_COLS {
        return Err(format!(
            "this cross-tenant query returns all fields and spans {columns} columns (limit {MAX_CROSS_TENANT_SELECT_ALL_COLS}); add `| table <fields>`, filter to one tenant, or narrow by class"
        ));
    }
    Ok(())
}
/// Default per-query result budget: 256 MiB of Arrow result batches on >=16 GiB hosts (`0`
/// disables). Automatically scaled down on smaller containers via
/// [`auto_gear2_max_result_bytes_for_mem_mib`].
pub const DEFAULT_GEAR2_MAX_RESULT_BYTES: usize = 256 * 1024 * 1024;

/// Cgroup-scaled per-query Gear-2 result byte cap (delegates to the single canonical
/// [`crate::sizing::auto_gear2_max_result_bytes`] function, P2-08 + P2-10).
pub fn auto_gear2_max_result_bytes_for_mem_mib(mem_mib: u64) -> usize {
    crate::sizing::auto_gear2_max_result_bytes(mem_mib)
}

/// The configured per-query Gear-2 result byte budget (`NANO_OCSF_GEAR2_MAX_RESULT_BYTES`; `0`
/// disables). Delegates to the single canonical [`crate::sizing::configured_gear2_max_result_bytes`]
/// parser supporting human units (`96MB`, `128MiB`), bare byte counts, `auto`, and `0` (P2-08).
pub fn gear2_max_result_bytes() -> usize {
    configured_gear2_max_result_bytes()
}

fn configured_gear2_max_result_bytes() -> usize {
    crate::sizing::configured_gear2_max_result_bytes()
}

impl DuckDbExecutor {
    /// True (once) when the last result read stopped at the result byte budget; callers fold
    /// it into `truncated` (R2 A-4).
    /// Override the per-query result byte budget (`0` disables).
    pub fn set_result_byte_cap(&self, bytes: usize) {
        self.result_byte_cap
            .store(bytes, std::sync::atomic::Ordering::Release);
    }

    pub fn take_result_bytes_capped(&self) -> bool {
        self.result_bytes_capped
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    /// Open a configured in-process MIT DuckDB connection for trusted Gear-2 nPL execution
    /// (`memory_limit`, `temp_directory` with `NANO_OCSF_SCRATCH_DIR` `:ro` fallback, `threads`,
    /// extension lockdown, fail-closed `enable_external_access = false`, `lock_configuration = true`,
    /// and CSPRNG-protected `StreamArrowVTab`).
    pub fn open(config: DuckDbConfig) -> Result<Self> {
        Self::open_inner(config, true, &[])
    }

    /// Open a trusted Gear-2 [`DuckDbExecutor`] with its own isolated per-executor spill subdir
    /// (`eng_<boot>_<seq>`) under the resolved writable scratch root (preserving `:ro` /
    /// `NANO_OCSF_SCRATCH_DIR` fallback and isolating even when `config.temp_directory` is `None`),
    /// cleaned up automatically on drop (or on open failure) after the DuckDB `Connection` closes
    /// so concurrent pooled queries on [`crate::query::QueryEngine`] never collide on a shared
    /// `temp_directory`.
    pub(crate) fn open_with_isolated_temp_dir(mut config: DuckDbConfig) -> Result<Self> {
        let mut owned_dir: Option<OwnedExecutorTempDir> = None;
        if let Some(base_dir) = resolve_duckdb_temp_dir_with_lookup(
            config.temp_directory.as_deref(),
            |k| std::env::var(k).ok(),
        )? {
            crate::query::spill_cleanup::sweep_configured_scratch_dir_once(Some(&base_dir));
            static ENGINE_EXEC_SPILL_SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = ENGINE_EXEC_SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
            let unique = base_dir.join(format!("eng_{}_{}", process_spill_boot_id(), seq));
            // Wrap in `OwnedExecutorTempDir` (`OwnedSpillDir` with `.active` flock) BEFORE
            // `Self::open(config)?` so open failures clean up automatically and live executors
            // are protected from concurrent startup sweeps across shared scratch mounts.
            let guarded =
                crate::query::spill_cleanup::OwnedSpillDir::wrap_existing(unique.clone())?;
            owned_dir = Some(OwnedExecutorTempDir { _dir: guarded });
            config.temp_directory = Some(unique);
        }
        let mut exec = Self::open(config)?;
        exec.owned_temp_dir = owned_dir;
        Ok(exec)
    }

    /// Open a **sandboxed** in-process MIT DuckDB connection for untrusted SQL callers (such as
    /// Native Agent Lane):
    /// - OMITS `StreamArrowVTab` (`ocsf_stream_arrow`) registration completely so untrusted SQL
    ///   can NEVER access process-global Arrow stream handles.
    /// - Disables all extension autoload/autoinstall/community/unsigned loading.
    /// - Enforces `enable_external_access = false` and `lock_configuration = true` AFTER
    ///   configuring `temp_directory`.
    /// - Falls back to `NANO_OCSF_SCRATCH_DIR` (or per-PID temp scratch) if `config.temp_directory`
    ///   resides on a read-only (`:ro` / `EROFS`) mount.
    pub fn open_sandboxed(config: DuckDbConfig) -> Result<Self> {
        Self::open_inner(config, false, &[])
    }

    /// Open an internal trusted DuckDB connection used exclusively by [`execute_federated_plan_with_cache`]
    /// and [`read_cold_parquet_records`] to execute direct columnar `read_parquet(...)` scans over
    /// SHA-256-verified pinned cold Parquet files strictly inside `allowed_directories`, unioned
    /// with zero-copy `ocsf_stream_arrow(...)` hot streams.
    ///
    /// Security (A9.1):
    /// - Scopes filesystem access strictly to `allowed_directories` BEFORE locking down with
    ///   `enable_external_access = false` and `lock_configuration = true`!
    /// - Disables all extension autoload/autoinstall/community/unsigned loading.
    /// - NEVER exposed to untrusted SQL callers, and still enforces the fail-closed
    ///   `registered_tables` allowlist on every `Join`/`AsofJoin` stage!
    pub(crate) fn open_for_federated_parquet(
        config: DuckDbConfig,
        allowed_directories: &[PathBuf],
    ) -> Result<Self> {
        Self::open_inner(config, true, allowed_directories)
    }

    fn open_inner(
        mut config: DuckDbConfig,
        register_stream_vtab: bool,
        allowed_directories: &[PathBuf],
    ) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        register_nano_parity_udfs(&conn)?;
        let mut pragmas = String::new();
        pragmas.push_str(&format!(
            "SET memory_limit = {};\n",
            sql_string_lit(&config.memory_limit)
        ));
        pragmas.push_str(&format!("SET threads = {};\n", config.threads.max(1)));
        pragmas.push_str(&format!(
            "SET preserve_insertion_order = {};\n",
            if config.preserve_insertion_order {
                "true"
            } else {
                "false"
            }
        ));
        let resolved_temp_dir = resolve_duckdb_temp_dir_with_lookup(
            config.temp_directory.as_deref(),
            |k| std::env::var(k).ok(),
        )?;
        config.temp_directory = resolved_temp_dir;
        if let Some(ref dir) = config.temp_directory {
            pragmas.push_str(&format!(
                "SET temp_directory = {};\n",
                sql_string_lit(&dir.to_string_lossy())
            ));
            let max_temp = config.max_temp_directory_size.trim();
            if !max_temp.is_empty() {
                pragmas.push_str(&format!(
                    "SET max_temp_directory_size = {};\n",
                    sql_string_lit(max_temp)
                ));
            }
        }
        // A9.1: Unconditionally disable extension auto-install / auto-load / community / unsigned.
        pragmas.push_str(DUCKDB_EXTENSION_LOCKDOWN_PRAGMAS);
        if register_stream_vtab {
            // NAN-6090: DuckDB 1.5's `window_self_join` optimizer rewrites
            // `<agg> OVER (PARTITION BY ...)` into a self-join that deep-copies the
            // one-shot `ocsf_stream_arrow(...)` table function and scans it twice
            // (draining the `mpsc::Receiver` on the build side and returning 0 rows on
            // the probe side). Disabling ONLY `window_self_join` guarantees true
            // single-pass `PhysicalWindow` execution without materializing `_stream_src`.
            pragmas.push_str("SET disabled_optimizers = 'window_self_join';\n");
        }
        let normalized_dirs = normalize_allowed_directories(allowed_directories);
        if let Some(allow_pragma) = format_allowed_directories_pragma(&normalized_dirs) {
            pragmas.push_str(&allow_pragma);
        }
        // A9.1 / P0 #4: Lock down all external file/network reads in DuckDB AFTER configuring
        // `temp_directory` and (for federated Parquet only) strictly scoped `allowed_directories`.
        pragmas.push_str("SET enable_external_access = false;\n");
        conn.execute_batch(&pragmas)?;
        if register_stream_vtab {
            conn.register_table_function::<StreamArrowVTab>(STREAM_ARROW_VTAB_NAME)?;
        }
        // A9.1: Freeze configuration so no query or statement can ever weaken security settings.
        conn.execute_batch("SET lock_configuration = true;\n")?;
        Ok(Self {
            conn,
            config,
            result_limit: DEFAULT_RESULT_LIMIT,
            sandboxed: !register_stream_vtab,
            config_locked: true,
            registered_tables: Mutex::new(HashSet::new()),
            result_bytes_capped: std::sync::atomic::AtomicBool::new(false),
            result_byte_cap: std::sync::atomic::AtomicUsize::new(configured_gear2_max_result_bytes()),
            owned_temp_dir: None,
        })
    }

    /// Return a thread-safe DuckDB [`InterruptHandle`] that immediately cancels any in-flight
    /// query on this executor's connection (usable by Gear-2 and Agent Lane timeouts so runaway
    /// queries never leak wedged worker threads!).
    pub fn interrupt_handle(&self) -> Arc<duckdb::InterruptHandle> {
        self.conn.interrupt_handle()
    }

    pub fn is_sandboxed(&self) -> bool {
        self.sandboxed
    }

    /// Override the maximum number of output rows materialized into Rust heap (default `DEFAULT_RESULT_LIMIT`).
    pub fn with_result_limit(mut self, limit: usize) -> Self {
        self.result_limit = limit.max(1);
        self
    }

    pub fn set_result_limit(&mut self, limit: usize) {
        self.result_limit = limit.max(1);
    }

    pub fn result_limit(&self) -> usize {
        self.result_limit
    }

    pub fn config(&self) -> &DuckDbConfig {
        &self.config
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Create (or replace) `table_name` from `schema` and return an `ArrowTableStream` for bounded,
    /// zero-buffer stripe-by-stripe streaming directly into DuckDB!
    pub fn begin_table_stream(&self, table_name: &str, schema: &Schema) -> Result<ArrowTableStream<'_>> {
        let mut cols_ddl = Vec::with_capacity(schema.fields().len());
        for f in schema.fields() {
            let duck_ty = arrow_type_to_duckdb_sql(f.data_type())?;
            cols_ddl.push(format!("{} {}", quote_ident(f.name()), duck_ty));
        }
        let ddl = format!(
            "DROP TABLE IF EXISTS {}; CREATE TABLE {} ({});",
            quote_ident(table_name),
            quote_ident(table_name),
            cols_ddl.join(", ")
        );
        self.conn.execute_batch(&ddl)?;
        self.registered_tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(table_name.to_string());
        let app = self.conn.appender(table_name)?;
        Ok(ArrowTableStream {
            app,
            rows_appended: 0,
        })
    }

    /// Drop a temporary table on this pooled DuckDB connection to release its memory immediately.
    pub fn drop_table_if_exists(&self, table_name: &str) -> Result<()> {
        let sql = format!("DROP TABLE IF EXISTS {};", quote_ident(table_name));
        self.conn.execute_batch(&sql)?;
        self.registered_tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(table_name);
        Ok(())
    }

    /// Reset ALL non-internal views and tables (temp and main) on this connection between pool
    /// borrows and verify connection liveness. Preserves connection-level pragmas (including
    /// `disabled_optimizers = 'window_self_join'` on stream-VTab connections).
    pub fn reset_for_pool_reuse(&self) -> Result<()> {
        self.reset_tables_except(&HashSet::new())
    }

    /// Drop all non-internal views and all non-internal tables EXCEPT those named in `keep_tables`,
    /// then run a lightweight liveness probe (`SELECT 1`) to detect stale interrupt state.
    pub fn reset_tables_except(&self, keep_tables: &HashSet<String>) -> Result<()> {
        let mut drop_ddl = String::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT database_name, schema_name, view_name \
                 FROM duckdb_views() WHERE NOT internal",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let db: String = row.get(0)?;
                let schema: String = row.get(1)?;
                let name: String = row.get(2)?;
                drop_ddl.push_str(&format!(
                    "DROP VIEW IF EXISTS {}.{}.{};\n",
                    quote_ident(&db),
                    quote_ident(&schema),
                    quote_ident(&name),
                ));
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT database_name, schema_name, table_name \
                 FROM duckdb_tables() WHERE NOT internal",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let db: String = row.get(0)?;
                let schema: String = row.get(1)?;
                let name: String = row.get(2)?;
                if keep_tables.contains(&name) && db != "temp" {
                    continue;
                }
                drop_ddl.push_str(&format!(
                    "DROP TABLE IF EXISTS {}.{}.{};\n",
                    quote_ident(&db),
                    quote_ident(&schema),
                    quote_ident(&name),
                ));
            }
        }
        if !drop_ddl.is_empty() {
            self.conn.execute_batch(&drop_ddl)?;
        }
        {
            let mut reg = self
                .registered_tables
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if keep_tables.is_empty() {
                reg.clear();
            } else {
                reg.retain(|t| keep_tables.contains(t));
            }
        }
        let alive: i64 = self.conn.query_row("SELECT 1", [], |r| r.get(0))?;
        if alive != 1 {
            bail!("pooled DuckDB connection failed liveness probe");
        }
        Ok(())
    }

    /// Return `true` iff `table_name` was explicitly registered on this connection.
    pub fn is_table_registered(&self, table_name: &str) -> bool {
        self.registered_tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(table_name)
    }

    /// Create a DuckDB table matching `schema` and stream Arrow `RecordBatch`es via the native Arrow appender.
    pub fn load_arrow_batches<I>(
        &self,
        table_name: &str,
        schema: &Schema,
        batches: I,
    ) -> Result<usize>
    where
        I: IntoIterator<Item = RecordBatch>,
    {
        let mut stream = self.begin_table_stream(table_name, schema)?;
        for batch in batches {
            stream.append_batch(batch)?;
        }
        stream.finish()
    }

    /// Register an identity DHCP/auth lease table for temporal `ASOF JOIN` (`resolve_identity`).
    pub fn register_identity_leases(
        &self,
        table_name: &str,
        leases: &[IdentityLease],
    ) -> Result<usize> {
        let ips: Vec<String> = leases.iter().map(|l| l.ip.clone()).collect();
        let hosts: Vec<String> = leases.iter().map(|l| l.host_name.clone()).collect();
        let users: Vec<String> = leases.iter().map(|l| l.user_name.clone()).collect();
        let starts: Vec<i64> = leases.iter().map(|l| l.lease_start_ms).collect();
        let batch = build_arrow_batch(vec![
            ("ip".into(), ColumnBuffer::Utf8(ips)),
            ("host_name".into(), ColumnBuffer::Utf8(hosts)),
            ("user_name".into(), ColumnBuffer::Utf8(users)),
            ("lease_start_ms".into(), ColumnBuffer::Int64(starts)),
        ])?;
        let schema = batch.schema();
        self.load_arrow_batches(table_name, &schema, [batch])
    }

    /// Execute an `OptimizedNplPlan`'s post-scan stages by pulling Arrow `RecordBatch`es lazily
    /// through `ocsf_stream_arrow` (`VTab`) — ZERO `_scan` table pinned in `:memory:`, enabling
    /// true NVMe disk spill in `temp_directory` even under tight `16–32 MB` `memory_limit` caps!
    pub fn execute_plan_over_stream(
        &self,
        plan: &OptimizedNplPlan,
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        rows_scanned: usize,
        started_at: Instant,
    ) -> Result<QueryResult> {
        self.execute_plan_over_stream_with_array_leaves(
            plan,
            schema,
            rx,
            &HashSet::new(),
            rows_scanned,
            started_at,
        )
    }

    /// Execute an `OptimizedNplPlan` over a pull-based Arrow stream while tracking which input
    /// columns carry Dremel array-leaf values (multi-element values decode back to `Value::Array`).
    pub fn execute_plan_over_stream_with_array_leaves(
        &self,
        plan: &OptimizedNplPlan,
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        array_leaf_cols: &HashSet<String>,
        rows_scanned: usize,
        started_at: Instant,
    ) -> Result<QueryResult> {
        self.execute_plan_over_stream_with_array_leaves_and_cancel(
            plan,
            schema,
            rx,
            array_leaf_cols,
            rows_scanned,
            started_at,
            None,
        )
    }

    /// Like [`Self::execute_plan_over_stream_with_array_leaves`], with an optional atomic cancel
    /// flag polled inside `StreamArrowVTab::func` so blocked `rx.recv_timeout` unblocks promptly.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_plan_over_stream_with_array_leaves_and_cancel(
        &self,
        plan: &OptimizedNplPlan,
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        array_leaf_cols: &HashSet<String>,
        rows_scanned: usize,
        started_at: Instant,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        if self.sandboxed {
            bail!(
                "streaming Arrow table function `{STREAM_ARROW_VTAB_NAME}` is disabled on sandboxed DuckDbExecutor"
            );
        }
        let _reg = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, cancel);
        let (tok_hi, tok_lo) = _reg.split_u64();
        let base_rel = format!(
            "{STREAM_ARROW_VTAB_NAME}(CAST({tok_hi} AS UBIGINT), CAST({tok_lo} AS UBIGINT))"
        );
        self.execute_plan_over_relation(
            &base_rel,
            plan,
            &schema,
            array_leaf_cols,
            rows_scanned,
            started_at,
        )
    }

    /// Execute an arbitrary caller-built DuckDB SQL query over a pull-based Arrow stream via
    /// `ocsf_stream_arrow(tok_hi, tok_lo)` (ZERO pinned `:memory:` `_scan` table, instant early
    /// termination when `max_rows` is reached, and 100% of `memory_limit` + NVMe spill available
    /// to DuckDB operators).
    ///
    /// Security: fail-closed when called on [`Self::open_sandboxed`].
    pub fn query_sql_over_stream_limited<F>(
        &self,
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        build_sql: F,
        max_rows: usize,
    ) -> Result<(Vec<RecordBatch>, String)>
    where
        F: FnOnce(&str) -> Result<String>,
    {
        self.query_sql_over_stream_limited_with_cancel(schema, rx, build_sql, max_rows, None)
    }

    /// Like [`Self::query_sql_over_stream_limited`], threading `cancel` into `StreamArrowVTab` so
    /// cancellation unblocks a waiting FFI callback even when the producer is stalled on cold I/O.
    pub fn query_sql_over_stream_limited_with_cancel<F>(
        &self,
        schema: Arc<Schema>,
        rx: Receiver<Result<RecordBatch>>,
        build_sql: F,
        max_rows: usize,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Vec<RecordBatch>, String)>
    where
        F: FnOnce(&str) -> Result<String>,
    {
        if self.sandboxed {
            bail!(
                "streaming Arrow table function `{STREAM_ARROW_VTAB_NAME}` is disabled on sandboxed DuckDbExecutor"
            );
        }
        let _reg = StreamRegistrationGuard::register_with_cancel(schema, rx, cancel);
        let (tok_hi, tok_lo) = _reg.split_u64();
        let base_rel = format!(
            "{STREAM_ARROW_VTAB_NAME}(CAST({tok_hi} AS UBIGINT), CAST({tok_lo} AS UBIGINT))"
        );
        let sql = build_sql(&base_rel)?;
        let batches = self.query_arrow_batches_limited(&sql, max_rows)?;
        Ok((batches, sql))
    }

    /// Execute a single SQL query consuming `N >= 1` concurrent Arrow streams via
    /// `ocsf_stream_arrow(CAST(tok_hi AS UBIGINT), CAST(tok_lo AS UBIGINT))`.
    ///
    /// `build_sql` receives the `(tok_hi, tok_lo)` pairs in the same order as `streams`.
    /// Each stream's `first_pull` condvar is signaled lazily on the first `StreamArrowVTab::func()`
    /// call so producer threads start strictly on demand (deadlock-free + bounded peak RAM).
    /// Fail-closed on `self.sandboxed` or empty `streams`.
    pub fn query_sql_over_streams_limited_with_cancel<F>(
        &self,
        streams: Vec<DuckDbStreamInput>,
        build_sql: F,
        max_rows: usize,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Vec<String>, Vec<Vec<serde_json::Value>>, bool)>
    where
        F: FnOnce(&[(u64, u64)]) -> Result<String>,
    {
        if self.sandboxed {
            bail!(
                "streaming Arrow table function `{STREAM_ARROW_VTAB_NAME}` is disabled on sandboxed DuckDbExecutor"
            );
        }
        if streams.is_empty() {
            bail!("query_sql_over_streams_limited_with_cancel requires at least one stream");
        }
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("query cancelled");
        }

        let mut regs = Vec::with_capacity(streams.len());
        let mut tokens = Vec::with_capacity(streams.len());
        for input in streams {
            let reg = StreamRegistrationGuard::register_stream_input(
                input,
                cancel.as_ref().map(Arc::clone),
            );
            tokens.push(reg.split_u64());
            regs.push(reg);
        }

        let sql = build_sql(&tokens)?;
        let probe_limit = if max_rows < i64::MAX as usize {
            max_rows.saturating_add(1)
        } else {
            max_rows
        };
        let batches_res = self.query_arrow_batches_limited(&sql, probe_limit);
        // Drop all stream guards immediately so `STREAM_SLOTS` entries and channel receivers are
        // released before JSON row conversion (and unconditionally on error/cancel).
        drop(regs);

        let raw_batches = batches_res?;
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("query cancelled");
        }

        let arrow_bytes_capped = self.result_bytes_capped.load(Ordering::Acquire);
        let total_rows: usize = raw_batches.iter().map(|b| b.num_rows()).sum();
        let row_truncated = total_rows > max_rows;
        let byte_cap = self.result_byte_cap.load(Ordering::Acquire);

        let (columns, rows, rows_bytes_capped) = record_batches_to_value_rows_capped(
            raw_batches,
            max_rows,
            byte_cap,
            cancel.as_deref(),
        )?;
        if rows_bytes_capped {
            self.result_bytes_capped.store(true, Ordering::Release);
        }
        let truncated = row_truncated || arrow_bytes_capped || rows_bytes_capped;
        Ok((columns, rows, truncated))
    }

    /// Execute an `OptimizedNplPlan`'s post-scan stages over a table ALREADY streamed into DuckDB.
    pub fn execute_plan_over_loaded_table(
        &self,
        table_name: &str,
        plan: &OptimizedNplPlan,
        schema: &Schema,
        rows_scanned: usize,
        started_at: Instant,
    ) -> Result<QueryResult> {
        let base_rel = quote_ident(table_name);
        self.execute_plan_over_relation(
            &base_rel,
            plan,
            schema,
            &HashSet::new(),
            rows_scanned,
            started_at,
        )
    }

    pub(crate) fn execute_plan_over_custom_relation(
        &self,
        base_rel_sql: &str,
        plan: &OptimizedNplPlan,
        schema: &Schema,
        array_leaf_cols: &HashSet<String>,
        rows_scanned: usize,
        started_at: Instant,
    ) -> Result<QueryResult> {
        self.execute_plan_over_relation(
            base_rel_sql,
            plan,
            schema,
            array_leaf_cols,
            rows_scanned,
            started_at,
        )
    }

    /// Stream an `OptimizedNplPlan` over `base_rel_sql` directly into `on_batch` via
    /// `stmt.stream_arrow([])` with **ZERO** `Vec<BTreeMap<String, Value>>` materialization and
    /// **ZERO** whole-result `Vec<RecordBatch>` buffering (Carbon #482 #4).
    ///
    /// Returns `Ok((stopped_early, rows_emitted))`.
    pub(crate) fn execute_plan_over_custom_relation_arrow_only(
        &self,
        base_rel_sql: &str,
        plan: &OptimizedNplPlan,
        schema: &Schema,
        array_leaf_cols: &HashSet<String>,
        on_batch: &mut dyn FnMut(RecordBatch) -> Result<bool>,
    ) -> Result<(bool, usize)> {
        let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        let input_col_types: HashMap<String, DataType> = schema
            .fields()
            .iter()
            .map(|f| (f.name().clone(), f.data_type().clone()))
            .collect();

        let mut right_schemas: BTreeMap<String, Vec<(String, DataType)>> = BTreeMap::new();
        for stage in &plan.stages {
            let rt = match stage {
                PipeStage::Join { right_table, .. } | PipeStage::AsofJoin { right_table, .. } => {
                    Some(right_table.as_str())
                }
                _ => None,
            };
            if let Some(tname) = rt {
                if !self.is_table_registered(tname) {
                    bail!(
                        "join target `{tname}` is not a registered in-memory table (external file access blocked)"
                    );
                }
                if !right_schemas.contains_key(tname) {
                    let cols = self.describe_table_columns(tname)?;
                    right_schemas.insert(tname.to_string(), cols);
                }
            }
        }

        let (sql, _final_cols, _final_array_leaves) =
            compile_stages_to_duckdb_sql_and_cols_over_relation(
                base_rel_sql,
                &input_cols,
                &input_col_types,
                array_leaf_cols,
                &plan.stages,
                &right_schemas,
            )?;

        let trimmed = validate_readonly_select_or_with_sql(&sql)?;
        let mut stmt = self.conn.prepare(trimmed)?;
        let mut rows_emitted = 0usize;
        for rb_res in stmt.stream_arrow([])? {
            let rb = rb_res?;
            let n = rb.num_rows();
            if n == 0 {
                continue;
            }
            rows_emitted = rows_emitted.saturating_add(n);
            if !on_batch(rb)? {
                return Ok((true, rows_emitted));
            }
        }
        Ok((false, rows_emitted))
    }

    fn execute_plan_over_relation(
        &self,
        base_rel_sql: &str,
        plan: &OptimizedNplPlan,
        schema: &Schema,
        array_leaf_cols: &HashSet<String>,
        rows_scanned: usize,
        started_at: Instant,
    ) -> Result<QueryResult> {
        let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        let input_col_types: HashMap<String, DataType> = schema
            .fields()
            .iter()
            .map(|f| (f.name().clone(), f.data_type().clone()))
            .collect();

        // P0 #4: Fail-closed allowlist check on EVERY Join/AsofJoin `right_table` BEFORE `DESCRIBE`
        // or SQL compilation/execution so arbitrary filesystem paths (e.g. `/etc/hosts.csv`) are
        // unconditionally rejected!
        let mut right_schemas: BTreeMap<String, Vec<(String, DataType)>> = BTreeMap::new();
        for stage in &plan.stages {
            let rt = match stage {
                PipeStage::Join { right_table, .. } | PipeStage::AsofJoin { right_table, .. } => {
                    Some(right_table.as_str())
                }
                _ => None,
            };
            if let Some(tname) = rt {
                if !self.is_table_registered(tname) {
                    bail!(
                        "join target `{tname}` is not a registered in-memory table (external file access blocked)"
                    );
                }
                if !right_schemas.contains_key(tname) {
                    let cols = self.describe_table_columns(tname)?;
                    right_schemas.insert(tname.to_string(), cols);
                }
            }
        }

        let (sql, final_cols, final_array_leaves) =
            compile_stages_to_duckdb_sql_and_cols_over_relation(
                base_rel_sql,
                &input_cols,
                &input_col_types,
                array_leaf_cols,
                &plan.stages,
                &right_schemas,
            )?;
        let probe_limit = self.result_limit.saturating_add(1);
        let raw_batches = self.query_arrow_batches_limited(&sql, probe_limit)?;
        let total_rows: usize = raw_batches.iter().map(|b| b.num_rows()).sum();
        let arrow_truncated = total_rows > self.result_limit || self.take_result_bytes_capped();
        let arrow_batches = truncate_record_batches(raw_batches, self.result_limit);
        let byte_cap = self
            .result_byte_cap
            .load(std::sync::atomic::Ordering::Acquire);
        let (mut columns, rows, arrow_batches, rows_bytes_capped) =
            materialize_rows_within_byte_cap(
                arrow_batches,
                self.result_limit,
                &final_array_leaves,
                byte_cap,
            );
        let truncated = arrow_truncated || rows_bytes_capped;
        if columns.is_empty() {
            columns = final_cols;
        }

        Ok(QueryResult {
            columns,
            rows,
            arrow_batches,
            gear: ExecutionGear::Gear2DuckDb,
            executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
            rows_scanned,
            elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            generated_sql: Some(sql),
            truncated,
        })
    }

    /// Execute an `OptimizedNplPlan`'s post-scan stages over streamed Arrow `RecordBatch`es in DuckDB
    /// (streams zero-copy via `ocsf_stream_arrow` `VTab` — never creates a pinned `:memory:` table!).
    pub fn execute_plan_over_batches<I>(
        &self,
        plan: &OptimizedNplPlan,
        schema: &Schema,
        batches: I,
        rows_scanned: usize,
    ) -> Result<QueryResult>
    where
        I: IntoIterator<Item = RecordBatch>,
    {
        let t0 = Instant::now();
        let batch_vec: Vec<RecordBatch> = batches.into_iter().collect();
        let loaded: usize = batch_vec.iter().map(|b| b.num_rows()).sum();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(batch_vec.len().max(1));
        for b in batch_vec {
            let _ = tx.send(Ok(b));
        }
        drop(tx);
        self.execute_plan_over_stream(
            plan,
            Arc::new(schema.clone()),
            rx,
            rows_scanned.max(loaded),
            t0,
        )
    }

    /// Return `(column_name, DataType)` pairs for a registered table in this DuckDB connection.
    fn describe_table_columns(&self, table_name: &str) -> Result<Vec<(String, DataType)>> {
        let sql = format!("DESCRIBE {}", quote_ident(table_name));
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let mut cols = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let ty: String = row.get(1)?;
            let up = ty.to_ascii_uppercase();
            let dt = if up.contains("BOOL") {
                DataType::Boolean
            } else if up.contains("DOUBLE") || up.contains("FLOAT") || up.contains("DECIMAL") {
                DataType::Float64
            } else if up.contains("UBIGINT")
                || up.contains("UINTEGER")
                || up.contains("USMALLINT")
                || up.contains("UTINYINT")
            {
                DataType::UInt64
            } else if up.contains("BIGINT")
                || up.contains("INTEGER")
                || up.contains("SMALLINT")
                || up.contains("TINYINT")
                || up.contains("HUGEINT")
            {
                DataType::Int64
            } else {
                DataType::Utf8
            };
            cols.push((name, dt));
        }
        Ok(cols)
    }

    /// Execute raw DuckDB SQL and return zero-copy Arrow `RecordBatch`es (capped at `DEFAULT_RESULT_LIMIT`).
    pub fn query_arrow_batches(&self, sql: &str) -> Result<Vec<RecordBatch>> {
        let trimmed = strip_single_trailing_semicolon(sql);
        if trimmed.is_empty() {
            bail!("empty SQL statement is not permitted");
        }
        // Compatibility for callers (e.g. Agent Lane) that explicitly invoke
        // `SET lock_configuration = true` after `open_sandboxed` already locked configuration.
        if self.config_locked && is_idempotent_lock_config_sql(trimmed) {
            return Ok(Vec::new());
        }
        // Allow trusted single-statement `CREATE OR REPLACE VIEW ... AS SELECT ...` (used to
        // register in-memory OCSF class views on sandboxed connections) and `EXPLAIN SELECT/WITH`.
        if !has_unquoted_semicolon(trimmed) {
            let lead = skip_leading_sql_ws_and_comments(trimmed);
            if starts_with_keyword_ci(lead, "CREATE")
                && is_safe_in_memory_view_ddl(lead)
            {
                self.conn.execute_batch(trimmed)?;
                return Ok(Vec::new());
            }
            if starts_with_keyword_ci(lead, "EXPLAIN") {
                let mut stmt = self.conn.prepare(trimmed)?;
                let mut rbs = Vec::new();
                for rb_res in stmt.stream_arrow([])? {
                    let rb = rb_res?;
                    if rb.num_rows() > 0 {
                        rbs.push(rb);
                    }
                }
                return Ok(rbs);
            }
        }
        self.query_arrow_batches_limited(sql, self.result_limit)
    }

    /// Execute raw DuckDB SQL and collect at most `max_rows` rows across Arrow `RecordBatch`es.
    ///
    /// Security (A9.1): strictly rejects multi-statement SQL (`;`) and any non-`SELECT`/`WITH`/`(`
    /// statement (`COPY`, `ATTACH`, `SET`, `INSTALL`, `LOAD`, `PRAGMA`, `CREATE`, `DROP`, etc.).
    ///
    /// Wraps `SELECT`/`WITH` queries in `SELECT * FROM (...) AS "_nano_lim" LIMIT {max_rows}`
    /// whenever `max_rows < i64::MAX` and streams via `stmt.stream_arrow([])` so Arrow C-ABI
    /// errors return `Err(...)` cleanly instead of panicking worker threads AND early breaks at
    /// `result_byte_cap` stop pulling chunks before DuckDB materializes a full C++ result buffer!
    pub fn query_arrow_batches_limited(&self, sql: &str, max_rows: usize) -> Result<Vec<RecordBatch>> {
        let trimmed = validate_readonly_select_or_with_sql(sql)?;
        let bounded_sql;
        let exec_sql = if max_rows < i64::MAX as usize {
            bounded_sql = format!("SELECT * FROM ({trimmed}) AS \"_nano_lim\" LIMIT {max_rows}");
            bounded_sql.as_str()
        } else {
            trimmed
        };
        let mut stmt = self.conn.prepare(exec_sql)?;
        let mut rbs = Vec::new();
        let mut collected = 0usize;
        let byte_cap = self
            .result_byte_cap
            .load(std::sync::atomic::Ordering::Acquire);
        // Fable P2 #10: cap Arrow batch collection at `byte_cap / 3` (when `byte_cap > 0`) so
        // callers that materialize BOTH `arrow_batches` and `2x`-weighted `BTreeMap` rows retain
        // `>= 2/3 * byte_cap` for `(byte_cap - arrow_bytes) / 2 >= ~byte_cap / 3` instead of
        // starving `row_map_cap` down to 1 byte (~1 row) as Arrow approaches `byte_cap`.
        let arrow_byte_cap = if byte_cap == 0 {
            0
        } else {
            (byte_cap / 3).max(1)
        };
        let mut bytes = 0usize;
        self.result_bytes_capped
            .store(false, std::sync::atomic::Ordering::Release);
        for rb_res in stmt.stream_arrow([])? {
            let rb = rb_res?;
            let n = rb.num_rows();
            if n == 0 {
                continue;
            }
            if collected >= max_rows {
                break;
            }
            // R2 A-4: result rows were outside any memory budget (10 heavy queries over 2M rows
            // passed 4 GB). Stop at the byte budget and report truncation.
            let rb_bytes = rb.get_array_memory_size();
            if arrow_byte_cap > 0 && rbs.is_empty() && rb_bytes > arrow_byte_cap {
                // R3-a5-7 + P2-09: an oversized FIRST batch must be shrunk and re-measured so
                // skewed row widths or a single oversized first row can NEVER bypass `byte_cap`!
                let max_keep = n.min(max_rows - collected);
                let fitted = copy_owned_prefix_fitting_bytes(&rb, max_keep, arrow_byte_cap);
                drop(rb);
                if let Some(owned) = fitted {
                    rbs.push(owned);
                }
                self.result_bytes_capped
                    .store(true, std::sync::atomic::Ordering::Release);
                break;
            }
            bytes = bytes.saturating_add(rb_bytes);
            if arrow_byte_cap > 0 && bytes > arrow_byte_cap && !rbs.is_empty() {
                self.result_bytes_capped
                    .store(true, std::sync::atomic::Ordering::Release);
                break;
            }
            let remaining = max_rows - collected;
            if n <= remaining {
                collected += n;
                rbs.push(rb);
            } else {
                rbs.push(rb.slice(0, remaining));
                break;
            }
        }
        Ok(rbs)
    }

    /// Dedicated convenience helper for temporal `ASOF JOIN` (`resolve_identity`):
    /// matches every event's `(event_ip_col, event_time_col)` to the latest lease in `identity_table`
    /// where `event_ip == lease.ip AND event_time_ms >= lease.lease_start_ms`.
    pub fn execute_asof_identity_join(
        &self,
        events_table: &str,
        identity_table: &str,
        event_ip_col: &str,
        event_time_col: &str,
    ) -> Result<QueryResult> {
        if !self.is_table_registered(events_table) {
            bail!("events table `{events_table}` is not a registered in-memory table");
        }
        if !self.is_table_registered(identity_table) {
            bail!("identity table `{identity_table}` is not a registered in-memory table");
        }
        let t0 = Instant::now();
        let sql = format!(
            "SELECT e.*, \
             COALESCE(i.\"host_name\", '') AS \"identity.host_name\", \
             COALESCE(i.\"user_name\", '') AS \"identity.user_name\", \
             COALESCE(i.\"lease_start_ms\", 0) AS \"identity.lease_start_ms\" \
             FROM {} AS e \
             ASOF LEFT JOIN {} AS i \
               ON e.{} = i.\"ip\" AND e.{} >= i.\"lease_start_ms\"",
            quote_ident(events_table),
            quote_ident(identity_table),
            quote_ident(event_ip_col),
            quote_ident(event_time_col),
        );
        let probe_limit = self.result_limit.saturating_add(1);
        let raw_batches = self.query_arrow_batches_limited(&sql, probe_limit)?;
        let total_rows: usize = raw_batches.iter().map(|b| b.num_rows()).sum();
        let arrow_truncated = total_rows > self.result_limit || self.take_result_bytes_capped();
        let arrow_batches = truncate_record_batches(raw_batches, self.result_limit);
        let byte_cap = self
            .result_byte_cap
            .load(std::sync::atomic::Ordering::Acquire);
        let (columns, rows, arrow_batches, rows_bytes_capped) = materialize_rows_within_byte_cap(
            arrow_batches,
            self.result_limit,
            &HashSet::new(),
            byte_cap,
        );
        let truncated = arrow_truncated || rows_bytes_capped;
        let row_count = rows.len();
        Ok(QueryResult {
            columns,
            rows,
            arrow_batches,
            gear: ExecutionGear::Gear2DuckDb,
            executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
            rows_scanned: row_count,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            generated_sql: Some(sql),
            truncated,
        })
    }
}

/// Copy the first `keep` rows of `rb` into an independent owned `RecordBatch` so oversized parent
/// Arrow buffers can be freed immediately (P2-09).
fn take_owned_prefix(rb: &RecordBatch, keep: usize) -> RecordBatch {
    let idx = duckdb::arrow::array::UInt32Array::from_iter_values(0..keep as u32);
    let cols: Option<Vec<_>> = rb
        .columns()
        .iter()
        .map(|c| duckdb::arrow::compute::take(c.as_ref(), &idx, None).ok())
        .collect();
    cols.and_then(|cols| RecordBatch::try_new(rb.schema(), cols).ok())
        .unwrap_or_else(|| rb.slice(0, keep))
}

/// Copy the largest owned prefix `1..=max_keep` of `rb` whose measured Arrow memory size
/// (`get_array_memory_size()`) fits strictly within `max_bytes`, returning `None` if even row 0
/// alone exceeds `max_bytes` (P2-09).
fn copy_owned_prefix_fitting_bytes(
    rb: &RecordBatch,
    max_keep: usize,
    max_bytes: usize,
) -> Option<RecordBatch> {
    let hi_limit = max_keep.min(rb.num_rows());
    if hi_limit == 0 || max_bytes == 0 {
        return None;
    }
    let rb_bytes = rb.get_array_memory_size();
    let est = ((rb.num_rows() as u128 * max_bytes as u128) / rb_bytes.max(1) as u128) as usize;
    let cand = est.clamp(1, hi_limit);
    let owned = take_owned_prefix(rb, cand);
    if owned.get_array_memory_size() <= max_bytes {
        return Some(owned);
    }
    // Skewed row widths or oversized row 0 overshot `max_bytes`: binary-search down to find the
    // largest prefix `1..cand` whose actual retained bytes fit strictly `<= max_bytes`.
    let mut lo = 0usize;
    let mut hi = cand;
    let mut best: Option<RecordBatch> = None;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        let probe = take_owned_prefix(rb, mid);
        if probe.get_array_memory_size() <= max_bytes {
            lo = mid;
            best = Some(probe);
        } else {
            hi = mid;
        }
    }
    best
}

/// Materialize JSON `BTreeMap` rows alongside `arrow_batches` while enforcing
/// `arrow_bytes + 2 * row_bytes <= byte_cap` strictly (including row 0 — P2-09).
fn materialize_rows_within_byte_cap(
    arrow_batches: Vec<RecordBatch>,
    result_limit: usize,
    array_leaf_cols: &HashSet<String>,
    byte_cap: usize,
) -> (
    Vec<String>,
    Vec<BTreeMap<String, Value>>,
    Vec<RecordBatch>,
    bool,
) {
    if byte_cap == 0 {
        let (cols, rows, capped) = record_batches_to_rows_with_array_leaves_capped(
            &arrow_batches,
            result_limit,
            array_leaf_cols,
            0,
        );
        return (cols, rows, arrow_batches, capped);
    }
    let arrow_bytes: usize = arrow_batches
        .iter()
        .map(RecordBatch::get_array_memory_size)
        .fold(0usize, usize::saturating_add);
    let has_rows = arrow_batches.iter().any(|b| b.num_rows() > 0);
    let remaining_row_cap = byte_cap.saturating_sub(arrow_bytes) / 2;
    if remaining_row_cap == 0 {
        let cols = arrow_batches
            .first()
            .map(|b| b.schema().fields().iter().map(|f| f.name().clone()).collect())
            .unwrap_or_default();
        return (cols, Vec::new(), Vec::new(), has_rows);
    }
    let (cols, rows, rows_bytes_capped) = record_batches_to_rows_with_array_leaves_capped(
        &arrow_batches,
        result_limit,
        array_leaf_cols,
        remaining_row_cap,
    );
    let arrow_batches = if rows_bytes_capped {
        if rows.is_empty() {
            Vec::new()
        } else {
            truncate_record_batches_owned(arrow_batches, rows.len())
        }
    } else {
        arrow_batches
    };
    (cols, rows, arrow_batches, rows_bytes_capped)
}

fn truncate_record_batches_owned(batches: Vec<RecordBatch>, max_rows: usize) -> Vec<RecordBatch> {
    let mut out = Vec::with_capacity(batches.len());
    let mut remaining = max_rows;
    for rb in batches {
        let n = rb.num_rows();
        if n == 0 || remaining == 0 {
            continue;
        }
        if n <= remaining {
            remaining -= n;
            out.push(rb);
        } else {
            out.push(take_owned_prefix(&rb, remaining));
            break;
        }
    }
    out
}

fn truncate_record_batches(batches: Vec<RecordBatch>, max_rows: usize) -> Vec<RecordBatch> {
    let mut out = Vec::with_capacity(batches.len());
    let mut remaining = max_rows;
    for rb in batches {
        let n = rb.num_rows();
        if n == 0 || remaining == 0 {
            continue;
        }
        if n <= remaining {
            remaining -= n;
            out.push(rb);
        } else {
            out.push(rb.slice(0, remaining));
            break;
        }
    }
    out
}

fn strip_single_trailing_semicolon(sql: &str) -> &str {
    let t = sql.trim();
    t.strip_suffix(';').map(str::trim_end).unwrap_or(t)
}

fn has_unquoted_semicolon(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b';' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn skip_leading_sql_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            s = match rest.find('\n') {
                Some(idx) => &rest[idx + 1..],
                None => "",
            };
            continue;
        }
        if let Some(rest) = s.strip_prefix("/*") {
            s = match rest.find("*/") {
                Some(idx) => &rest[idx + 2..],
                None => "",
            };
            continue;
        }
        return s;
    }
}

fn starts_with_keyword_ci(s: &str, kw: &str) -> bool {
    let bytes = s.as_bytes();
    let kbytes = kw.as_bytes();
    if bytes.len() < kbytes.len() {
        return false;
    }
    if !bytes[..kbytes.len()].eq_ignore_ascii_case(kbytes) {
        return false;
    }
    bytes.len() == kbytes.len()
        || !(bytes[kbytes.len()].is_ascii_alphanumeric() || bytes[kbytes.len()] == b'_')
}

fn is_idempotent_lock_config_sql(trimmed: &str) -> bool {
    if has_unquoted_semicolon(trimmed) {
        return false;
    }
    let normalized: String = trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "set lock_configuration = true" | "set lock_configuration=true"
    )
}

fn is_safe_in_memory_view_ddl(lead: &str) -> bool {
    let tokens: Vec<&str> = lead.split_whitespace().take(5).collect();
    if tokens.len() < 4 {
        return false;
    }
    // Accept `CREATE OR REPLACE VIEW <name> AS SELECT ...` or `CREATE VIEW <name> AS SELECT ...`
    let (is_view, after_view_idx) = if tokens[0].eq_ignore_ascii_case("CREATE")
        && tokens[1].eq_ignore_ascii_case("OR")
        && tokens[2].eq_ignore_ascii_case("REPLACE")
        && tokens[3].eq_ignore_ascii_case("VIEW")
    {
        (true, 4)
    } else if tokens[0].eq_ignore_ascii_case("CREATE") && tokens[1].eq_ignore_ascii_case("VIEW") {
        (true, 2)
    } else {
        (false, 0)
    };
    if !is_view {
        return false;
    }
    let rest_tokens: Vec<&str> = lead.split_whitespace().skip(after_view_idx).collect();
    rest_tokens.len() >= 3
        && rest_tokens[1].eq_ignore_ascii_case("AS")
        && (rest_tokens[2].eq_ignore_ascii_case("SELECT")
            || rest_tokens[2].eq_ignore_ascii_case("WITH"))
}

fn validate_readonly_select_or_with_sql(sql: &str) -> Result<&str> {
    let trimmed = strip_single_trailing_semicolon(sql);
    if trimmed.is_empty() {
        bail!("empty SQL statement is not permitted");
    }
    if has_unquoted_semicolon(trimmed) {
        bail!("multi-statement SQL is not permitted in DuckDbExecutor::query_arrow_batches_limited");
    }
    let lead = skip_leading_sql_ws_and_comments(trimmed);
    let is_readonly = starts_with_keyword_ci(lead, "SELECT")
        || starts_with_keyword_ci(lead, "WITH")
        || lead.starts_with('(');
    if !is_readonly {
        bail!(
            "only read-only SELECT/WITH statements are permitted in DuckDbExecutor::query_arrow_batches_limited"
        );
    }
    Ok(trimmed)
}

/// Cross-verification helper for Gate 5:
/// Evaluates `expr` inside Embedded MIT DuckDB over `docs` (projected into a `""`-normalized Arrow
/// `RecordBatch` with JSON-encoded array columns for `ArrayElemMatch` + `_all_text` for `Keyword`)
/// and returns the matching row indices `Vec<u32>`.
///
/// Guarantees **0 semantic drift** vs `CompiledFilter::eval_json` and `CompiledFilter::eval_stripe`!
pub fn eval_filter_in_duckdb(expr: &FilterExpr, docs: &[Value]) -> Result<Vec<u32>> {
    let mut batch = eval_filters_batch_in_duckdb(std::slice::from_ref(expr), docs)?;
    Ok(batch.pop().unwrap_or_default())
}

/// High-speed batch version of `eval_filter_in_duckdb`: opens ONE Embedded MIT DuckDB connection,
/// ingests `docs` ONCE via zero-copy Arrow, and evaluates all `exprs` in sequence (`~100x` faster
/// for Gate 5's 200-predicate cross-verification!).
pub fn eval_filters_batch_in_duckdb(exprs: &[FilterExpr], docs: &[Value]) -> Result<Vec<Vec<u32>>> {
    if docs.is_empty() || exprs.is_empty() {
        return Ok(vec![Vec::new(); exprs.len()]);
    }
    let exec = DuckDbExecutor::open(DuckDbConfig {
        memory_limit: "256MB".into(),
        temp_directory: None,
        threads: 2,
        preserve_insertion_order: true,
        ..DuckDbConfig::default()
    })?;

    let mut scalar_fields = BTreeSet::new();
    let mut array_paths = BTreeSet::new();
    let mut needs_all_text = false;
    for expr in exprs {
        collect_filter_requirements(expr, &mut scalar_fields, &mut array_paths, &mut needs_all_text);
    }

    let mut cols: Vec<(String, ColumnBuffer)> = Vec::new();
    cols.push((
        "_row_idx".to_string(),
        ColumnBuffer::Int64((0..docs.len() as i64).collect()),
    ));

    for field in &scalar_fields {
        let mut vals = Vec::with_capacity(docs.len());
        let is_virtual = CompatAdapter::is_virtual_enrichment_field(field);
        for doc in docs {
            let v = if is_virtual {
                CompatAdapter::extract_value_from_json(doc, field, OcsfVersion::V1_9, 0, None)
            } else {
                json_get_path(doc, field)
                    .map(json_value_to_canonical_string)
                    .unwrap_or_default()
            };
            vals.push(v);
        }
        cols.push((field.clone(), ColumnBuffer::Utf8(vals)));
    }

    for arr in &array_paths {
        let mut vals = Vec::with_capacity(docs.len());
        for doc in docs {
            let s = match json_get_path(doc, arr) {
                Some(Value::Array(elems)) => serde_json::to_string(elems)?,
                _ => "[]".to_string(),
            };
            vals.push(s);
        }
        cols.push((array_json_col_name(arr), ColumnBuffer::Utf8(vals)));
    }

    if needs_all_text {
        let mut vals = Vec::with_capacity(docs.len());
        for doc in docs {
            let mut leaves = Vec::new();
            collect_json_leaf_strings(doc, &mut leaves);
            // Store as JSON string array so `Keyword` checks per-leaf without cross-field bleed!
            vals.push(serde_json::to_string(&leaves)?);
        }
        cols.push(("_all_text_leaves".to_string(), ColumnBuffer::Utf8(vals)));
    }

    let batch = build_arrow_batch(cols)?;
    let schema = batch.schema();
    exec.load_arrow_batches("_verify", &schema, [batch])?;

    let mut all_results = Vec::with_capacity(exprs.len());
    for expr in exprs {
        let pred_sql = filter_expr_to_duckdb_sql(expr)?;
        let sql =
            format!("SELECT \"_row_idx\" FROM \"_verify\" WHERE {pred_sql} ORDER BY \"_row_idx\"");
        let rbs = exec.query_arrow_batches(&sql)?;
        let mut out = Vec::new();
        for rb in rbs {
            let arr = rb
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| anyhow!("expected Int64Array for _row_idx"))?;
            for i in 0..arr.len() {
                out.push(arr.value(i) as u32);
            }
        }
        all_results.push(out);
    }
    Ok(all_results)
}

pub fn array_json_col_name(array_path: &str) -> String {
    format!("__arr__{array_path}")
}

pub fn is_internal_helper_col(name: &str) -> bool {
    name.starts_with("__arr__")
        || name.starts_with("__nano_where_")
        || name == ALL_TEXT_LEAVES_COL
}

pub fn collect_filter_requirements(
    expr: &FilterExpr,
    scalars: &mut BTreeSet<String>,
    arrays: &mut BTreeSet<String>,
    needs_all_text: &mut bool,
) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            if let Some((arr, _)) = split_array_bracket_path(field) {
                arrays.insert(arr.to_string());
            } else {
                scalars.insert(field.clone());
            }
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            arrays.insert(array_path.clone());
        }
        FilterExpr::Keyword(_) => *needs_all_text = true,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_filter_requirements(c, scalars, arrays, needs_all_text);
            }
        }
        FilterExpr::Not(inner) => {
            collect_filter_requirements(inner, scalars, arrays, needs_all_text);
        }
        FilterExpr::True => {}
    }
}

fn collect_json_leaf_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Null => {}
        Value::String(s) => out.push(s.clone()),
        Value::Bool(b) => out.push(if *b { "true".into() } else { "false".into() }),
        Value::Number(n) => out.push(crate::query::compat::canonical_number_string(n)),
        Value::Array(arr) => {
            for e in arr {
                collect_json_leaf_strings(e, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_json_leaf_strings(v, out);
            }
        }
    }
}

fn normalize_filter_value_for_field(field: &str, op: &CmpOp, value: &str) -> String {
    if matches!(op, CmpOp::Eq | CmpOp::Neq) {
        CompatAdapter::normalize_enum_value(field, value)
    } else {
        value.to_string()
    }
}

fn flatten_or_branches<'a>(cs: &'a [FilterExpr], out: &mut Vec<&'a FilterExpr>) {
    for c in cs {
        match c {
            FilterExpr::Or(inner) => flatten_or_branches(inner, out),
            other => out.push(other),
        }
    }
}

/// Text form of a column for string comparison. A DOUBLE column renders whole numbers without
/// a trailing `.0`, matching Gear-1 and Tier-0, so `eval y=a*2 | where y=10` matches in all
/// gears (R2 parity C1: Gear-2 compared the text `10.0` and matched nothing).
fn filter_col_text_expr(field: &str, float_cols: &HashSet<String>) -> String {
    let q = quote_ident(field);
    if float_cols.contains(field) {
        // The type is inferred, not guaranteed (for example min/max over text), so cast safely.
        let d = format!("TRY_CAST({q} AS DOUBLE)");
        format!(
            "COALESCE(CASE WHEN {d} = trunc({d}) AND abs({d}) < 1e15 \
             THEN CAST(CAST({d} AS BIGINT) AS VARCHAR) \
             ELSE CAST({q} AS VARCHAR) END, '')"
        )
    } else {
        format!("COALESCE(CAST({q} AS VARCHAR), '')")
    }
}

/// Compile a `| where` predicate knowing which relation columns are DOUBLE (R2 parity C1).
fn filter_expr_to_duckdb_sql_with_float_cols(
    expr: &FilterExpr,
    float_cols: &HashSet<String>,
) -> Result<String> {
    filter_expr_to_duckdb_sql_inner(expr, float_cols)
}

/// Compile a `FilterExpr` into a strictly 2-valued DuckDB SQL boolean predicate (`""`-normalized),
/// with case-insensitive string `=`/`!=`/`IN` and implicit IPv4/IPv6 CIDR containment on IP fields.
pub fn filter_expr_to_duckdb_sql(expr: &FilterExpr) -> Result<String> {
    filter_expr_to_duckdb_sql_inner(expr, &HashSet::new())
}

fn filter_expr_to_duckdb_sql_inner(expr: &FilterExpr, float_cols: &HashSet<String>) -> Result<String> {
    Ok(match expr {
        FilterExpr::True => "TRUE".to_string(),
        FilterExpr::Compare { field, op, value } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let norm_val = normalize_filter_value_for_field(sub_path, op, value);
                let col = quote_ident(&array_json_col_name(arr_path));
                let elem_expr = json_sub_extract_expr("elem", sub_path);
                let elem_pred = cmp_op_to_duckdb_sql_for_field(sub_path, &elem_expr, op, &norm_val);
                let empty_pred = cmp_op_to_duckdb_sql_for_field(sub_path, "''", op, &norm_val);
                format!(
                    "(CASE WHEN json_array_length({col}) = 0 THEN ({empty_pred}) \
                     ELSE list_bool_or(list_transform(CAST(from_json({col}, '[\"JSON\"]') AS JSON[]), lambda elem: ({elem_pred}))) END)"
                )
            } else {
                let norm_val = normalize_filter_value_for_field(field, op, value);
                let col_expr = filter_col_text_expr(field, float_cols);
                cmp_op_to_duckdb_sql_for_field(field, &col_expr, op, &norm_val)
            }
        }
        FilterExpr::InSet { field, values } => {
            const MAX_DUCKDB_SQL_IN_SET_LEN: usize = 2_048;
            const MAX_DUCKDB_SQL_CIDR_ENTRIES: usize = 64;
            if values.is_empty() {
                "FALSE".to_string()
            } else if values.len() > MAX_DUCKDB_SQL_IN_SET_LEN {
                bail!(
                    "FilterExpr::InSet on `{field}` ({} values) exceeds DuckDB SQL inline limit ({MAX_DUCKDB_SQL_IN_SET_LEN}); execute via Rust O(1) HashSet",
                    values.len()
                );
            } else if split_array_bracket_path(field).is_some() {
                if values.len() > 256 {
                    bail!(
                        "Array-bracket FilterExpr::InSet on `{field}` ({} values) exceeds inline SQL limit",
                        values.len()
                    );
                }
                let mut parts = Vec::with_capacity(values.len());
                for v in values.iter() {
                    parts.push(filter_expr_to_duckdb_sql_inner(
                        &FilterExpr::Compare {
                            field: field.clone(),
                            op: CmpOp::Eq,
                            value: v.clone(),
                        },
                        float_cols,
                    )?);
                }
                if parts.len() == 1 {
                    parts.pop().unwrap()
                } else {
                    format!("({})", parts.join(" OR "))
                }
            } else {
                let col_expr = filter_col_text_expr(field, float_cols);
                let ip_col = is_ip_field(field);
                let mut cidr_vals: Vec<String> = Vec::new();
                let mut plain_vals: Vec<String> = Vec::with_capacity(values.len());
                let mut seen: HashSet<String> = HashSet::with_capacity(values.len());
                for v in values.iter() {
                    let norm = CompatAdapter::normalize_enum_value(field, v);
                    if ip_col && parse_ip_cidr(&norm).is_some() {
                        if seen.insert(norm.to_ascii_lowercase()) {
                            cidr_vals.push(norm);
                        }
                    } else if seen.insert(norm.to_lowercase()) {
                        plain_vals.push(norm);
                    }
                }
                if cidr_vals.len() > MAX_DUCKDB_SQL_CIDR_ENTRIES {
                    bail!(
                        "CIDR FilterExpr::InSet on `{field}` ({} CIDRs) exceeds DuckDB SQL inline CIDR limit ({MAX_DUCKDB_SQL_CIDR_ENTRIES})",
                        cidr_vals.len()
                    );
                }
                // Reuse shared `duckdb_text_in_list_sql` so numeric members (`080`, `80.0`, `8e1`)
                // preserve exact Gear-1/Gear-2 parity at every size (Opus 5.5 M1/H3).
                let mut clauses: Vec<String> = Vec::with_capacity(1 + cidr_vals.len());
                if !plain_vals.is_empty() {
                    clauses.push(duckdb_text_in_list_sql(&col_expr, &plain_vals));
                }
                for cidr in &cidr_vals {
                    clauses.push(cmp_op_to_duckdb_sql_for_field(
                        field,
                        &col_expr,
                        &CmpOp::Eq,
                        cidr,
                    ));
                }
                if clauses.is_empty() {
                    "FALSE".to_string()
                } else if clauses.len() == 1 {
                    clauses.pop().unwrap()
                } else {
                    format!("({})", clauses.join(" OR "))
                }
            }
        }
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let col = quote_ident(&array_json_col_name(array_path));
            if predicates.is_empty() {
                format!("(json_array_length({col}) > 0)")
            } else {
                let mut parts = Vec::with_capacity(predicates.len());
                for (sub, op, val) in predicates {
                    let norm_val = normalize_filter_value_for_field(sub, op, val);
                    let elem_expr = json_sub_extract_expr("elem", sub);
                    parts.push(cmp_op_to_duckdb_sql_for_field(sub, &elem_expr, op, &norm_val));
                }
                let combined = parts.join(" AND ");
                format!(
                    "COALESCE(list_bool_or(list_transform(CAST(from_json({col}, '[\"JSON\"]') AS JSON[]), lambda elem: ({combined}))), FALSE)"
                )
            }
        }
        FilterExpr::Keyword(kw) => {
            if kw.is_empty() {
                "TRUE".to_string()
            } else {
                let lit = sql_string_lit(kw);
                format!(
                    "COALESCE(list_bool_or(list_transform(CAST(from_json(\"_all_text_leaves\", '[\"VARCHAR\"]') AS VARCHAR[]), lambda s: contains(nano_lower(s), nano_lower({lit})))), FALSE)"
                )
            }
        }
        FilterExpr::And(cs) => {
            if cs.is_empty() {
                "TRUE".to_string()
            } else {
                let parts: Result<Vec<String>> =
                    cs.iter().map(|c| filter_expr_to_duckdb_sql_inner(c, float_cols)).collect();
                format!("({})", parts?.join(" AND "))
            }
        }
        FilterExpr::Or(cs) => {
            if cs.is_empty() {
                "FALSE".to_string()
            } else {
                let mut flat = Vec::with_capacity(cs.len());
                flatten_or_branches(cs, &mut flat);

                // Group scalar non-CIDR `Eq` branches on the same field into a hashable SQL `IN (...)` list
                // instead of emitting a linear N-branch OR tree!
                let mut eq_groups: BTreeMap<&str, (Vec<String>, HashSet<String>)> = BTreeMap::new();
                let mut others: Vec<&FilterExpr> = Vec::new();
                for branch in flat {
                    if let FilterExpr::Compare {
                        field,
                        op: CmpOp::Eq,
                        value,
                    } = branch
                    {
                        if split_array_bracket_path(field).is_none()
                            && !(is_ip_field(field) && parse_ip_cidr(value).is_some())
                        {
                            let norm = CompatAdapter::normalize_enum_value(field, value);
                            let norm_lower = norm.to_lowercase();
                            let entry = eq_groups
                                .entry(field.as_str())
                                .or_insert_with(|| (Vec::new(), HashSet::new()));
                            if entry.1.insert(norm_lower.clone()) {
                                entry.0.push(norm_lower);
                            }
                            continue;
                        }
                    }
                    others.push(branch);
                }

                let mut parts: Vec<String> = Vec::with_capacity(eq_groups.len() + others.len());
                for (field, (vals, _)) in eq_groups {
                    let col_expr = format!("COALESCE(CAST({} AS VARCHAR), '')", quote_ident(field));
                    // R3-a4-1: a text IN list cannot express numeric equality ("007" = 7,
                    // "5" = 5.0); with any numeric literal each value keeps the full rule.
                    if vals.iter().any(|v| parse_numeric_lit(v).is_some()) {
                        let ors: Vec<String> = vals
                            .iter()
                            .map(|v| cmp_op_to_duckdb_sql_for_field(field, &col_expr, &CmpOp::Eq, v))
                            .collect();
                        parts.push(format!("({})", ors.join(" OR ")));
                        continue;
                    }
                    if vals.len() >= 2 {
                        let lits: Vec<String> = vals.iter().map(|v| sql_string_lit(v)).collect();
                        parts.push(format!("(nano_lower({col_expr}) IN ({}))", lits.join(", ")));
                    } else if let Some(v) = vals.first() {
                        parts.push(cmp_op_to_duckdb_sql_for_field(field, &col_expr, &CmpOp::Eq, v));
                    }
                }
                for other in others {
                    parts.push(filter_expr_to_duckdb_sql_inner(other, float_cols)?);
                }
                if parts.is_empty() {
                    "FALSE".to_string()
                } else if parts.len() == 1 {
                    parts.pop().unwrap()
                } else {
                    format!("({})", parts.join(" OR "))
                }
            }
        }
        FilterExpr::Not(inner) => format!(
            "(NOT ({}))",
            filter_expr_to_duckdb_sql_inner(inner, float_cols)?
        ),
    })
}

fn json_sub_extract_expr(elem_ident: &str, sub_path: &str) -> String {
    if sub_path.is_empty() {
        // Element itself (scalar inside JSON array)
        format!("COALESCE(CASE WHEN json_type({elem_ident}) = 'VARCHAR' THEN json_extract_string({elem_ident}, '$') WHEN json_type({elem_ident}) = 'NULL' THEN '' ELSE CAST({elem_ident} AS VARCHAR) END, '')")
    } else {
        let jpath = build_json_path(sub_path);
        // Handle both nested `$.a.b` and flat dotted key `$."a.b"`
        format!(
            "COALESCE(CASE \
             WHEN json_type(json_extract({elem_ident}, {jpath})) = 'NULL' THEN '' \
             WHEN json_type(json_extract({elem_ident}, {jpath})) = 'VARCHAR' THEN json_extract_string({elem_ident}, {jpath}) \
             ELSE CAST(json_extract({elem_ident}, {jpath}) AS VARCHAR) END, '')"
        )
    }
}

fn build_json_path(sub_path: &str) -> String {
    let mut path = String::from("$");
    for seg in sub_path.split('.') {
        path.push('.');
        if seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            path.push_str(seg);
        } else {
            path.push('"');
            path.push_str(&seg.replace('"', "\\\""));
            path.push('"');
        }
    }
    sql_string_lit(&path)
}

const IPV4_EXACT_REGEX_SQL: &str = r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$";

/// Pure DuckDB SQL expression evaluating IPv4/IPv6 CIDR containment (zero extensions required).
pub fn duckdb_ip_cidr_sql(ip_sql: &str, cidr: ParsedCidr) -> String {
    match cidr {
        ParsedCidr::V4 { net, mask, .. } => {
            // Fold IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> `a.b.c.d` matching Rust `parse_ip_addr_normalized`.
            let norm = format!("regexp_replace(trim({ip_sql}), '^::[fF]{{4}}:', '')");
            let pat = sql_string_lit(IPV4_EXACT_REGEX_SQL);
            format!(
                "(CASE WHEN regexp_matches({norm}, {pat}) \
                  AND TRY_CAST(split_part({norm}, '.', 1) AS UTINYINT) IS NOT NULL \
                  AND TRY_CAST(split_part({norm}, '.', 2) AS UTINYINT) IS NOT NULL \
                  AND TRY_CAST(split_part({norm}, '.', 3) AS UTINYINT) IS NOT NULL \
                  AND TRY_CAST(split_part({norm}, '.', 4) AS UTINYINT) IS NOT NULL \
                  THEN ((((CAST(split_part({norm}, '.', 1) AS UBIGINT) << 24) \
                        | (CAST(split_part({norm}, '.', 2) AS UBIGINT) << 16) \
                        | (CAST(split_part({norm}, '.', 3) AS UBIGINT) << 8) \
                        |  CAST(split_part({norm}, '.', 4) AS UBIGINT)) & CAST({mask} AS UBIGINT)) = CAST({net} AS UBIGINT)) \
                  ELSE FALSE END)"
            )
        }
        ParsedCidr::V6 { net, prefix, .. } => {
            // Canonicalize IPv6 into a 32-char lowercase hex string, then match `/prefix` nibbles + remainder bits.
            let norm = format!("lower(trim({ip_sql}))");
            let groups_sql = format!(
                "(CASE WHEN contains({norm}, '::') THEN \
                    list_concat(\
                      list_concat(\
                        CASE WHEN split_part({norm}, '::', 1) = '' THEN CAST([] AS VARCHAR[]) ELSE string_split(split_part({norm}, '::', 1), ':') END, \
                        list_transform(range(0, GREATEST(0, 8 - (CASE WHEN split_part({norm}, '::', 1) = '' THEN 0 ELSE len(string_split(split_part({norm}, '::', 1), ':')) END) - (CASE WHEN split_part({norm}, '::', 2) = '' THEN 0 ELSE len(string_split(split_part({norm}, '::', 2), ':')) END))), lambda _i: '0')\
                      ), \
                      CASE WHEN split_part({norm}, '::', 2) = '' THEN CAST([] AS VARCHAR[]) ELSE string_split(split_part({norm}, '::', 2), ':') END\
                    ) \
                  ELSE string_split({norm}, ':') END)"
            );
            let valid_v6 = format!(
                "(contains({norm}, ':') AND NOT contains({norm}, '.') AND NOT contains({norm}, ':::') \
                  AND (length({norm}) - length(replace({norm}, '::', ''))) <= 2 \
                  AND regexp_matches({norm}, '^[0-9a-f:]+$') \
                  AND len({groups_sql}) = 8 \
                  AND list_bool_and(list_transform({groups_sql}, lambda g: regexp_matches(g, '^[0-9a-f]{{1,4}}$'))))"
            );
            if prefix == 0 {
                return format!("(CASE WHEN {valid_v6} THEN TRUE ELSE FALSE END)");
            }
            let full_hex = format!("{net:032x}");
            let hex32 = format!(
                "array_to_string(list_transform({groups_sql}, lambda g: lpad(g, 4, '0')), '')"
            );
            let full_nibbles = (prefix / 4) as usize;
            let rem_bits = prefix % 4;
            let mut conds = Vec::new();
            if full_nibbles > 0 {
                conds.push(format!(
                    "left({hex32}, {full_nibbles}) = {}",
                    sql_string_lit(&full_hex[..full_nibbles])
                ));
            }
            if rem_bits > 0 {
                let nib_pos = full_nibbles + 1;
                let nib_mask = (0xFu8 << (4 - rem_bits)) & 0xFu8;
                let net_nib = u8::from_str_radix(&full_hex[full_nibbles..full_nibbles + 1], 16)
                    .unwrap_or(0)
                    & nib_mask;
                conds.push(format!(
                    "(((strpos('0123456789abcdef', substr({hex32}, {nib_pos}, 1)) - 1) & {nib_mask}) = {net_nib})"
                ));
            }
            format!(
                "(CASE WHEN {valid_v6} THEN ({}) ELSE FALSE END)",
                conds.join(" AND ")
            )
        }
    }
}

/// Pure DuckDB SQL exact check for RFC 1918 + loopback (`10/8`, `172.16/12`, `192.168/16`, `127/8`).
pub fn duckdb_is_rfc1918_sql(ip_sql: &str) -> String {
    let norm = format!("regexp_replace(trim({ip_sql}), '^::[fF]{{4}}:', '')");
    let pat = sql_string_lit(IPV4_EXACT_REGEX_SQL);
    let ip_u32 = format!(
        "((CAST(split_part({norm}, '.', 1) AS UBIGINT) << 24) \
        | (CAST(split_part({norm}, '.', 2) AS UBIGINT) << 16) \
        | (CAST(split_part({norm}, '.', 3) AS UBIGINT) << 8) \
        |  CAST(split_part({norm}, '.', 4) AS UBIGINT))"
    );
    format!(
        "(CASE WHEN regexp_matches({norm}, {pat}) \
          AND TRY_CAST(split_part({norm}, '.', 1) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({norm}, '.', 2) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({norm}, '.', 3) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({norm}, '.', 4) AS UTINYINT) IS NOT NULL \
          THEN (({ip_u32} & CAST(4278190080 AS UBIGINT)) IN (CAST(167772160 AS UBIGINT), CAST(2130706432 AS UBIGINT)) \
             OR ({ip_u32} & CAST(4293918720 AS UBIGINT)) = CAST(2886729728 AS UBIGINT) \
             OR ({ip_u32} & CAST(4294901760 AS UBIGINT)) = CAST(3232235520 AS UBIGINT)) \
          ELSE FALSE END)"
    )
}

/// Pure DuckDB SQL expression returning `4` for valid IPv4, `6` for valid IPv6, `0` otherwise.
pub fn duckdb_ip_version_sql(ip_sql: &str) -> String {
    let trimmed = format!("trim({ip_sql})");
    let pat = sql_string_lit(IPV4_EXACT_REGEX_SQL);
    let v4_ok = format!(
        "(regexp_matches({trimmed}, {pat}) \
          AND TRY_CAST(split_part({trimmed}, '.', 1) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({trimmed}, '.', 2) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({trimmed}, '.', 3) AS UTINYINT) IS NOT NULL \
          AND TRY_CAST(split_part({trimmed}, '.', 4) AS UTINYINT) IS NOT NULL)"
    );
    let v6_ok = format!(
        "(contains({trimmed}, ':') AND NOT contains({trimmed}, ':::') \
          AND (length({trimmed}) - length(replace({trimmed}, '::', ''))) <= 2 \
          AND regexp_matches({trimmed}, '^[0-9a-fA-F:]+(\\.[0-9]{{1,3}}\\.[0-9]{{1,3}}\\.[0-9]{{1,3}}\\.[0-9]{{1,3}})?$'))"
    );
    format!("(CASE WHEN {v4_ok} THEN CAST(4 AS BIGINT) WHEN {v6_ok} THEN CAST(6 AS BIGINT) ELSE CAST(0 AS BIGINT) END)")
}

/// Pure DuckDB SQL expression converting epoch sec, epoch ms (`>= 1e11`), or ISO/RFC3339 string to naive UTC `TIMESTAMP`.
///
/// Uses pure core-DuckDB arithmetic (zero `icu` extension / `TIMESTAMPTZ` dependency) so it runs
/// cleanly with `SET enable_external_access = false`.
pub fn duckdb_ts_utc_sql(varchar_expr: &str) -> String {
    let s = format!("trim({varchar_expr})");
    format!(
        "(CASE \
          WHEN TRY_CAST(({varchar_expr}) AS DOUBLE) IS NOT NULL THEN \
            (TIMESTAMP '1970-01-01 00:00:00' + to_milliseconds(CAST(round(CASE \
              WHEN abs(TRY_CAST(({varchar_expr}) AS DOUBLE)) >= 100000000000.0 \
              THEN TRY_CAST(({varchar_expr}) AS DOUBLE) \
              ELSE TRY_CAST(({varchar_expr}) AS DOUBLE) * 1000.0 END) AS BIGINT))) \
          WHEN regexp_matches({s}, '[+-][0-9]{{2}}:[0-9]{{2}}$') THEN \
            (TRY_CAST(regexp_replace({s}, '[+-][0-9]{{2}}:[0-9]{{2}}$', '') AS TIMESTAMP) \
             - to_minutes(\
                 (CASE WHEN substr(right({s}, 6), 1, 1) = '+' THEN 1 ELSE -1 END) \
                 * (CAST(substr(right({s}, 5), 1, 2) AS BIGINT) * 60 \
                    + CAST(right({s}, 2) AS BIGINT)))) \
          ELSE TRY_CAST(regexp_replace({s}, '[Zz]$', '') AS TIMESTAMP) END)"
    )
}

/// Pure DuckDB SQL Shannon entropy (bits per character, `0.0` on empty string).
pub fn duckdb_entropy_sql(varchar_expr: &str) -> String {
    format!(
        "(CASE WHEN length({varchar_expr}) = 0 THEN 0.0 \
          ELSE COALESCE(CAST(list_aggregate(string_split({varchar_expr}, ''), 'entropy') AS DOUBLE), 0.0) END)"
    )
}

/// Pure DuckDB SQL domain extraction (lowercased host without scheme/userinfo/port/path).
pub fn duckdb_extract_domain_sql(varchar_expr: &str) -> String {
    format!(
        "regexp_extract(lower(trim({varchar_expr})), '^(?:[a-z][a-z0-9+.-]*://)?(?:[^/@]+@)?([^/:?#]+)', 1)"
    )
}

/// Pure DuckDB SQL TLD extraction (final label after `.`, empty string if none).
pub fn duckdb_extract_tld_sql(varchar_expr: &str) -> String {
    let dom = duckdb_extract_domain_sql(varchar_expr);
    format!("regexp_extract(rtrim({dom}, '.'), '\\.([^.]+)$', 1)")
}

/// Pure DuckDB SQL RFC 3986 percent-encoding (`A-Za-z0-9_.~-` preserved, UTF-8 bytes `%XX`).
pub fn duckdb_urlencode_sql(varchar_expr: &str) -> String {
    format!(
        "(CASE WHEN length({varchar_expr}) = 0 THEN '' \
          ELSE array_to_string(list_transform(string_split({varchar_expr}, ''), \
            lambda ch: CASE WHEN regexp_matches(ch, '^[A-Za-z0-9_.~-]$') THEN ch \
              ELSE regexp_replace(hex(encode(ch)), '(..)', '%\\1', 'g') END), '') END)"
    )
}

/// Pure DuckDB SQL percent-decoding (`%XX` -> UTF-8 bytes; invalid sequences preserved gracefully).
pub fn duckdb_urldecode_sql(varchar_expr: &str) -> String {
    format!(
        "(CASE WHEN NOT contains({varchar_expr}, '%') THEN {varchar_expr} \
          ELSE COALESCE(TRY(decode(from_hex(array_to_string(\
            list_transform(generate_series(1, len(string_split({varchar_expr}, '%'))), \
              lambda idx: CASE \
                WHEN idx = 1 THEN hex(encode(string_split({varchar_expr}, '%')[1])) \
                WHEN regexp_matches(string_split({varchar_expr}, '%')[idx], '^[0-9A-Fa-f]{{2}}') \
                  THEN left(string_split({varchar_expr}, '%')[idx], 2) || hex(encode(substr(string_split({varchar_expr}, '%')[idx], 3))) \
                ELSE '25' || hex(encode(string_split({varchar_expr}, '%')[idx])) END), '')))), {varchar_expr}) END)"
    )
}

fn cmp_op_to_duckdb_sql_for_field(field: &str, lhs_expr: &str, op: &CmpOp, value: &str) -> String {
    if is_ip_field(field) {
        if let Some(cidr) = parse_ip_cidr(value) {
            let lit = sql_string_lit(value);
            let cidr_pred = format!(
                "({} OR nano_lower({lhs_expr}) = nano_lower({lit}))",
                duckdb_ip_cidr_sql(lhs_expr, cidr)
            );
            match op {
                CmpOp::Eq => return cidr_pred,
                CmpOp::Neq => return format!("(NOT {cidr_pred})"),
                _ => {}
            }
        }
    }
    cmp_op_to_duckdb_sql(lhs_expr, op, value)
}

/// The shared comparison SQL for a text (VARCHAR, `''` for missing) left side, for other SQL
/// generators such as the search adapter's DuckDB pushdown (R3-a4-11), so every engine uses
/// one set of rules: numbers when both sides are numbers (exact for integers), else text that
/// ignores case (`nano_lower`), regex through the Gear-1 engine (`nano_regex`), and a missing
/// value never orders. The connection must have the parity UDFs (every pooled executor does).
pub fn duckdb_text_compare_sql(lhs_varchar: &str, op: &CmpOp, value: &str) -> String {
    cmp_op_to_duckdb_sql(lhs_varchar, op, value)
}

/// `IN (...)` for a text left side with the `=` rule per value (R3-a4-2 / R3-a4-11): a plain
/// `nano_lower(x) IN (...)` when no value is a number (case-insensitive text equality is then
/// exactly the rule), else one numeric-aware comparison per value.
pub fn duckdb_text_in_list_sql(lhs_varchar: &str, values: &[String]) -> String {
    if values.is_empty() {
        return "FALSE".to_string();
    }
    if values.iter().any(|v| parse_numeric_lit(v).is_some()) || values.len() == 1 {
        let ors: Vec<String> = values
            .iter()
            .map(|v| cmp_op_to_duckdb_sql(lhs_varchar, &CmpOp::Eq, v))
            .collect();
        return format!("({})", ors.join(" OR "));
    }
    let mut seen = HashSet::new();
    let lits: Vec<String> = values
        .iter()
        .map(|v| v.to_lowercase())
        .filter(|v| seen.insert(v.clone()))
        .map(|v| sql_string_lit(&v))
        .collect();
    format!("(nano_lower({lhs_varchar}) IN ({}))", lits.join(", "))
}

/// Ordering of two text (VARCHAR) expressions with the Gear-1 eval rule (`eval_vals_cmp`):
/// a numeric right side needs a numeric left side (exact when both are integers), a text right
/// side compares as text, and a missing (empty or NULL) side never orders (R3-a4-9).
pub fn duckdb_text_order_two_sql(ls: &str, rs: &str, sym: &str) -> String {
    let num = |x: &str| {
        format!("(CASE WHEN regexp_full_match(trim({x}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({x}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)")
    };
    let int = |x: &str| {
        format!("(CASE WHEN regexp_full_match(trim({x}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({x}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END)")
    };
    let (li, ri, ln, rn) = (int(ls), int(rs), num(ls), num(rs));
    format!(
        "(CASE WHEN {ri} IS NOT NULL THEN (CASE WHEN {li} IS NOT NULL THEN COALESCE({li} {sym} {ri}, FALSE) \
                WHEN isfinite({ln}) THEN COALESCE({ln} {sym} CAST({ri} AS DOUBLE), FALSE) ELSE FALSE END) \
         WHEN isfinite({rn}) THEN COALESCE(isfinite({ln}) AND {ln} {sym} {rn}, FALSE) \
         ELSE COALESCE(({ls}) <> '' AND ({rs}) <> '' AND ({ls}) {sym} ({rs}), FALSE) END)"
    )
}

fn cmp_op_to_duckdb_sql(lhs_expr: &str, op: &CmpOp, value: &str) -> String {
    let lit = sql_string_lit(value);
    match op {
        CmpOp::Eq => duckdb_semantic_eq_sql(lhs_expr, value),
        CmpOp::Neq => format!("(NOT {})", duckdb_semantic_eq_sql(lhs_expr, value)),
        CmpOp::Contains => {
            if value.is_empty() {
                "TRUE".to_string()
            } else {
                format!("contains(({lhs_expr}), {lit})")
            }
        }
        CmpOp::ContainsIgnoreCase => {
            if value.is_empty() {
                "TRUE".to_string()
            } else {
                format!("contains(nano_lower({lhs_expr}), nano_lower({lit}))")
            }
        }
        CmpOp::Regex => format!("nano_regex(({lhs_expr}), {lit}, false)"),
        CmpOp::RegexIgnoreCase => format!("nano_regex(({lhs_expr}), {lit}, true)"),
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
            let sym = match op {
                CmpOp::Gt => ">",
                CmpOp::Gte => ">=",
                CmpOp::Lt => "<",
                CmpOp::Lte => "<=",
                _ => unreachable!(),
            };
            match parse_numeric_lit(value) {
                // Round 3 #8: numeric when both are numeric, else lexicographic; a missing
                // value never orders.
                Some(NumericLit::Int(ri)) => format!(
                    "COALESCE(CASE WHEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) IS NOT NULL \
                     THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) {sym} CAST({ri} AS HUGEINT) \
                     WHEN isfinite((CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
                     THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) {sym} CAST({ri} AS DOUBLE) \
                     ELSE ({lhs_expr}) <> '' AND ({lhs_expr}) {sym} {lit} END, FALSE)"
                ),
                Some(NumericLit::Float(rf)) => format!(
                    "COALESCE(CASE WHEN isfinite((CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
                     THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) {sym} {rf:?} \
                     ELSE ({lhs_expr}) <> '' AND ({lhs_expr}) {sym} {lit} END, FALSE)"
                ),
                // R3-a4-9: a missing value never orders against text either.
                None => format!("COALESCE(({lhs_expr}) <> '' AND ({lhs_expr}) {sym} {lit}, FALSE)"),
            }
        }
    }
}

/// R3-a4-1: Rust scalar functions registered on every Gear-2 connection, so the SQL path uses
/// the exact text rules of Gear-1 / Tier-0 instead of DuckDB's own:
/// - `nano_lower(VARCHAR)`: Rust `str::to_lowercase` (DuckDB `lower` maps `İ` and a final `Σ`
///   differently);
/// - `nano_regex(text VARCHAR, pattern VARCHAR, ci BOOLEAN)`: the Gear-1 regex engine
///   ([`crate::query::filter_eval::CompiledRegex`]), not RE2 (`\w` / `\d` are Unicode, named
///   groups, `(?x)` and class subtraction work the same). NULL text never matches.
pub fn register_nano_parity_udfs(conn: &Connection) -> Result<()> {
    conn.register_scalar_function::<NanoLowerUdf>("nano_lower")
        .context("register nano_lower")?;
    conn.register_scalar_function::<NanoRegexUdf>("nano_regex")
        .context("register nano_regex")?;
    conn.register_scalar_function::<NanoCidrMatchUdf>("nano_cidr_match")
        .context("register nano_cidr_match")?;
    conn.register_scalar_function::<NanoTruncUtf8Udf>("nano_trunc_utf8")
        .context("register nano_trunc_utf8")?;
    Ok(())
}

/// Recover the raw `duckdb_vector` pointer from `VScalar::invoke`'s `&mut dyn WritableVector`.
///
/// In `duckdb-1.20001.0` (`src/vscalar/mod.rs`), `scalar_func` passes `&mut output` where
/// `output: duckdb_vector` directly implements `WritableVector`. Neither `Connection` nor
/// `FlatVector` exposes raw `duckdb_connection` / `duckdb_vector` handles publicly in
/// `duckdb-1.20001.0`, so recovering the handle here lets `NanoLowerUdf` route string and
/// validity writes through our C++ `try/catch` FFI guard (`nano_duckdb_safe_*`).
///
/// Before reading the pointer bytes, we verify both `size_of_val(output)` and
/// `align_of_val(output)` match `duckdb_vector` (preventing out-of-bounds / unaligned reads if
/// `duckdb-rs` ever changes the concrete type), then verify `raw_ptr` is non-null and its
/// `duckdb_vector_get_data` matches `output.flat_vector().as_mut_ptr()`.
unsafe fn vscalar_output_vector_ptr(
    output: &mut dyn WritableVector,
) -> std::result::Result<duckdb::ffi::duckdb_vector, Box<dyn std::error::Error>> {
    let expected_size = std::mem::size_of::<duckdb::ffi::duckdb_vector>();
    let expected_align = std::mem::align_of::<duckdb::ffi::duckdb_vector>();
    let actual_size = std::mem::size_of_val(output);
    let actual_align = std::mem::align_of_val(output);
    if actual_size != expected_size || actual_align != expected_align {
        return Err(format!(
            "duckdb VScalar output layout mismatch (expected size={expected_size} align={expected_align}, got size={actual_size} align={actual_align})"
        )
        .into());
    }
    let expected_data = output.flat_vector().as_mut_ptr::<std::ffi::c_void>();
    if expected_data.is_null() {
        return Err("null output vector data pointer in VScalar callback".into());
    }
    let raw_ptr =
        std::ptr::read((output as *const dyn WritableVector).cast::<duckdb::ffi::duckdb_vector>());
    if raw_ptr.is_null() {
        return Err("null output duckdb_vector in VScalar callback".into());
    }
    let actual_data = duckdb::ffi::duckdb_vector_get_data(raw_ptr);
    if actual_data != expected_data {
        return Err(format!(
            "duckdb VScalar output representation mismatch (expected data {expected_data:?}, got {actual_data:?})"
        )
        .into());
    }
    Ok(raw_ptr)
}

struct NanoLowerUdf;

impl duckdb::vscalar::VScalar for NanoLowerUdf {
    type State = ();

    fn invoke(
        _: &(),
        input: &mut DataChunkHandle,
        output: &mut dyn WritableVector,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let len = input.len();
        if len == 0 {
            return Ok(());
        }
        let in_vec = input.flat_vector(0);
        let out_ptr = unsafe { vscalar_output_vector_ptr(output)? };
        let mut validity_writable = false;
        let mut scratch: Vec<u8> = Vec::new();
        for i in 0..len {
            if in_vec.try_row_is_null(i as u64)? {
                if !validity_writable {
                    safe_vector_ensure_validity_writable(out_ptr)?;
                    validity_writable = true;
                }
                unsafe {
                    let validity = duckdb::ffi::duckdb_vector_get_validity(out_ptr);
                    if validity.is_null() {
                        return Err(
                            "duckdb_vector_get_validity returned null after ensure_validity_writable"
                                .into(),
                        );
                    }
                    duckdb::ffi::duckdb_validity_set_row_invalid(validity, i as u64);
                }
                continue;
            }
            // SAFETY: DuckDB's `CAPIScalarFunction` flattens `input` before invoking the C
            // callback, parameter 0 is `VARCHAR` (`duckdb_string_t`), and null rows were skipped.
            let mut raw = unsafe {
                in_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let mut ds = duckdb::types::DuckString::new(&mut raw);
            let s = ds.as_str();
            if s.is_ascii() {
                if !s.bytes().any(|b| b.is_ascii_uppercase()) {
                    safe_vector_assign_string_element_len(out_ptr, i, s.as_bytes())?;
                    continue;
                }
                scratch.clear();
                scratch.extend(s.bytes().map(|b| b.to_ascii_lowercase()));
                safe_vector_assign_string_element_len(out_ptr, i, &scratch)?;
            } else {
                let lowered = s.to_lowercase();
                safe_vector_assign_string_element_len(out_ptr, i, lowered.as_bytes())?;
            }
        }
        Ok(())
    }

    fn signatures() -> Vec<duckdb::vscalar::ScalarFunctionSignature> {
        vec![duckdb::vscalar::ScalarFunctionSignature::exact(
            vec![LogicalTypeHandle::from(LogicalTypeId::Varchar)],
            LogicalTypeHandle::from(LogicalTypeId::Varchar),
        )]
    }
}

struct NanoRegexUdf;

impl duckdb::vscalar::VScalar for NanoRegexUdf {
    type State = ();

    fn invoke(
        _: &(),
        input: &mut DataChunkHandle,
        output: &mut dyn WritableVector,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let len = input.len();
        if len == 0 {
            return Ok(());
        }
        let text_vec = input.flat_vector(0);
        let pat_vec = input.flat_vector(1);
        let ci_vec = input.flat_vector(2);
        let mut out_vec = output.flat_vector();
        let out_slice = unsafe { out_vec.as_mut_slice_with_len::<bool>(len) };

        // Carbon-12 P1-7: bounded cache prevents O(N^2) linear scans and unbounded OOM
        // when `pats` varies across rows (dynamic regex column expressions), while keeping
        // constant-pattern queries zero-allocation on the hot path.
        const MAX_UDF_REGEX_CACHE: usize = 256;
        let mut cache_entries: Vec<(String, bool, crate::query::filter_eval::CompiledRegex)> =
            Vec::new();
        let mut cache_index: std::collections::HashMap<(String, bool), usize> =
            std::collections::HashMap::new();
        let mut last_idx: Option<usize> = None;

        for (i, out_slot) in out_slice.iter_mut().enumerate() {
            if text_vec.try_row_is_null(i as u64)? || pat_vec.try_row_is_null(i as u64)? {
                *out_slot = false;
                continue;
            }
            let mut raw_text = unsafe {
                text_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let mut raw_pat = unsafe {
                pat_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let ci = if ci_vec.try_row_is_null(i as u64)? {
                false
            } else {
                unsafe { ci_vec.as_mut_ptr::<u8>().add(i).read() != 0 }
            };
            let mut ds_text = duckdb::types::DuckString::new(&mut raw_text);
            let mut ds_pat = duckdb::types::DuckString::new(&mut raw_pat);
            let text_str = ds_text.as_str();
            let pat_str = ds_pat.as_str();
            let idx = if let Some(li) = last_idx.filter(|&li| {
                cache_entries
                    .get(li)
                    .is_some_and(|(p, c, _)| *c == ci && p.as_str() == pat_str.as_ref())
            }) {
                li
            } else {
                let key = (pat_str.into_owned(), ci);
                if let Some(&existing) = cache_index.get(&key) {
                    last_idx = Some(existing);
                    existing
                } else {
                    let re = crate::query::filter_eval::CompiledRegex::compile(&key.0, ci)
                        .map_err(|e| e.to_string())?;
                    if cache_entries.len() >= MAX_UDF_REGEX_CACHE {
                        cache_entries.clear();
                        cache_index.clear();
                    }
                    let new_idx = cache_entries.len();
                    cache_index.insert(key.clone(), new_idx);
                    cache_entries.push((key.0, key.1, re));
                    last_idx = Some(new_idx);
                    new_idx
                }
            };
            *out_slot = cache_entries[idx].2.is_match(&text_str);
        }
        Ok(())
    }

    fn signatures() -> Vec<duckdb::vscalar::ScalarFunctionSignature> {
        vec![duckdb::vscalar::ScalarFunctionSignature::exact(
            vec![
                LogicalTypeHandle::from(LogicalTypeId::Varchar),
                LogicalTypeHandle::from(LogicalTypeId::Varchar),
                LogicalTypeHandle::from(LogicalTypeId::Boolean),
            ],
            LogicalTypeHandle::from(LogicalTypeId::Boolean),
        )]
    }
}

/// P1-03: Dynamic CIDR membership UDF (`nano_cidr_match(a VARCHAR, b VARCHAR, auto_swap BOOLEAN)`)
/// matching Gear-1 `npl.rs` `cidr_match` / `cidrmatch` semantics bit-for-bit when the CIDR argument
/// is a runtime column/expression (e.g. `cidr_match(src_endpoint.ip, unmapped.network)`).
struct NanoCidrMatchUdf;

impl duckdb::vscalar::VScalar for NanoCidrMatchUdf {
    type State = ();

    fn invoke(
        _: &(),
        input: &mut DataChunkHandle,
        output: &mut dyn WritableVector,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let len = input.len();
        if len == 0 {
            return Ok(());
        }
        let a_vec = input.flat_vector(0);
        let b_vec = input.flat_vector(1);
        let swap_vec = input.flat_vector(2);
        let mut out_vec = output.flat_vector();
        let out_slice = unsafe { out_vec.as_mut_slice_with_len::<bool>(len) };

        for (i, out_slot) in out_slice.iter_mut().enumerate() {
            if a_vec.try_row_is_null(i as u64)? || b_vec.try_row_is_null(i as u64)? {
                *out_slot = false;
                continue;
            }
            let mut raw_a = unsafe {
                a_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let mut raw_b = unsafe {
                b_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let auto_swap = if swap_vec.try_row_is_null(i as u64)? {
                false
            } else {
                unsafe { swap_vec.as_mut_ptr::<u8>().add(i).read() != 0 }
            };
            let mut ds_a = duckdb::types::DuckString::new(&mut raw_a);
            let mut ds_b = duckdb::types::DuckString::new(&mut raw_b);
            let a_str = ds_a.as_str();
            let b_str = ds_b.as_str();
            let (ip_str, cidr_str) =
                if auto_swap && a_str.contains('/') && !b_str.contains('/') {
                    (b_str.as_ref(), a_str.as_ref())
                } else {
                    (a_str.as_ref(), b_str.as_ref())
                };
            *out_slot =
                parse_ip_cidr(cidr_str).is_some_and(|cidr| crate::query::npl::ip_str_in_cidr(ip_str, cidr));
        }
        Ok(())
    }

    fn signatures() -> Vec<duckdb::vscalar::ScalarFunctionSignature> {
        vec![duckdb::vscalar::ScalarFunctionSignature::exact(
            vec![
                LogicalTypeHandle::from(LogicalTypeId::Varchar),
                LogicalTypeHandle::from(LogicalTypeId::Varchar),
                LogicalTypeHandle::from(LogicalTypeId::Boolean),
            ],
            LogicalTypeHandle::from(LogicalTypeId::Boolean),
        )]
    }
}

/// P1-19: UTF-8 byte-boundary truncation UDF (`nano_trunc_utf8(s VARCHAR) -> VARCHAR`) matching
/// Gear-1 `gear1_ext_aggs::truncate_utf8_bytes(s, 2048)` bit-for-bit (never splits multibyte
/// codepoints and enforces exact 2,048-byte rather than 2,048-char ceiling).
struct NanoTruncUtf8Udf;

impl duckdb::vscalar::VScalar for NanoTruncUtf8Udf {
    type State = ();

    fn invoke(
        _: &(),
        input: &mut DataChunkHandle,
        output: &mut dyn WritableVector,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let len = input.len();
        if len == 0 {
            return Ok(());
        }
        let in_vec = input.flat_vector(0);
        let out_ptr = unsafe { vscalar_output_vector_ptr(output)? };
        let mut validity_writable = false;
        for i in 0..len {
            if in_vec.try_row_is_null(i as u64)? {
                if !validity_writable {
                    safe_vector_ensure_validity_writable(out_ptr)?;
                    validity_writable = true;
                }
                unsafe {
                    let validity = duckdb::ffi::duckdb_vector_get_validity(out_ptr);
                    if validity.is_null() {
                        return Err(
                            "duckdb_vector_get_validity returned null after ensure_validity_writable"
                                .into(),
                        );
                    }
                    duckdb::ffi::duckdb_validity_set_row_invalid(validity, i as u64);
                }
                continue;
            }
            let mut raw = unsafe {
                in_vec
                    .as_mut_ptr::<duckdb::ffi::duckdb_string_t>()
                    .add(i)
                    .read()
            };
            let mut ds = duckdb::types::DuckString::new(&mut raw);
            let s = ds.as_str();
            let mut end = s.len().min(DUCKDB_VALUES_MAX_ITEM_BYTES);
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            safe_vector_assign_string_element_len(out_ptr, i, &s.as_bytes()[..end])?;
        }
        Ok(())
    }

    fn signatures() -> Vec<duckdb::vscalar::ScalarFunctionSignature> {
        vec![duckdb::vscalar::ScalarFunctionSignature::exact(
            vec![LogicalTypeHandle::from(LogicalTypeId::Varchar)],
            LogicalTypeHandle::from(LogicalTypeId::Varchar),
        )]
    }
}

/// Round 3 #8 equality in SQL, the same rule as [`crate::query::filter_eval::semantic_eq`]:
/// numeric when both sides are finite numbers (exact for integers), else case-insensitive text.
/// R3-a4-1: a text value counts as an integer only if it is `[+-]?[0-9]+` and as a double only
/// if it is a plain decimal / exponent literal (what Rust's parsers accept). DuckDB's own
/// TRY_CAST rounds `5.4` to HUGEINT 5 and accepts `0x10` and `1_000`, which made `| sort` /
/// `stats` / `eval` + `where` match different rows than the same filter on Gear-1.
fn duckdb_semantic_eq_sql(lhs_expr: &str, value: &str) -> String {
    let lit = sql_string_lit(value);
    let text = format!("(nano_lower({lhs_expr}) = nano_lower({lit}))");
    match parse_numeric_lit(value) {
        Some(NumericLit::Int(ri)) => format!(
            "(CASE WHEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) IS NOT NULL \
             THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) = CAST({ri} AS HUGEINT) \
             WHEN isfinite((CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
             THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) = CAST({ri} AS DOUBLE) \
             ELSE COALESCE({text}, FALSE) END)"
        ),
        Some(NumericLit::Float(rf)) => format!(
            "(CASE WHEN isfinite((CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
             THEN (CASE WHEN regexp_full_match(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({lhs_expr}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) = {rf:?} \
             ELSE COALESCE({text}, FALSE) END)"
        ),
        None => text,
    }
}

/// Returns `true` iff every stage and nested aggregate/eval expression in `plan` compiles cleanly
/// to Gear-2 DuckDB SQL without translation failure (P1-03).
///
/// Used by Gear-1's proactive high-state bypass so expressions supported natively in Gear-1 but
/// rejected by DuckDB SQL translation (e.g. dynamic `date_trunc` units) are NEVER silently
/// bypassed into Gear-2 DuckDB.
pub fn plan_supported_by_gear2_duckdb(plan: &OptimizedNplPlan) -> bool {
    let mut cols: BTreeSet<String> = plan.required_columns.clone();
    cols.insert("event_time_ms".to_string());
    let input_cols: Vec<String> = cols.into_iter().collect();
    compile_stages_to_duckdb_sql("_ocsf_probe", &input_cols, &plan.stages).is_ok()
}

/// Compile a pipeline of post-scan nPL stages into chained DuckDB SQL CTEs.
pub fn compile_stages_to_duckdb_sql(
    base_table: &str,
    input_cols: &[String],
    stages: &[PipeStage],
) -> Result<String> {
    let (sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
        &quote_ident(base_table),
        input_cols,
        &HashMap::new(),
        &HashSet::new(),
        stages,
        &BTreeMap::new(),
    )?;
    Ok(sql)
}

/// Maximum distinct/ordered elements retained per group by `values()` / `list()` in Gear-2
/// DuckDB (aligned 1:1 with Gear-1 `GEAR1_VALUES_LIST_MAX_ITEMS` and `pipes.rs`).
const DUCKDB_VALUES_MAX_ITEMS: usize = 100;
/// Maximum UTF-8 byte length retained per element by `values()` / `list()` in Gear-2 DuckDB
/// (aligned 1:1 with Gear-1 `GEAR1_VALUES_LIST_MAX_ITEM_BYTES`, P1-19).
pub const DUCKDB_VALUES_MAX_ITEM_BYTES: usize = 2048;
/// Maximum serialized UTF-8 byte budget per group cell (including 2-byte `", "` separators) for
/// `values()` / `list()` in Gear-2 DuckDB (aligned 1:1 with Gear-1 `GEAR1_VALUES_LIST_MAX_CELL_BYTES`,
/// P1-19).
pub const DUCKDB_VALUES_MAX_CELL_BYTES: usize = 16 * 1024;

/// Wrap a `VARCHAR[]` list aggregate expression (already `<= 100` non-empty items, each truncated
/// to `<= 2048` UTF-8 bytes via `nano_trunc_utf8`) so the retained prefix obeys the exact same
/// 16 KiB cell byte budget (including 2-byte `", "` separators) as Gear-1's
/// `BoundedStringSeq::finalize` (P1-19).
pub fn duckdb_cap_list_cell_sql(list_expr: &str) -> String {
    format!(
        "list_transform([{list_expr}], lambda __l: \
         CASE \
           WHEN len(__l) = 0 THEN CAST([] AS VARCHAR[]) \
           WHEN (list_sum(list_transform(__l, lambda __x: strlen(__x) + 2)) - 2) <= {DUCKDB_VALUES_MAX_CELL_BYTES} THEN __l \
           ELSE CAST(list_transform(\
             list_filter(\
               range(1, len(__l) + 1), \
               lambda __i: (list_sum(list_transform(list_slice(__l, 1, __i), lambda __x: strlen(__x) + 2)) - 2) <= {DUCKDB_VALUES_MAX_CELL_BYTES}\
             ), \
             lambda __i: __l[__i]\
           ) AS VARCHAR[]) \
         END)[1]"
    )
}

/// Columns whose high-cardinality wide text payloads (`raw_data`, `message`, `cmd_line`,
/// `url_string`, `user_agent`, `file.path`, `unmapped_tail`, `evidences`) benefit from bounded
/// `min(DISTINCT v, 100)` on 1-stage fallback paths (where non-decomposable aggs like
/// `median()`/`stdev()` disable the 2-stage spillable `GROUP BY` + `ROW_NUMBER()` rewrite).
#[inline]
fn is_wide_values_col(col: &str) -> bool {
    let trimmed = col.trim_start_matches('_');
    matches!(
        trimmed,
        "raw"
            | "raw_data"
            | "message"
            | "unmapped_tail"
            | "unmapped_json"
            | "evidences"
            | "cmd_line"
            | "url_string"
            | "user_agent"
            | "file.path"
    ) || trimmed.ends_with(".cmd_line")
        || trimmed.ends_with(".url_string")
        || trimmed.ends_with(".user_agent")
        || trimmed.ends_with(".file.path")
}

/// Choose an internal column/CTE alias prefix guaranteed not to collide (case-insensitively,
/// matching DuckDB's identifier binder) with any column name in `used_names`.
fn choose_internal_prefix<'a>(used_names: impl IntoIterator<Item = &'a str>) -> String {
    let lower_used: Vec<String> = used_names
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut pfx = "__nano_s2_".to_string();
    while lower_used.iter().any(|u| u.starts_with(&pfx)) {
        pfx.push('_');
    }
    pfx
}

#[inline]
fn values_item_sql(col: &str) -> String {
    format!(
        "NULLIF(nano_trunc_utf8(COALESCE(CAST({} AS VARCHAR), '')), '')",
        quote_ident(col)
    )
}

fn agg_func_uses_list(func: &AggFunc) -> bool {
    match func {
        AggFunc::List(_)
        | AggFunc::EvalArg {
            kind: EvalAggKind::List,
            ..
        } => true,
        AggFunc::Filtered { inner, .. } => agg_func_uses_list(inner),
        _ => false,
    }
}

fn agg_has_non_2stage_extended(aggs: &[AggSpec]) -> bool {
    aggs.iter().any(|a| {
        !matches!(
            a.func,
            AggFunc::Count
                | AggFunc::CountField(_)
                | AggFunc::CountEval(_)
                | AggFunc::Sum(_)
                | AggFunc::Avg(_)
                | AggFunc::Min(_)
                | AggFunc::Max(_)
                | AggFunc::Range(_)
                | AggFunc::DistinctCount(_)
                | AggFunc::EstDistinctCount(_)
                | AggFunc::Values(_)
        )
    })
}

fn agg_has_spillable_dc_or_values(aggs: &[AggSpec]) -> bool {
    !agg_has_non_2stage_extended(aggs)
        && aggs
            .iter()
            .any(|a| matches!(a.func, AggFunc::DistinctCount(_) | AggFunc::Values(_)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SpillableDistinctTarget<'a> {
    Dc(&'a str),
    Val(&'a str),
}

impl<'a> SpillableDistinctTarget<'a> {
    fn col_alias(self, pfx: &str, idx: usize) -> String {
        match self {
            Self::Dc(_) => format!("{pfx}dc_{idx}"),
            Self::Val(_) => format!("{pfx}val_{idx}"),
        }
    }

    fn expr_sql(self, cur_types: &HashMap<String, DataType>) -> String {
        match self {
            Self::Dc(f) => non_empty_value_sql(f, cur_types),
            Self::Val(f) => values_item_sql(f),
        }
    }
}

/// Compile a `stats` / `timechart` / `eventstats` aggregation into DuckDB SQL, automatically
/// applying an out-of-core spillable 2-stage radix `GROUP BY` rewrite for ALL `dc(x)` and
/// `values(x)` shapes:
/// - `group_specs`: `(output_col_name, prep_expr_sql)` pairs (allowing `Timechart` to compute
///   `"_time_bucket_ms"` cleanly in `_dc_prep` even if `prev_rel` already carries a stale
///   `"_time_bucket_ms"` column).
/// - Single non-`by` `dc(x)` or `values(x)`: 2-stage radix `GROUP BY (by..., target_0)` over a
///   narrow `_dc_prep` projection, with spillable `ROW_NUMBER() <= 100` applied ONLY for `Val`.
/// - Multi-`dc()` / `values()`: per-branch `UNION ALL` over a narrow local
///   `WITH "{pfx}prep" AS MATERIALIZED (...)` (which DuckDB executes via `PipelineBroadcastExchange`
///   in `STREAMING_FANOUT` mode with `scans = 1` and zero raw-row buffering, while formally
///   forbidding `CTEInlining` from ever duplicating `ocsf_stream_arrow` even under outer `LIMIT`).
///   Non-distinct aggs run ONLY in Branch 0, and `CASE WHEN ROW_NUMBER() <= 100 ...` +
///   `WHERE val IS NOT NULL` runs STRICTLY inside each `values()` branch so `PhysicalWindow`
///   never sorts `dc()` rows or triggers `TopNWindowElimination` into `arg_min_nulls_last`.
/// - `dc(g)` / `values(g)` where `g` is already in `by`: single-stage non-empty check.
fn compile_spillable_stats_sql(
    prev_rel: &str,
    aggs: &[AggSpec],
    group_specs: &[(String, String)],
    cur_cols: &[String],
    cur_types: &HashMap<String, DataType>,
) -> Result<String> {
    let mut unique_by_idents: Vec<String> = Vec::with_capacity(group_specs.len());
    let mut unique_by_group_exprs: Vec<String> = Vec::with_capacity(group_specs.len());
    let mut seen_by: HashSet<&str> = HashSet::with_capacity(group_specs.len());
    let mut unique_group_specs: Vec<(&str, &str)> = Vec::with_capacity(group_specs.len());

    for (name, prep_expr) in group_specs {
        let q = quote_ident(name);
        if seen_by.insert(name.as_str()) {
            unique_by_idents.push(q);
            unique_by_group_exprs.push(prep_expr.clone());
            unique_group_specs.push((name.as_str(), prep_expr.as_str()));
        }
    }

    let use_2stage = agg_has_spillable_dc_or_values(aggs);
    if !use_2stage {
        let grouped = !unique_by_idents.is_empty();
        // R2-10: When ANY aggregation uses `list()`, preserve the EXACT upstream incoming order
        // (ascending, descending from `| sort -event_time_ms`, equal timestamps, and NULLs!) by
        // attaching a streaming monotonic ordinal `ROW_NUMBER() OVER ()` to `prev_rel` and ordering
        // the bounded O(100) `arg_min(v, ord, 100)` aggregate by that ordinal!
        let has_list = aggs.iter().any(|a| agg_func_uses_list(&a.func));
        let (effective_rel, list_ord_col_q): (String, Option<String>) = if has_list {
            let pfx = choose_internal_prefix(
                cur_cols
                    .iter()
                    .map(String::as_str)
                    .chain(group_specs.iter().map(|(n, _)| n.as_str()))
                    .chain(aggs.iter().map(|a| a.alias.as_str())),
            );
            let ord_q = quote_ident(&format!("{pfx}list_ord"));
            (
                format!("(SELECT *, ROW_NUMBER() OVER () AS {ord_q} FROM {prev_rel}) AS \"_list_ord_src\""),
                Some(ord_q),
            )
        } else {
            (prev_rel.to_string(), None)
        };
        let mut proj: Vec<String> = Vec::with_capacity(unique_group_specs.len() + aggs.len());
        for &(name, prep_expr) in &unique_group_specs {
            let q = quote_ident(name);
            if prep_expr == q {
                proj.push(q);
            } else {
                proj.push(format!("{prep_expr} AS {q}"));
            }
        }
        for a in aggs {
            let agg_sql = agg_func_to_duckdb_sql_with_opts(
                &a.func,
                cur_types,
                None,
                grouped,
                list_ord_col_q.as_deref(),
            )?;
            proj.push(format!("{agg_sql} AS {}", quote_ident(&a.alias)));
        }
        return Ok(if unique_by_group_exprs.is_empty() {
            format!("SELECT {} FROM {effective_rel}", proj.join(", "))
        } else {
            format!(
                "SELECT {} FROM {effective_rel} GROUP BY {}",
                proj.join(", "),
                unique_by_group_exprs.join(", ")
            )
        });
    }

    // Collect deduplicated non-`by` distinct/values targets, placing `Dc` targets BEFORE `Val`
    // targets so whenever any `dc()` is present Branch 0 is a `Dc` branch (never entering
    // `PhysicalWindow`) and every `values()` branch (`j >= 1`) ranks strictly over its own
    // non-null distinct rows via `PhysicalWindow` (`ROW_NUMBER() <= 100`).
    let mut dc_targets: Vec<SpillableDistinctTarget<'_>> = Vec::new();
    let mut val_targets: Vec<SpillableDistinctTarget<'_>> = Vec::new();
    let mut seen_targets: HashSet<SpillableDistinctTarget<'_>> = HashSet::new();
    for a in aggs {
        match &a.func {
            AggFunc::DistinctCount(f) | AggFunc::EstDistinctCount(f)
                if !seen_by.contains(f.as_str()) =>
            {
                let t = SpillableDistinctTarget::Dc(f.as_str());
                if seen_targets.insert(t) {
                    dc_targets.push(t);
                }
            }
            AggFunc::Values(f) if !seen_by.contains(f.as_str()) => {
                let t = SpillableDistinctTarget::Val(f.as_str());
                if seen_targets.insert(t) {
                    val_targets.push(t);
                }
            }
            _ => {}
        }
    }
    let mut targets: Vec<SpillableDistinctTarget<'_>> =
        Vec::with_capacity(dc_targets.len() + val_targets.len());
    targets.extend(dc_targets);
    targets.extend(val_targets);
    let target_index: HashMap<SpillableDistinctTarget<'_>, usize> = targets
        .iter()
        .enumerate()
        .map(|(idx, &t)| (t, idx))
        .collect();

    // Case 0: All `dc(g)` / `values(g)` target columns are already present in `by`:
    // single-stage `GROUP BY` (zero distinct hash table!).
    if targets.is_empty() {
        let mut proj: Vec<String> = Vec::with_capacity(unique_group_specs.len() + aggs.len());
        for &(name, prep_expr) in &unique_group_specs {
            let q = quote_ident(name);
            if prep_expr == q {
                proj.push(q);
            } else {
                proj.push(format!("{prep_expr} AS {q}"));
            }
        }
        let by_expr_for = |f: &str| -> Option<&str> {
            unique_group_specs
                .iter()
                .find(|(n, _)| *n == f)
                .map(|(_, e)| *e)
        };
        for a in aggs {
            match &a.func {
                AggFunc::DistinctCount(f) | AggFunc::EstDistinctCount(f) => {
                    let dc_expr = match by_expr_for(f) {
                        Some(e) if e != quote_ident(f) => e.to_string(),
                        _ => non_empty_value_sql(f, cur_types),
                    };
                    proj.push(format!(
                        "CAST(CASE WHEN MAX({dc_expr}) IS NOT NULL THEN 1 ELSE 0 END AS BIGINT) AS {}",
                        quote_ident(&a.alias)
                    ));
                }
                AggFunc::Values(f) => {
                    let v_expr = match by_expr_for(f) {
                        Some(e) if e != quote_ident(f) => format!(
                            "NULLIF(nano_trunc_utf8(COALESCE(CAST(({e}) AS VARCHAR), '')), '')"
                        ),
                        _ => values_item_sql(f),
                    };
                    proj.push(format!(
                        "CASE WHEN MAX({v_expr}) IS NOT NULL THEN CAST([MAX({v_expr})] AS VARCHAR[]) ELSE CAST([] AS VARCHAR[]) END AS {}",
                        quote_ident(&a.alias)
                    ));
                }
                other => {
                    let agg_sql =
                        agg_func_to_duckdb_sql_with_opts(other, cur_types, None, true, None)?;
                    proj.push(format!("{agg_sql} AS {}", quote_ident(&a.alias)));
                }
            }
        }
        return Ok(format!(
            "SELECT {} FROM {prev_rel} GROUP BY {}",
            proj.join(", "),
            unique_by_group_exprs.join(", ")
        ));
    }

    // Derive a collision-free internal prefix against ALL input columns, `by` keys, and agg aliases.
    let pfx = choose_internal_prefix(
        cur_cols
            .iter()
            .map(String::as_str)
            .chain(group_specs.iter().map(|(n, _)| n.as_str()))
            .chain(aggs.iter().map(|a| a.alias.as_str())),
    );

    // Project ONLY the narrow `by` columns, distinct targets, and pre-evaluated non-distinct
    // agg inputs into `_dc_prep` so every expression (including `CountEval` array/keyword filters)
    // is evaluated once against `prev_rel` with zero column-name collisions!
    let mut prep_cols: Vec<String> = Vec::new();
    for &(name, prep_expr) in &unique_group_specs {
        let q = quote_ident(name);
        if prep_expr == q {
            prep_cols.push(q);
        } else {
            prep_cols.push(format!("{prep_expr} AS {q}"));
        }
    }
    let target_col_qs: Vec<String> = targets
        .iter()
        .enumerate()
        .map(|(j, &t)| {
            let t_q = quote_ident(&t.col_alias(&pfx, j));
            let t_expr = t.expr_sql(cur_types);
            prep_cols.push(format!("{t_expr} AS {t_q}"));
            t_q
        })
        .collect();

    let multi_target = targets.len() >= 2;
    let b_q = quote_ident(&format!("{pfx}b"));
    let gate_b0 = |col_q: &str| -> String {
        if multi_target {
            format!("CASE WHEN {b_q} = 0 THEN {col_q} END")
        } else {
            col_q.to_string()
        }
    };

    // Unified partial-aggregate (Branch 0) & outer-rollup builder shared across Case 1 and Case 2!
    let mut b0_agg_exprs: Vec<(String, String)> = Vec::new(); // (agg_sql, alias_q)
    let mut outer_proj = unique_by_idents.clone();

    for (i, a) in aggs.iter().enumerate() {
        let alias_q = quote_ident(&a.alias);
        let tmp_q = quote_ident(&format!("{pfx}agg_{i}"));
        match &a.func {
            AggFunc::Count => {
                b0_agg_exprs.push(("COUNT(*)".to_string(), tmp_q.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS BIGINT), 0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
            }
            AggFunc::CountField(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                prep_cols.push(format!(
                    "(COALESCE(CAST({} AS VARCHAR), '') <> '') AS {in_q}",
                    quote_ident(f)
                ));
                b0_agg_exprs.push((format!("COUNT(*) FILTER (WHERE {in_q})"), tmp_q.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS BIGINT), 0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
            }
            AggFunc::CountEval(expr) => {
                let pred_sql = filter_expr_to_duckdb_sql(expr)?;
                let cond_q = quote_ident(&format!("{pfx}cond_{i}"));
                prep_cols.push(format!("COALESCE({pred_sql}, FALSE) AS {cond_q}"));
                b0_agg_exprs.push((format!("COUNT(*) FILTER (WHERE {cond_q})"), tmp_q.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS BIGINT), 0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
            }
            AggFunc::Sum(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let num_expr = col_as_double_sql(f, cur_types);
                prep_cols.push(format!("{num_expr} AS {in_q}"));
                b0_agg_exprs.push((format!("SUM({in_q})"), tmp_q.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) AS DOUBLE), 0.0) AS {alias_q}",
                    gate_b0(&tmp_q)
                ));
            }
            AggFunc::Avg(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let tmp_s = quote_ident(&format!("{pfx}agg_{i}_s"));
                let tmp_c = quote_ident(&format!("{pfx}agg_{i}_c"));
                let num_expr = col_as_double_sql(f, cur_types);
                prep_cols.push(format!("{num_expr} AS {in_q}"));
                b0_agg_exprs.push((format!("SUM({in_q})"), tmp_s.clone()));
                b0_agg_exprs.push((format!("COUNT({in_q})"), tmp_c.clone()));
                outer_proj.push(format!(
                    "COALESCE(CAST(SUM({}) / NULLIF(SUM({}), 0) AS DOUBLE), 0.0) AS {alias_q}",
                    gate_b0(&tmp_s),
                    gate_b0(&tmp_c),
                ));
            }
            AggFunc::Min(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let mm_expr = non_empty_value_sql(f, cur_types);
                prep_cols.push(format!("{mm_expr} AS {in_q}"));
                b0_agg_exprs.push((format!("MIN({in_q})"), tmp_q.clone()));
                outer_proj.push(format!("MIN({}) AS {alias_q}", gate_b0(&tmp_q)));
            }
            AggFunc::Max(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let mm_expr = non_empty_value_sql(f, cur_types);
                prep_cols.push(format!("{mm_expr} AS {in_q}"));
                b0_agg_exprs.push((format!("MAX({in_q})"), tmp_q.clone()));
                outer_proj.push(format!("MAX({}) AS {alias_q}", gate_b0(&tmp_q)));
            }
            AggFunc::Range(f) => {
                let in_q = quote_ident(&format!("{pfx}in_{i}"));
                let tmp_hi = quote_ident(&format!("{pfx}agg_{i}_hi"));
                let tmp_lo = quote_ident(&format!("{pfx}agg_{i}_lo"));
                let num_expr = col_as_double_sql(f, cur_types);
                prep_cols.push(format!("{num_expr} AS {in_q}"));
                b0_agg_exprs.push((format!("MAX({in_q})"), tmp_hi.clone()));
                b0_agg_exprs.push((format!("MIN({in_q})"), tmp_lo.clone()));
                outer_proj.push(format!(
                    "CAST((MAX({}) - MIN({})) AS DOUBLE) AS {alias_q}",
                    gate_b0(&tmp_hi),
                    gate_b0(&tmp_lo),
                ));
            }
            AggFunc::DistinctCount(f) | AggFunc::EstDistinctCount(f) => {
                if let Some(&j) = target_index.get(&SpillableDistinctTarget::Dc(f.as_str())) {
                    let dc_q = &target_col_qs[j];
                    if multi_target {
                        outer_proj.push(format!(
                            "CAST(COUNT(CASE WHEN {b_q} = {j} THEN {dc_q} END) AS BIGINT) AS {alias_q}"
                        ));
                    } else {
                        outer_proj.push(format!("CAST(COUNT({dc_q}) AS BIGINT) AS {alias_q}"));
                    }
                } else {
                    let by_dc_expr = non_empty_value_sql(f, cur_types);
                    outer_proj.push(format!(
                        "CAST(CASE WHEN MAX({}) IS NOT NULL THEN 1 ELSE 0 END AS BIGINT) AS {alias_q}",
                        gate_b0(&by_dc_expr)
                    ));
                }
            }
            AggFunc::Values(f) => {
                if let Some(&j) = target_index.get(&SpillableDistinctTarget::Val(f.as_str())) {
                    let val_q = &target_col_qs[j];
                    let raw_list = if multi_target {
                        format!(
                            "COALESCE(list({val_q} ORDER BY {val_q}) FILTER (WHERE {b_q} = {j} AND {val_q} IS NOT NULL), CAST([] AS VARCHAR[]))"
                        )
                    } else {
                        format!(
                            "COALESCE(list({val_q} ORDER BY {val_q}) FILTER (WHERE {val_q} IS NOT NULL), CAST([] AS VARCHAR[]))"
                        )
                    };
                    let capped = duckdb_cap_list_cell_sql(&raw_list);
                    outer_proj.push(format!("{capped} AS {alias_q}"));
                } else {
                    let by_val_expr = values_item_sql(f);
                    let gated = gate_b0(&by_val_expr);
                    outer_proj.push(format!(
                        "CASE WHEN MAX({gated}) IS NOT NULL THEN CAST([MAX({gated})] AS VARCHAR[]) ELSE CAST([] AS VARCHAR[]) END AS {alias_q}"
                    ));
                }
            }
            _ => unreachable!("extended aggs bypass 2-stage DC/Values rewrite"),
        }
    }

    let part_clause = if unique_by_idents.is_empty() {
        String::new()
    } else {
        format!("PARTITION BY {} ", unique_by_idents.join(", "))
    };
    let outer_group = if unique_by_idents.is_empty() {
        String::new()
    } else {
        format!(" GROUP BY {}", unique_by_idents.join(", "))
    };

    // Helper to build Branch 0 (handles target 0 + all partial non-distinct aggs; preserves
    // all-NULL groups and 100% of row counts even when target 0 is `Val`).
    let build_branch0 = |src_rel: &str, emit_branch_tag: bool| -> String {
        let t0_q = &target_col_qs[0];
        let mut inner_proj = unique_by_idents.clone();
        inner_proj.push(t0_q.clone());
        let mut inner_group = unique_by_idents.clone();
        inner_group.push(t0_q.clone());
        for (agg_sql, agg_q) in &b0_agg_exprs {
            inner_proj.push(format!("{agg_sql} AS {agg_q}"));
        }

        let b0_core = format!(
            "SELECT {} FROM {src_rel} GROUP BY {}",
            inner_proj.join(", "),
            inner_group.join(", "),
        );

        let b0_final_proj = |t0_expr: String| -> Vec<String> {
            let mut p = unique_by_idents.clone();
            if emit_branch_tag {
                p.push(format!("0 AS {b_q}"));
            }
            p.push(format!("{t0_expr} AS {t0_q}"));
            if emit_branch_tag {
                for (j, t_q) in target_col_qs.iter().enumerate().skip(1) {
                    if matches!(targets[j], SpillableDistinctTarget::Val(_)) {
                        p.push(format!("CAST(NULL AS VARCHAR) AS {t_q}"));
                    } else {
                        p.push(format!("NULL AS {t_q}"));
                    }
                }
            }
            for (_, agg_q) in &b0_agg_exprs {
                p.push(agg_q.clone());
            }
            p
        };

        if matches!(targets[0], SpillableDistinctTarget::Val(_)) {
            // Rank strictly within Branch 0 and null out entries > DUCKDB_VALUES_MAX_ITEMS while
            // keeping all partial non-distinct aggs (`COUNT`, `SUM`, `MIN`, `MAX`, ...) intact!
            let rn_q = quote_ident(&format!("{pfx}rn"));
            let proj = b0_final_proj(format!(
                "CASE WHEN {t0_q} IS NOT NULL AND {rn_q} <= {DUCKDB_VALUES_MAX_ITEMS} THEN {t0_q} ELSE CAST(NULL AS VARCHAR) END"
            ));
            format!(
                "SELECT {} FROM (SELECT *, CASE WHEN {t0_q} IS NOT NULL THEN ROW_NUMBER() OVER ({part_clause}ORDER BY {t0_q} ASC NULLS LAST) ELSE NULL END AS {rn_q} FROM ({b0_core}) AS \"_dc_b0\") AS \"_dc_b0_rn\"",
                proj.join(", "),
            )
        } else if emit_branch_tag {
            let proj = b0_final_proj(t0_q.clone());
            format!(
                "SELECT {} FROM ({b0_core}) AS \"_dc_b0\"",
                proj.join(", "),
            )
        } else {
            b0_core
        }
    };

    if !multi_target {
        let prep_rel = format!(
            "(SELECT {} FROM {prev_rel}) AS \"_dc_prep\"",
            prep_cols.join(", ")
        );
        let stage1_body = build_branch0(&prep_rel, false);
        return Ok(format!(
            "SELECT {} FROM ({stage1_body}) AS \"_dc_stage1\"{outer_group}",
            outer_proj.join(", "),
        ));
    }

    // Multi-target (`targets.len() >= 2`): local `WITH "{pfx}prep" AS MATERIALIZED (...)` feeds
    // independent per-branch `GROUP BY` subqueries via DuckDB `PipelineBroadcastExchange`
    // (`STREAMING_FANOUT`, `scans = 1`, zero raw-row buffering), with spillable `ROW_NUMBER() <= 100`
    // isolated STRICTLY inside each `values()` branch!
    let prep_cte_q = quote_ident(&format!("{pfx}prep"));
    let mut branches: Vec<String> = Vec::with_capacity(targets.len());
    branches.push(build_branch0(&prep_cte_q, true));

    for (j, &t) in targets.iter().enumerate().skip(1) {
        let tj_q = &target_col_qs[j];
        let mut sel = unique_by_idents.clone();
        sel.push(format!("{j} AS {b_q}"));
        for (k, tk_q) in target_col_qs.iter().enumerate() {
            if k == j {
                sel.push(tk_q.clone());
            } else if matches!(targets[k], SpillableDistinctTarget::Val(_)) {
                sel.push(format!("CAST(NULL AS VARCHAR) AS {tk_q}"));
            } else {
                sel.push(format!("NULL AS {tk_q}"));
            }
        }
        for (_, agg_q) in &b0_agg_exprs {
            sel.push(format!("NULL AS {agg_q}"));
        }

        let mut gb = unique_by_idents.clone();
        gb.push(tj_q.clone());
        match t {
            SpillableDistinctTarget::Dc(_) => {
                branches.push(format!(
                    "SELECT {} FROM {prep_cte_q} WHERE {tj_q} IS NOT NULL GROUP BY {}",
                    sel.join(", "),
                    gb.join(", "),
                ));
            }
            SpillableDistinctTarget::Val(_) => {
                // Keep the rank truncation inside `CASE WHEN ROW_NUMBER() <= MAX THEN val ELSE
                // NULL END` followed by `WHERE val IS NOT NULL` (rather than `QUALIFY ROW_NUMBER()
                // <= MAX`) so DuckDB's `TopNWindowElimination` optimizer does NOT rewrite our
                // spillable `PhysicalWindow` back into `arg_min_nulls_last(..., 100)`
                // (`MinMaxNState`, ~2.5 KiB/group non-spillable heap allocation that OOMs past
                // ~100k groups!).
                let mut inner_sel = unique_by_idents.clone();
                inner_sel.push(tj_q.clone());
                let mut rn_proj = unique_by_idents.clone();
                rn_proj.push(format!(
                    "CASE WHEN ROW_NUMBER() OVER ({part_clause}ORDER BY {tj_q} ASC NULLS LAST) <= {DUCKDB_VALUES_MAX_ITEMS} THEN {tj_q} ELSE CAST(NULL AS VARCHAR) END AS {tj_q}"
                ));
                branches.push(format!(
                    "SELECT {} FROM (SELECT {} FROM (SELECT {} FROM {prep_cte_q} WHERE {tj_q} IS NOT NULL GROUP BY {}) AS \"_dc_b{j}_g\") AS \"_dc_b{j}\" WHERE {tj_q} IS NOT NULL",
                    sel.join(", "),
                    rn_proj.join(", "),
                    inner_sel.join(", "),
                    gb.join(", "),
                ));
            }
        }
    }

    Ok(format!(
        "SELECT {} FROM (WITH {prep_cte_q} AS MATERIALIZED (SELECT {} FROM {prev_rel}) {}) AS \"_dc_stage1\"{outer_group}",
        outer_proj.join(", "),
        prep_cols.join(", "),
        branches.join(" UNION ALL "),
    ))
}

fn compile_stages_to_duckdb_sql_and_cols_over_relation(
    base_rel_sql: &str,
    input_cols: &[String],
    input_col_types: &HashMap<String, DataType>,
    input_array_leaves: &HashSet<String>,
    stages: &[PipeStage],
    right_schemas: &BTreeMap<String, Vec<(String, DataType)>>,
) -> Result<(String, Vec<String>, HashSet<String>)> {
    let base_is_subquery = base_rel_sql.starts_with('(');
    if stages.is_empty() {
        let visible_names: Vec<String> = input_cols
            .iter()
            .filter(|c| !is_internal_helper_col(c))
            .cloned()
            .collect();
        let visible: Vec<String> = visible_names.iter().map(|c| quote_ident(c)).collect();
        let from_clause = if base_is_subquery {
            format!("{base_rel_sql} AS \"_base\"")
        } else {
            base_rel_sql.to_string()
        };
        if !visible.is_empty() && visible.len() < input_cols.len() {
            return Ok((
                format!("SELECT {} FROM {from_clause}", visible.join(", ")),
                visible_names,
                input_array_leaves.clone(),
            ));
        }
        return Ok((
            format!("SELECT * FROM {from_clause}"),
            visible_names,
            input_array_leaves.clone(),
        ));
    }

    let mut ctes: Vec<String> = Vec::new();
    let mut stream_materialized = !base_rel_sql.contains(STREAM_ARROW_VTAB_NAME);
    let mut prev_rel = if base_is_subquery {
        ctes.push(format!("\"_base\" AS {base_rel_sql}"));
        "\"_base\"".to_string()
    } else {
        base_rel_sql.to_string()
    };
    let mut cur_cols: Vec<String> = input_cols.to_vec();
    let mut cur_types: HashMap<String, DataType> = input_col_types.clone();
    let mut cur_array_leaves: HashSet<String> = input_array_leaves.clone();

    let mut idx = 0usize;
    while idx < stages.len() {
        let stage = &stages[idx];
        let cte_name = format!("_s{idx}");
        let cte_q = quote_ident(&cte_name);

        // Lazily materialize the one-shot Arrow pull stream right BEFORE the first stage that
        // references `prev_rel` more than once (`Eventstats` companion CTE + self-join). Upgrading
        // the latest CTE (e.g. `_s0` after `head N` or `where ...`) instead of eagerly
        // materializing `_stream_src` at stage 0 ensures `* | head 1000 | eventstats ...` pulls
        // and materializes only 1,000 rows instead of draining the entire dataset first.
        // Single-reference `Stats` and `Timechart` stages (including 2-stage per-branch
        // `UNION ALL` over a narrow local streaming-fanout CTE and multi-`COUNT(DISTINCT)`)
        // execute in a single streaming pass over `ocsf_stream_arrow` (`scans=1` with
        // `window_self_join` disabled), so they must NOT materialize raw rows into
        // `"_stream_src" AS MATERIALIZED`.
        let stage_needs_materialized_input = matches!(stage, PipeStage::Eventstats { .. });
        if stage_needs_materialized_input && !stream_materialized {
            let mut upgraded = false;
            if let Some(last_cte) = ctes.last_mut() {
                let expected_prefix = format!("{prev_rel} AS (");
                if last_cte.starts_with(&expected_prefix) {
                    *last_cte = format!(
                        "{prev_rel} AS MATERIALIZED ({}",
                        &last_cte[expected_prefix.len()..]
                    );
                    upgraded = true;
                }
            }
            if !upgraded {
                let mat_name = if ctes.is_empty() {
                    "\"_stream_src\"".to_string()
                } else {
                    quote_ident(&format!("_mat_{idx}"))
                };
                ctes.push(format!(
                    "{mat_name} AS MATERIALIZED (SELECT * FROM {prev_rel})"
                ));
                prev_rel = mat_name;
            }
            stream_materialized = true;
        }

        // Fuse `Sort` + `Head(n)` (and `Sort` + `Table(cols)` + `Head(n)`) into a single
        // `ORDER BY ... LIMIT n` CTE so DuckDB executes streaming `PhysicalTopN(n)` (O(n) heap
        // memory) instead of full-sorting all rows across a CTE boundary!
        if let PipeStage::Sort(keys) = stage {
            let order_sql = format_sort_order_sql(keys);
            match (stages.get(idx + 1), stages.get(idx + 2)) {
                (Some(PipeStage::Head(n)), _) => {
                    let body = format!("SELECT * FROM {prev_rel} ORDER BY {order_sql} LIMIT {n}");
                    ctes.push(format!("{cte_q} AS ({body})"));
                    prev_rel = cte_q;
                    idx += 2;
                    continue;
                }
                (Some(PipeStage::Table(cols)), Some(PipeStage::Head(n))) => {
                    let topn_body =
                        format!("SELECT * FROM {prev_rel} ORDER BY {order_sql} LIMIT {n}");
                    ctes.push(format!("{cte_q} AS ({topn_body})"));
                    let tbl_cte_q = quote_ident(&format!("_s{}", idx + 1));
                    let proj: Vec<String> = cols.iter().map(|c| quote_ident(c)).collect();
                    cur_cols = cols.clone();
                    cur_array_leaves.retain(|c| cols.iter().any(|keep| keep == c));
                    ctes.push(format!(
                        "{tbl_cte_q} AS (SELECT {} FROM {cte_q})",
                        proj.join(", ")
                    ));
                    prev_rel = tbl_cte_q;
                    idx += 3;
                    continue;
                }
                _ => {}
            }
        }

        let body = match stage {
            PipeStage::Where(expr) => {
                let float_cols: HashSet<String> = cur_types
                    .iter()
                    .filter(|(_, t)| matches!(t, DataType::Float64 | DataType::Float32))
                    .map(|(k, _)| k.clone())
                    .collect();
                let pred = filter_expr_to_duckdb_sql_with_float_cols(expr, &float_cols)?;
                let mut referenced = BTreeSet::new();
                let mut ignored_arrs = BTreeSet::new();
                collect_filter_requirements(expr, &mut referenced, &mut ignored_arrs, &mut false);
                let consumed_where_cols: Vec<String> = cur_cols
                    .iter()
                    .filter(|c| c.starts_with("__nano_where_") && referenced.contains(*c))
                    .cloned()
                    .collect();
                if consumed_where_cols.is_empty() {
                    format!("SELECT * FROM {prev_rel} WHERE {pred}")
                } else {
                    cur_cols.retain(|c| !consumed_where_cols.iter().any(|drop_c| drop_c == c));
                    for drop_c in &consumed_where_cols {
                        cur_types.remove(drop_c);
                        cur_array_leaves.remove(drop_c);
                    }
                    let proj: Vec<String> = cur_cols.iter().map(|c| quote_ident(c)).collect();
                    if proj.is_empty() {
                        format!("SELECT * FROM {prev_rel} WHERE {pred}")
                    } else {
                        format!("SELECT {} FROM {prev_rel} WHERE {pred}", proj.join(", "))
                    }
                }
            }
            PipeStage::Rename(pairs) => {
                let mut rename_map: BTreeMap<&str, &str> = BTreeMap::new();
                let mut overwritten_targets: BTreeSet<&str> = BTreeSet::new();
                for (old, new) in pairs {
                    rename_map.insert(old.as_str(), new.as_str());
                    if old != new {
                        overwritten_targets.insert(new.as_str());
                    }
                }
                // Build deduplicated projection (if `rename a as b` and `b` already exists,
                // overwrite `b` with `a AS b` instead of emitting duplicate `"b"` columns!).
                let mut entries: Vec<(String, String)> = Vec::new();
                for c in &cur_cols {
                    if let Some(&new_name) = rename_map.get(c.as_str()) {
                        let expr = format!("{} AS {}", quote_ident(c), quote_ident(new_name));
                        if let Some(slot) = entries.iter_mut().find(|(n, _)| n == new_name) {
                            slot.1 = expr;
                        } else {
                            entries.push((new_name.to_string(), expr));
                        }
                    } else if overwritten_targets.contains(c.as_str()) {
                        // Drop old column overwritten by an incoming rename target!
                        continue;
                    } else if !entries.iter().any(|(n, _)| n == c) {
                        entries.push((c.clone(), quote_ident(c)));
                    }
                }
                let mut next_types = HashMap::new();
                let mut next_array_leaves = HashSet::new();
                for (old, new) in pairs {
                    if let Some(dt) = cur_types.get(old) {
                        next_types.insert(new.clone(), dt.clone());
                    }
                    if cur_array_leaves.contains(old) {
                        next_array_leaves.insert(new.clone());
                    }
                }
                for (n, _) in &entries {
                    if !next_types.contains_key(n) {
                        if let Some(dt) = cur_types.get(n) {
                            next_types.insert(n.clone(), dt.clone());
                        }
                    }
                    if !overwritten_targets.contains(n.as_str()) && cur_array_leaves.contains(n) {
                        next_array_leaves.insert(n.clone());
                    }
                }
                cur_types = next_types;
                cur_array_leaves = next_array_leaves;
                cur_cols = entries.iter().map(|(n, _)| n.clone()).collect();
                let proj: Vec<String> = entries.into_iter().map(|(_, e)| e).collect();
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            PipeStage::Eval { target, expr } => {
                let sql_expr = eval_expr_to_duckdb_sql(expr, &cur_types)?;
                let mut proj = Vec::new();
                let mut replaced = false;
                for c in &cur_cols {
                    if c == target {
                        proj.push(format!("{sql_expr} AS {}", quote_ident(target)));
                        replaced = true;
                    } else {
                        proj.push(quote_ident(c));
                    }
                }
                if !replaced {
                    proj.push(format!("{sql_expr} AS {}", quote_ident(target)));
                    cur_cols.push(target.clone());
                }
                cur_types.insert(target.clone(), infer_eval_output_type(expr, &cur_types));
                if matches!(expr, EvalExpr::Field(src) if cur_array_leaves.contains(src)) {
                    cur_array_leaves.insert(target.clone());
                } else {
                    cur_array_leaves.remove(target);
                }
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            PipeStage::Stats { aggs, by } => {
                let mut uniq_by: Vec<String> = Vec::with_capacity(by.len());
                let mut seen_by: HashSet<&str> = HashSet::with_capacity(by.len());
                for g in by {
                    if seen_by.insert(g.as_str()) {
                        uniq_by.push(g.clone());
                    }
                }
                let mut next_cols = Vec::new();
                let mut next_types = HashMap::new();
                let mut next_array_leaves = HashSet::new();
                let mut group_specs: Vec<(String, String)> = Vec::with_capacity(uniq_by.len());
                for g in &uniq_by {
                    next_cols.push(g.clone());
                    group_specs.push((g.clone(), quote_ident(g)));
                    if let Some(dt) = cur_types.get(g) {
                        next_types.insert(g.clone(), dt.clone());
                    }
                    if cur_array_leaves.contains(g) {
                        next_array_leaves.insert(g.clone());
                    }
                }
                for a in aggs {
                    next_cols.push(a.alias.clone());
                    next_types.insert(a.alias.clone(), infer_agg_output_type(&a.func, &cur_types));
                }

                let mut sql_body = compile_spillable_stats_sql(
                    &prev_rel,
                    aggs,
                    &group_specs,
                    &cur_cols,
                    &cur_types,
                )?;
                // Wave 6B: groups in key order (ascending), as Gear-1 and the
                // adapter emit them, instead of hash order.
                if !uniq_by.is_empty() {
                    let order_by: Vec<String> = uniq_by
                        .iter()
                        .map(|g| format!("{} ASC NULLS LAST", quote_ident(g)))
                        .collect();
                    sql_body = format!(
                        "SELECT * FROM ({sql_body}) AS \"_stats_out\" ORDER BY {}",
                        order_by.join(", ")
                    );
                }
                cur_cols = next_cols;
                cur_types = next_types;
                cur_array_leaves = next_array_leaves;
                sql_body
            }
            PipeStage::Timechart { span_ms, aggs, by } => {
                let bucket_expr = format!(
                    "(CAST(FLOOR(CAST(\"event_time_ms\" AS DOUBLE) / {span_ms}.0) AS BIGINT) * {span_ms})"
                );
                let mut group_specs: Vec<(String, String)> = Vec::with_capacity(by.len() + 1);
                group_specs.push(("_time_bucket_ms".to_string(), bucket_expr));
                let mut seen_by: HashSet<&str> = HashSet::with_capacity(by.len() + 1);
                seen_by.insert("_time_bucket_ms");
                let mut next_cols = vec!["_time_bucket_ms".to_string()];
                let mut next_types = HashMap::new();
                let mut next_array_leaves = HashSet::new();
                next_types.insert("_time_bucket_ms".to_string(), DataType::Int64);
                let mut order_by = vec!["\"_time_bucket_ms\" ASC".to_string()];
                for g in by {
                    if seen_by.insert(g.as_str()) {
                        group_specs.push((g.clone(), quote_ident(g)));
                        next_cols.push(g.clone());
                        order_by.push(format!("{} ASC NULLS LAST", quote_ident(g)));
                        if let Some(dt) = cur_types.get(g) {
                            next_types.insert(g.clone(), dt.clone());
                        }
                        if cur_array_leaves.contains(g) {
                            next_array_leaves.insert(g.clone());
                        }
                    }
                }
                for a in aggs {
                    next_cols.push(a.alias.clone());
                    next_types.insert(a.alias.clone(), infer_agg_output_type(&a.func, &cur_types));
                }

                let mut tc_types = cur_types.clone();
                tc_types.insert("_time_bucket_ms".to_string(), DataType::Int64);
                let stats_sql = compile_spillable_stats_sql(
                    &prev_rel,
                    aggs,
                    &group_specs,
                    &cur_cols,
                    &tc_types,
                )?;
                let sql_body = format!(
                    "SELECT * FROM ({stats_sql}) AS \"_tc_out\" ORDER BY {}",
                    order_by.join(", ")
                );
                cur_cols = next_cols;
                cur_types = next_types;
                cur_array_leaves = next_array_leaves;
                sql_body
            }
            PipeStage::Top {
                limit,
                fields,
                show_percent,
            } => {
                let f_idents: Vec<String> = fields.iter().map(|f| quote_ident(f)).collect();
                let f_list = f_idents.join(", ");
                let mut order_by = vec!["\"count\" DESC".to_string()];
                for fi in &f_idents {
                    order_by.push(format!("{fi} ASC NULLS LAST"));
                }
                let mut next_cols = fields.clone();
                next_cols.push("count".to_string());
                let outer_proj = if *show_percent {
                    next_cols.push("percent".to_string());
                    format!(
                        "{f_list}, \"__top_cnt\" AS \"count\", \
                         (CAST(\"__top_cnt\" AS DOUBLE) * 100.0 / CAST(SUM(\"__top_cnt\") OVER () AS DOUBLE)) AS \"percent\""
                    )
                } else {
                    format!("{f_list}, \"__top_cnt\" AS \"count\"")
                };
                cur_cols = next_cols;
                cur_array_leaves.retain(|c| fields.iter().any(|f| f == c));
                format!(
                    "SELECT {outer_proj} FROM \
                     (SELECT {f_list}, CAST(COUNT(*) AS BIGINT) AS \"__top_cnt\" FROM {prev_rel} GROUP BY {f_list}) AS \"_top_agg\" \
                     ORDER BY {} LIMIT {limit}",
                    order_by.join(", ")
                )
            }
            PipeStage::Rare { limit, fields } => {
                let f_idents: Vec<String> = fields.iter().map(|f| quote_ident(f)).collect();
                let f_list = f_idents.join(", ");
                let mut order_by = vec!["\"count\" ASC".to_string()];
                for fi in &f_idents {
                    order_by.push(format!("{fi} ASC NULLS LAST"));
                }
                let mut next_cols = fields.clone();
                next_cols.push("count".to_string());
                next_cols.push("percent".to_string());
                cur_cols = next_cols;
                cur_array_leaves.retain(|c| fields.iter().any(|f| f == c));
                format!(
                    "SELECT {f_list}, \"__rare_cnt\" AS \"count\", \
                     (CAST(\"__rare_cnt\" AS DOUBLE) * 100.0 / CAST(SUM(\"__rare_cnt\") OVER () AS DOUBLE)) AS \"percent\" \
                     FROM (SELECT {f_list}, CAST(COUNT(*) AS BIGINT) AS \"__rare_cnt\" FROM {prev_rel} GROUP BY {f_list}) AS \"_rare_agg\" \
                     ORDER BY {} LIMIT {limit}",
                    order_by.join(", ")
                )
            }
            PipeStage::Dedup { fields } => {
                // Use DuckDB's `SELECT DISTINCT ON (...) ... ORDER BY ...` which lowers to a
                // spillable `PhysicalHashAggregate` with deterministic per-key winner selection
                // (preferring newest `event_time_ms` DESC, then `_id` ASC, then stable column
                // order) so parallel multi-threaded streaming never produces arbitrary winners (A3.6).
                let out_cols: Vec<String> = cur_cols.iter().map(|c| quote_ident(c)).collect();
                if fields.is_empty() {
                    format!("SELECT DISTINCT {} FROM {prev_rel}", out_cols.join(", "))
                } else {
                    let part_cols: Vec<String> = fields.iter().map(|f| quote_ident(f)).collect();
                    let mut order_terms: Vec<String> = part_cols
                        .iter()
                        .map(|c| format!("{c} ASC NULLS LAST"))
                        .collect();
                    let has_ts = cur_cols.iter().any(|c| c == "event_time_ms");
                    let has_id = cur_cols.iter().any(|c| c == "_id");
                    if has_ts {
                        order_terms.push("\"event_time_ms\" DESC NULLS LAST".to_string());
                    }
                    if has_id {
                        order_terms.push("\"_id\" ASC NULLS LAST".to_string());
                    }
                    if !has_ts && !has_id {
                        for c in cur_cols.iter().filter(|c| !fields.iter().any(|f| f == *c)).take(4) {
                            order_terms.push(format!("{} ASC NULLS LAST", quote_ident(c)));
                        }
                    }
                    format!(
                        "SELECT DISTINCT ON ({}) {} FROM {prev_rel} ORDER BY {}",
                        part_cols.join(", "),
                        out_cols.join(", "),
                        order_terms.join(", "),
                    )
                }
            }
            PipeStage::Prevalence { .. } => {
                // Fallback when `DuckDbExecutor` is invoked directly without `QueryEngine`'s
                // live `ArcSwap<PrevalenceSnapshot>`; `QueryEngine` splits at `Prevalence` and
                // evaluates it directly against the immutable snapshot!
                let mut proj: Vec<String> = cur_cols.iter().map(|c| quote_ident(c)).collect();
                for (cname, expr) in [
                    ("prevalence_host_count", "CAST(0 AS UINTEGER)"),
                    ("prevalence_is_exact", "FALSE"),
                    ("prevalence_first_seen_ms", "CAST(0 AS BIGINT)"),
                    ("prevalence_last_seen_ms", "CAST(0 AS BIGINT)"),
                    ("prevalence_rarity", "'unknown'"),
                    ("host_count", "CAST(0 AS UINTEGER)"),
                    ("is_rare", "FALSE"),
                    ("total_occurrences", "CAST(0 AS UBIGINT)"),
                ] {
                    if !cur_cols.iter().any(|c| c == cname) {
                        proj.push(format!("{expr} AS {}", quote_ident(cname)));
                        cur_cols.push(cname.to_string());
                    }
                }
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            PipeStage::Eventstats { aggs, by } => {
                // Compute partition-wide aggregates in a spillable companion `GROUP BY` CTE and
                // `LEFT JOIN` (or `CROSS JOIN` when ungrouped) back onto `prev_rel`, avoiding
                // DuckDB's non-spillable `DISTINCT` `PhysicalWindow` OOM on wide `SELECT *` scans!
                let agg_cte_name = format!("{cte_name}_evagg");
                let agg_cte_q = quote_ident(&agg_cte_name);

                let mut uniq_by: Vec<&String> = Vec::new();
                for g in by {
                    if !uniq_by.iter().any(|seen| *seen == g) {
                        uniq_by.push(g);
                    }
                }

                let ev_pfx = choose_internal_prefix(
                    cur_cols
                        .iter()
                        .map(String::as_str)
                        .chain(uniq_by.iter().map(|s| s.as_str()))
                        .chain(aggs.iter().map(|a| a.alias.as_str())),
                );
                let ev_aggs: Vec<AggSpec> = aggs
                    .iter()
                    .enumerate()
                    .map(|(ai, a)| AggSpec {
                        func: a.func.clone(),
                        alias: format!("{ev_pfx}evagg_{ai}"),
                    })
                    .collect();
                let group_specs: Vec<(String, String)> = uniq_by
                    .iter()
                    .map(|s| ((*s).clone(), quote_ident(s)))
                    .collect();
                let agg_body = compile_spillable_stats_sql(
                    &prev_rel,
                    &ev_aggs,
                    &group_specs,
                    &cur_cols,
                    &cur_types,
                )?;

                let mut join_select: Vec<String> = cur_cols
                    .iter()
                    .map(|c| format!("l.{}", quote_ident(c)))
                    .collect();
                for (ai, a) in aggs.iter().enumerate() {
                    let internal_alias = format!("{ev_pfx}evagg_{ai}");
                    let internal_q = quote_ident(&internal_alias);
                    let target_q = quote_ident(&a.alias);
                    let out_expr = format!("r.{internal_q} AS {target_q}");
                    if let Some(pos) = cur_cols.iter().position(|c| c == &a.alias) {
                        join_select[pos] = out_expr;
                    } else {
                        join_select.push(out_expr);
                        cur_cols.push(a.alias.clone());
                    }
                    cur_types.insert(a.alias.clone(), infer_agg_output_type(&a.func, &cur_types));
                }

                ctes.push(format!("{agg_cte_q} AS ({agg_body})"));

                if uniq_by.is_empty() {
                    format!(
                        "SELECT {} FROM {prev_rel} AS l CROSS JOIN {agg_cte_q} AS r",
                        join_select.join(", ")
                    )
                } else {
                    let on_clause: Vec<String> = uniq_by
                        .iter()
                        .map(|g| {
                            let q = quote_ident(g);
                            format!("l.{q} IS NOT DISTINCT FROM r.{q}")
                        })
                        .collect();
                    format!(
                        "SELECT {} FROM {prev_rel} AS l LEFT JOIN {agg_cte_q} AS r ON {}",
                        join_select.join(", "),
                        on_clause.join(" AND ")
                    )
                }
            }
            PipeStage::Sort(keys) => {
                format!(
                    "SELECT * FROM {prev_rel} ORDER BY {}",
                    format_sort_order_sql(keys)
                )
            }
            PipeStage::Head(n) => format!("SELECT * FROM {prev_rel} LIMIT {n}"),
            PipeStage::Table(cols) => {
                let proj: Vec<String> = cols.iter().map(|c| quote_ident(c)).collect();
                cur_cols = cols.clone();
                cur_array_leaves.retain(|c| cols.iter().any(|keep| keep == c));
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            PipeStage::DropColumns(drop_cols) => {
                let drop_set: BTreeSet<&str> = drop_cols.iter().map(String::as_str).collect();
                let next_cols: Vec<String> = cur_cols
                    .iter()
                    .filter(|c| !drop_set.contains(c.as_str()))
                    .cloned()
                    .collect();
                cur_array_leaves.retain(|c| !drop_set.contains(c.as_str()));
                for d in drop_cols {
                    cur_types.remove(d);
                }
                if next_cols.is_empty() {
                    cur_cols.clear();
                    format!("SELECT NULL AS \"_empty\" FROM {prev_rel}")
                } else {
                    let proj: Vec<String> = next_cols.iter().map(|c| quote_ident(c)).collect();
                    cur_cols = next_cols;
                    format!("SELECT {} FROM {prev_rel}", proj.join(", "))
                }
            }
            PipeStage::FillNull { value, fields } => {
                let num_fill: Option<f64> = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite());
                let target_set: Option<BTreeSet<&str>> = if fields.is_empty() {
                    None
                } else {
                    Some(fields.iter().map(String::as_str).collect())
                };
                let mut proj: Vec<String> = Vec::with_capacity(cur_cols.len() + fields.len());
                for c in &cur_cols {
                    let should_fill = match &target_set {
                        Some(set) => set.contains(c.as_str()),
                        None => !is_internal_helper_col(c)
                            && !matches!(
                                c.as_str(),
                                "event_time_ms"
                                    | "ingest_time_ms"
                                    | "class_uid"
                                    | "source_type"
                                    | "source_type_id"
                                    | "_id"
                                    | "id"
                            ),
                    };
                    if should_fill {
                        let q = quote_ident(c);
                        let dt = cur_types.get(c);
                        if dt.is_some_and(is_numeric_dtype) && num_fill.is_some() {
                            let nv = num_fill.unwrap();
                            proj.push(format!(
                                "COALESCE(CAST({q} AS DOUBLE), {nv:?}) AS {q}"
                            ));
                            cur_types.insert(c.clone(), DataType::Float64);
                        } else {
                            proj.push(format!(
                                "COALESCE(NULLIF(CAST({q} AS VARCHAR), ''), {}) AS {q}",
                                sql_string_lit(value)
                            ));
                            cur_types.insert(c.clone(), DataType::Utf8);
                        }
                    } else {
                        proj.push(quote_ident(c));
                    }
                }
                for f in fields {
                    if !cur_cols.iter().any(|c| c == f) {
                        if let Some(nv) = num_fill {
                            proj.push(format!("{nv:?} AS {}", quote_ident(f)));
                            cur_types.insert(f.clone(), DataType::Float64);
                        } else {
                            proj.push(format!("{} AS {}", sql_string_lit(value), quote_ident(f)));
                            cur_types.insert(f.clone(), DataType::Utf8);
                        }
                        cur_cols.push(f.clone());
                    }
                }
                format!("SELECT {} FROM {prev_rel}", proj.join(", "))
            }
            PipeStage::Bin { field, span, alias } => {
                let out_col = alias
                    .clone()
                    .unwrap_or_else(|| match span {
                        BinSpec::TimeMs(_) if matches!(field.as_str(), "event_time_ms" | "time" | "_time" | "timestamp") => {
                            "time_bucket".to_string()
                        }
                        _ => field.clone(),
                    });
                let (expr_sql, out_dt) = match span {
                    BinSpec::TimeMs(span_ms) => {
                        let step = (*span_ms).max(1_000);
                        let src_num = col_as_double_sql(field, &cur_types);
                        (
                            format!("(CAST(FLOOR(({src_num}) / {step}.0) AS BIGINT) * {step})"),
                            DataType::Int64,
                        )
                    }
                    BinSpec::Numeric(step) => {
                        let s = if step.is_finite() && *step > 0.0 {
                            *step
                        } else {
                            1.0
                        };
                        let src_num = col_as_double_sql(field, &cur_types);
                        (format!("(FLOOR(({src_num}) / {s:?}) * {s:?})"), DataType::Float64)
                    }
                };
                let mut proj: Vec<(String, String)> = cur_cols
                    .iter()
                    .map(|c| (c.clone(), quote_ident(c)))
                    .collect();
                let item = format!("{expr_sql} AS {}", quote_ident(&out_col));
                if let Some(slot) = proj.iter_mut().find(|(n, _)| n == &out_col) {
                    slot.1 = item;
                } else {
                    proj.push((out_col.clone(), item));
                    cur_cols.push(out_col.clone());
                }
                cur_types.insert(out_col, out_dt);
                let cols_sql: Vec<String> = proj.into_iter().map(|(_, s)| s).collect();
                format!("SELECT {} FROM {prev_rel}", cols_sql.join(", "))
            }
            PipeStage::Rex {
                field,
                pattern,
                sed_replacement,
                max_match,
            } => {
                let src_sql = if cur_cols.iter().any(|c| c == field) {
                    format!("COALESCE(CAST({} AS VARCHAR), '')", quote_ident(field))
                } else {
                    "''".to_string()
                };
                let mut proj: Vec<(String, String)> = cur_cols
                    .iter()
                    .map(|c| (c.clone(), quote_ident(c)))
                    .collect();
                let re2_pat = pcre_named_groups_to_re2(pattern);
                if let Some(repl) = sed_replacement {
                    let expr = format!(
                        "regexp_replace({src_sql}, {}, {}, 'g') AS {}",
                        sql_string_lit(&re2_pat),
                        sql_string_lit(repl),
                        quote_ident(field)
                    );
                    if let Some(slot) = proj.iter_mut().find(|(n, _)| n == field) {
                        slot.1 = expr;
                    } else {
                        proj.push((field.clone(), expr));
                        cur_cols.push(field.clone());
                    }
                    cur_types.insert(field.clone(), DataType::Utf8);
                } else {
                    let cap_names = extract_rex_capture_names(pattern);
                    if cap_names.is_empty() {
                        // Fable P2: Align 1:1 with Gear-1 & `nanosiem-core`: extract capture group 1
                        // when the regex has an unnamed capturing group, else full match (group 0),
                        // and enforce `max_match` (bounded by `GEAR1_REX_MAX_MATCHES`).
                        let has_capture_group = crate::query::npl::compile_cached_rex_regex(pattern)
                            .map(|re| re.captures_len() > 1)
                            .unwrap_or(false);
                        let g_idx = if has_capture_group { 1 } else { 0 };
                        let cap_limit = if *max_match <= 1 {
                            crate::query::npl::GEAR1_REX_MAX_MATCHES
                        } else {
                            (*max_match).min(crate::query::npl::GEAR1_REX_MAX_MATCHES)
                        };
                        let expr = format!(
                            "list_slice(regexp_extract_all({src_sql}, {}, {g_idx}), 1, {cap_limit}) AS \"rex_matches\"",
                            sql_string_lit(&re2_pat)
                        );
                        if let Some(slot) = proj.iter_mut().find(|(n, _)| n == "rex_matches") {
                            slot.1 = expr;
                        } else {
                            proj.push(("rex_matches".to_string(), expr));
                            cur_cols.push("rex_matches".to_string());
                        }
                        cur_types.insert(
                            "rex_matches".to_string(),
                            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
                        );
                    } else {
                        let group_indices = rex_named_group_indices(pattern);
                        let is_multi = *max_match != 1;
                        let cap_limit = if *max_match == 0 {
                            crate::query::npl::GEAR1_REX_MAX_MATCHES
                        } else {
                            (*max_match).min(crate::query::npl::GEAR1_REX_MAX_MATCHES)
                        };
                        for (name, g_idx) in group_indices {
                            let (expr, dt) = if is_multi {
                                (
                                    format!(
                                        "list_slice(regexp_extract_all({src_sql}, {}, {g_idx}), 1, {cap_limit}) AS {}",
                                        sql_string_lit(&re2_pat),
                                        quote_ident(&name)
                                    ),
                                    DataType::List(Arc::new(Field::new(
                                        "item",
                                        DataType::Utf8,
                                        true,
                                    ))),
                                )
                            } else {
                                (
                                    format!(
                                        "COALESCE(regexp_extract({src_sql}, {}, {g_idx}), '') AS {}",
                                        sql_string_lit(&re2_pat),
                                        quote_ident(&name)
                                    ),
                                    DataType::Utf8,
                                )
                            };
                            if let Some(slot) = proj.iter_mut().find(|(n, _)| n == &name) {
                                slot.1 = expr;
                            } else {
                                proj.push((name.clone(), expr));
                                cur_cols.push(name.clone());
                            }
                            cur_types.insert(name, dt);
                        }
                    }
                }
                let cols_sql: Vec<String> = proj.into_iter().map(|(_, s)| s).collect();
                format!("SELECT {} FROM {prev_rel}", cols_sql.join(", "))
            }
            PipeStage::Join {
                kind,
                right_table,
                on_keys,
            } => {
                let join_kw = match kind {
                    JoinKind::Inner => "INNER JOIN",
                    JoinKind::Left => "LEFT JOIN",
                };
                let conds: Vec<String> = on_keys
                    .iter()
                    .map(|(l, r)| format!("l.{} = r.{}", quote_ident(l), quote_ident(r)))
                    .collect();
                let excluded_r: BTreeSet<&str> = on_keys.iter().map(|(_, r)| r.as_str()).collect();
                let proj = build_join_projection(
                    &mut cur_cols,
                    &mut cur_types,
                    right_schemas.get(right_table),
                    &excluded_r,
                    matches!(kind, JoinKind::Left),
                );
                format!(
                    "SELECT {proj} FROM {prev_rel} AS l {join_kw} {} AS r ON {}",
                    quote_ident(right_table),
                    conds.join(" AND ")
                )
            }
            PipeStage::AsofJoin {
                right_table,
                eq_key,
                time_key,
            } => {
                let mut excluded_r = BTreeSet::new();
                excluded_r.insert(eq_key.1.as_str());
                let proj = build_join_projection(
                    &mut cur_cols,
                    &mut cur_types,
                    right_schemas.get(right_table),
                    &excluded_r,
                    true,
                );
                format!(
                    "SELECT {proj} FROM {prev_rel} AS l \
                     ASOF LEFT JOIN {} AS r ON l.{} = r.{} AND l.{} >= r.{}",
                    quote_ident(right_table),
                    quote_ident(&eq_key.0),
                    quote_ident(&eq_key.1),
                    quote_ident(&time_key.0),
                    quote_ident(&time_key.1),
                )
            }
        };

        ctes.push(format!("{cte_q} AS ({body})"));
        prev_rel = cte_q;
        idx += 1;
    }

    // Strip internal `__arr__*` / `_all_text_leaves` helper columns from the final output!
    let visible_names: Vec<String> = cur_cols
        .iter()
        .filter(|c| !is_internal_helper_col(c))
        .cloned()
        .collect();
    let has_internal = visible_names.len() < cur_cols.len();
    if has_internal {
        let visible: Vec<String> = visible_names.iter().map(|c| quote_ident(c)).collect();
        if !visible.is_empty() {
            return Ok((
                format!(
                    "WITH {} SELECT {} FROM {prev_rel}",
                    ctes.join(", "),
                    visible.join(", ")
                ),
                visible_names,
                cur_array_leaves,
            ));
        }
    }

    Ok((
        format!("WITH {} SELECT * FROM {prev_rel}", ctes.join(", ")),
        visible_names,
        cur_array_leaves,
    ))
}

fn format_sort_order_sql(keys: &[crate::query::npl::SortKey]) -> String {
    keys.iter()
        .map(|k| {
            format!(
                "{} {} NULLS LAST",
                quote_ident(&k.field),
                if k.descending { "DESC" } else { "ASC" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn build_join_projection(
    cur_cols: &mut Vec<String>,
    cur_types: &mut HashMap<String, DataType>,
    right_cols: Option<&Vec<(String, DataType)>>,
    excluded_right_keys: &BTreeSet<&str>,
    is_left_join: bool,
) -> String {
    let Some(r_cols) = right_cols else {
        if excluded_right_keys.is_empty() {
            return "l.*, r.*".to_string();
        }
        let ex: Vec<String> = excluded_right_keys.iter().map(|c| quote_ident(c)).collect();
        return format!("l.*, r.* EXCLUDE ({})", ex.join(", "));
    };

    let existing_left: BTreeSet<String> = cur_cols.iter().cloned().collect();
    let mut items: Vec<String> = cur_cols
        .iter()
        .map(|c| format!("l.{}", quote_ident(c)))
        .collect();

    for (r_name, dt) in r_cols {
        if excluded_right_keys.contains(r_name.as_str()) || existing_left.contains(r_name) {
            continue;
        }
        let is_varchar = matches!(dt, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View);
        if is_left_join && is_varchar {
            items.push(format!(
                "COALESCE(r.{}, '') AS {}",
                quote_ident(r_name),
                quote_ident(r_name)
            ));
        } else {
            items.push(format!("r.{}", quote_ident(r_name)));
        }
        cur_cols.push(r_name.clone());
        cur_types.insert(r_name.clone(), dt.clone());
    }

    items.join(", ")
}

#[inline]
fn is_varchar_type(col: &str, col_types: &HashMap<String, DataType>) -> bool {
    matches!(
        col_types.get(col),
        Some(DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View) | None
    )
}

/// P1 #1: Wrap VARCHAR columns in `NULLIF(col, '')` for `MIN`, `MAX`, and `COUNT(DISTINCT ...)`
/// so missing `""` string cells are excluded identically to SQL `NULL` (and Gear-1 Rust!).
fn non_empty_value_sql(col: &str, col_types: &HashMap<String, DataType>) -> String {
    let q = quote_ident(col);
    if is_varchar_type(col, col_types) {
        format!("NULLIF({q}, '')")
    } else {
        q
    }
}

/// P1 #4: Safe numeric DOUBLE coercion for `SUM`/`AVG` that never fails DuckDB's binder on
/// `DataType::Boolean` (`TRY_CAST(BOOLEAN AS DOUBLE)` is rejected in DuckDB!).
fn col_as_double_sql(col: &str, col_types: &HashMap<String, DataType>) -> String {
    let q = quote_ident(col);
    match col_types.get(col) {
        Some(DataType::Boolean) => {
            format!("(CASE WHEN {q} IS NULL THEN NULL WHEN {q} THEN 1.0 ELSE 0.0 END)")
        }
        Some(dt) if is_numeric_dtype(dt) => format!("TRY_CAST({q} AS DOUBLE)"),
        _ => strict_text_double_sql(&q),
    }
}

/// R3-a4-1: a text value as DOUBLE only when it is a plain decimal / exponent literal, as Rust's
/// `f64` parse accepts (DuckDB's TRY_CAST also takes `1_000`); NULL otherwise.
fn strict_text_double_sql(expr: &str) -> String {
    format!(
        "(CASE WHEN regexp_full_match(trim(CAST(({expr}) AS VARCHAR), chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') \
         THEN TRY_CAST(trim(CAST(({expr}) AS VARCHAR), chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)"
    )
}

fn infer_agg_output_type(func: &AggFunc, col_types: &HashMap<String, DataType>) -> DataType {
    match func {
        AggFunc::Count
        | AggFunc::CountField(_)
        | AggFunc::CountEval(_)
        | AggFunc::CountEvalExpr(_)
        | AggFunc::DistinctCount(_)
        | AggFunc::EstDistinctCount(_) => DataType::Int64,
        AggFunc::Sum(_)
        | AggFunc::Avg(_)
        | AggFunc::Stdev(_)
        | AggFunc::Var(_)
        | AggFunc::Range(_)
        | AggFunc::Median(_)
        | AggFunc::Percentile(_, _) => DataType::Float64,
        AggFunc::Min(f)
        | AggFunc::Max(f)
        | AggFunc::Earliest(f)
        | AggFunc::Latest(f)
        | AggFunc::First(f)
        | AggFunc::Last(f) => col_types.get(f).cloned().unwrap_or(DataType::Utf8),
        AggFunc::Values(_) | AggFunc::List(_) => {
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
        }
        AggFunc::Filtered { inner, .. } => infer_agg_output_type(inner, col_types),
        AggFunc::EvalArg { kind, expr } => match kind {
            EvalAggKind::CountField
            | EvalAggKind::DistinctCount
            | EvalAggKind::EstDistinctCount => DataType::Int64,
            EvalAggKind::Sum
            | EvalAggKind::Avg
            | EvalAggKind::Stdev
            | EvalAggKind::Var
            | EvalAggKind::Range
            | EvalAggKind::Median
            | EvalAggKind::Percentile(_) => DataType::Float64,
            EvalAggKind::Values | EvalAggKind::List => {
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
            }
            EvalAggKind::Min
            | EvalAggKind::Max
            | EvalAggKind::Earliest
            | EvalAggKind::Latest
            | EvalAggKind::First
            | EvalAggKind::Last => infer_eval_output_type(expr, col_types),
        },
    }
}

fn is_numeric_dtype(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Float32
            | DataType::Float64
    )
}

fn is_integer_dtype(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
    )
}

fn merge_branch_types(types: &[DataType]) -> DataType {
    let mut saw_utf8 = false;
    let mut saw_bool = false;
    let mut saw_f64 = false;
    let mut saw_i64 = false;
    let mut saw_u64 = false;
    for dt in types {
        match dt {
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => saw_utf8 = true,
            DataType::Boolean => saw_bool = true,
            DataType::Float32 | DataType::Float64 => saw_f64 = true,
            DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64 => saw_i64 = true,
            DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64 => {
                saw_u64 = true
            }
            _ => saw_utf8 = true,
        }
    }
    if saw_utf8 {
        DataType::Utf8
    } else if saw_bool && !saw_f64 && !saw_i64 && !saw_u64 {
        DataType::Boolean
    } else if saw_f64 && !saw_bool {
        DataType::Float64
    } else if saw_i64 && !saw_u64 && !saw_bool {
        DataType::Int64
    } else if saw_u64 && !saw_i64 && !saw_bool {
        DataType::UInt64
    } else if (saw_i64 || saw_u64) && !saw_bool {
        DataType::Float64
    } else {
        DataType::Utf8
    }
}

fn infer_eval_output_type(expr: &EvalExpr, col_types: &HashMap<String, DataType>) -> DataType {
    match expr {
        EvalExpr::Field(f) => col_types.get(f).cloned().unwrap_or(DataType::Utf8),
        EvalExpr::StrLit(_) => DataType::Utf8,
        EvalExpr::NumLit(_) => DataType::Float64,
        EvalExpr::BoolLit(_) => DataType::Boolean,
        EvalExpr::Unary { op, .. } => match op {
            UnaryOp::Not => DataType::Boolean,
            UnaryOp::Neg => DataType::Float64,
        },
        EvalExpr::FuncCall { name, args } => match name.to_ascii_lowercase().as_str() {
            "len" | "length" | "tolong" | "toint" | "to_int" | "ip_version" | "mvcount"
            | "mvfind" => DataType::Int64,
            "isnull" | "is_null" | "isnotnull" | "is_not_null" | "not" | "true" | "false"
            | "in" | "contains" | "icontains" | "startswith" | "starts_with" | "endswith"
            | "ends_with" | "like" | "match" | "regex_match" | "is_rfc1918" | "is_private_ip"
            | "isprivateip" | "is_public_ip" | "ispublicip" | "is_loopback" | "isloopback"
            | "cidrmatch" | "cidr_match" => DataType::Boolean,
            "abs" | "round" | "floor" | "ceil" | "ceiling" | "tonumber" | "to_number" | "min"
            | "least" | "max" | "greatest" | "sqrt" | "pow" | "power" | "log" | "ln" | "log10"
            | "entropy" | "shannon_entropy" | "now" | "date_part" | "datepart" | "strptime" => {
                DataType::Float64
            }
            "split" => DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
            "concat" | "reverse" | "sha256" | "md5" | "regexp_extract" | "mvindex" | "mvjoin"
            | "base64_encode" | "base64encode" | "base64_decode"
            | "base64decode" | "hex_decode" | "hexdecode" | "fromhex" | "extract_domain"
            | "extractdomain" | "extract_tld" | "extracttld" | "defang" | "refang"
            | "urlencode" | "url_encode" | "urldecode" | "url_decode" | "date_trunc"
            | "datetrunc" | "strftime" | "typeof" | "type" => DataType::Utf8,
            "if" | "iif" => {
                let mut branch_types = Vec::new();
                if let Some(t) = args.get(1) {
                    if !matches!(t, EvalExpr::FuncCall { name, .. } if name.eq_ignore_ascii_case("null")) {
                        branch_types.push(infer_eval_output_type(t, col_types));
                    }
                }
                if let Some(e) = args.get(2) {
                    if !matches!(e, EvalExpr::FuncCall { name, .. } if name.eq_ignore_ascii_case("null")) {
                        branch_types.push(infer_eval_output_type(e, col_types));
                    }
                }
                if branch_types.is_empty() {
                    DataType::Utf8
                } else {
                    merge_branch_types(&branch_types)
                }
            }
            "case" => {
                let mut branch_types = Vec::new();
                let mut i = 1;
                while i < args.len() {
                    branch_types.push(infer_eval_output_type(&args[i], col_types));
                    i += 2;
                }
                if args.len() % 2 == 1 {
                    if let Some(def) = args.last() {
                        branch_types.push(infer_eval_output_type(def, col_types));
                    }
                }
                if branch_types.is_empty() {
                    DataType::Utf8
                } else {
                    merge_branch_types(&branch_types)
                }
            }
            "coalesce" | "nvl" => {
                if args.is_empty() {
                    DataType::Utf8
                } else {
                    let ts: Vec<DataType> = args
                        .iter()
                        .map(|a| infer_eval_output_type(a, col_types))
                        .collect();
                    merge_branch_types(&ts)
                }
            }
            "nullif" => args
                .first()
                .map(|a| infer_eval_output_type(a, col_types))
                .unwrap_or(DataType::Utf8),
            _ => DataType::Utf8,
        },
        EvalExpr::Binary { op, .. } => match op {
            BinOp::Concat => DataType::Utf8,
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => DataType::Float64,
            BinOp::Eq
            | BinOp::Neq
            | BinOp::Lt
            | BinOp::Lte
            | BinOp::Gt
            | BinOp::Gte
            | BinOp::And
            | BinOp::Or
            | BinOp::Contains
            | BinOp::Like => DataType::Boolean,
        },
    }
}

fn pcre_named_groups_to_re2(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len() + 8);
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push('\\');
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if bytes[i] == b'[' && !in_class {
            in_class = true;
            out.push('[');
            i += 1;
            continue;
        }
        if bytes[i] == b']' && in_class {
            in_class = false;
            out.push(']');
            i += 1;
            continue;
        }
        if !in_class
            && bytes[i] == b'('
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'?'
            && bytes[i + 2] == b'<'
        {
            // Convert `(?<name>...)` to `(?P<name>...)`, ignoring lookbehind `(?<=` / `(?<!`.
            let next_b = bytes.get(i + 3).copied();
            if !matches!(next_b, Some(b'=') | Some(b'!')) {
                out.push_str("(?P<");
                i += 3;
                continue;
            }
        }
        let ch = pat[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rex_named_group_indices(pat: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let Ok(re) = crate::query::npl::compile_cached_rex_regex(pat) else {
        return out;
    };
    for (idx, name_opt) in re.capture_names().enumerate() {
        if idx > 0 {
            if let Some(name) = name_opt {
                out.push((name.to_string(), idx));
            }
        }
    }
    out
}

fn agg_func_to_duckdb_sql_with_opts(
    func: &AggFunc,
    col_types: &HashMap<String, DataType>,
    extra_filter: Option<&str>,
    grouped: bool,
    list_ord_col: Option<&str>,
) -> Result<String> {
    let fclause = match extra_filter {
        Some(f) => format!(" FILTER (WHERE COALESCE({f}, FALSE))"),
        None => String::new(),
    };
    let list_filter = |non_empty: &str| -> String {
        match extra_filter {
            Some(f) => format!(" FILTER (WHERE COALESCE({f}, FALSE) AND ({non_empty} IS NOT NULL))"),
            None => format!(" FILTER (WHERE {non_empty} IS NOT NULL)"),
        }
    };
    Ok(match func {
        AggFunc::Count => format!("COUNT(*){fclause}"),
        AggFunc::CountField(f) => format!(
            "COUNT(CASE WHEN COALESCE(CAST({} AS VARCHAR), '') <> '' THEN 1 END){fclause}",
            quote_ident(f)
        ),
        AggFunc::CountEval(expr) => {
            let pred_sql = filter_expr_to_duckdb_sql(expr)?;
            let combined = match extra_filter {
                Some(ef) => format!("(COALESCE({ef}, FALSE) AND COALESCE({pred_sql}, FALSE))"),
                None => format!("COALESCE({pred_sql}, FALSE)"),
            };
            format!("COUNT(*) FILTER (WHERE {combined})")
        }
        AggFunc::CountEvalExpr(expr) => {
            let bsql = eval_expr_as_bool_sql(expr, col_types)?;
            let combined = match extra_filter {
                Some(ef) => format!("(COALESCE({ef}, FALSE) AND {bsql})"),
                None => bsql,
            };
            format!("COUNT(*) FILTER (WHERE {combined})")
        }
        AggFunc::Sum(f) => format!(
            "COALESCE(CAST(SUM({}){fclause} AS DOUBLE), 0.0)",
            col_as_double_sql(f, col_types)
        ),
        AggFunc::Avg(f) => format!(
            "COALESCE(CAST(AVG({}){fclause} AS DOUBLE), 0.0)",
            col_as_double_sql(f, col_types)
        ),
        AggFunc::Min(f) => format!("MIN({}){fclause}", non_empty_value_sql(f, col_types)),
        AggFunc::Max(f) => format!("MAX({}){fclause}", non_empty_value_sql(f, col_types)),
        AggFunc::DistinctCount(f) => {
            format!(
                "COUNT(DISTINCT {}){fclause}",
                non_empty_value_sql(f, col_types)
            )
        }
        AggFunc::EstDistinctCount(f) => {
            format!(
                "CAST(approx_count_distinct({}){fclause} AS BIGINT)",
                non_empty_value_sql(f, col_types)
            )
        }
        AggFunc::Earliest(f) => {
            if matches!(f.as_str(), "event_time_ms" | "time" | "_time" | "timestamp") {
                format!("MIN(\"event_time_ms\"){fclause}")
            } else {
                let v = non_empty_value_sql(f, col_types);
                format!("arg_min({v}, \"event_time_ms\"){fclause}")
            }
        }
        AggFunc::Latest(f) => {
            if matches!(f.as_str(), "event_time_ms" | "time" | "_time" | "timestamp") {
                format!("MAX(\"event_time_ms\"){fclause}")
            } else {
                let v = non_empty_value_sql(f, col_types);
                format!("arg_max({v}, \"event_time_ms\"){fclause}")
            }
        }
        AggFunc::First(f) => format!("first({}){fclause}", non_empty_value_sql(f, col_types)),
        AggFunc::Last(f) => format!("last({}){fclause}", non_empty_value_sql(f, col_types)),
        AggFunc::Stdev(f) => format!(
            "CAST(stddev_pop({}){fclause} AS DOUBLE)",
            col_as_double_sql(f, col_types)
        ),
        AggFunc::Var(f) => format!(
            "CAST(var_pop({}){fclause} AS DOUBLE)",
            col_as_double_sql(f, col_types)
        ),
        AggFunc::Range(f) => {
            let num = col_as_double_sql(f, col_types);
            format!("CAST((MAX({num}){fclause} - MIN({num}){fclause}) AS DOUBLE)")
        }
        AggFunc::Values(f) => {
            // Note: standard `Stats` / `Timechart` / `Eventstats` queries take the 2-stage
            // spillable `GROUP BY` / per-branch `UNION ALL` + `ROW_NUMBER() <= 100` path in
            // `compile_spillable_stats_sql`. For 1-stage fallbacks (e.g. `values()` mixed with
            // non-decomposable `median()`/`stdev()`):
            // - Global (`!grouped`) or wide payload columns (`raw_data`, `message`, `cmd_line`,
            //   etc.) use `min(DISTINCT v, 100)` so a single group never buffers tens of MiB of
            //   wide text.
            // - Grouped non-wide columns use `list_slice(list(DISTINCT v ORDER BY v), 1, 100)` to
            //   avoid DuckDB's non-spillable ~2.5 KiB/group eager `min(v, 100)` heap allocation
            //   OOMing on high-cardinality `BY` keys (e.g. `by src_endpoint.ip`).
            let v = values_item_sql(f);
            let lf = list_filter(&v);
            let raw_list = if grouped && !is_wide_values_col(f) {
                format!(
                    "COALESCE(list_slice(list(DISTINCT {v} ORDER BY {v}){lf}, 1, {DUCKDB_VALUES_MAX_ITEMS}), CAST([] AS VARCHAR[]))"
                )
            } else {
                format!("COALESCE(min(DISTINCT {v}, {DUCKDB_VALUES_MAX_ITEMS}){lf}, CAST([] AS VARCHAR[]))")
            };
            duckdb_cap_list_cell_sql(&raw_list)
        }
        AggFunc::List(f) => {
            // P1-19 + R2-10: NEVER build an unbounded `list(v)` across millions of rows before
            // slicing, and NEVER sort by `event_time_ms` (which reverses `| sort -event_time_ms`)!
            // `arg_min(v, list_ord_col, 100)` maintains a bounded streaming O(100) heap per group,
            // preserves duplicate values, and keeps 100% exact incoming total order (ascending,
            // descending, tied timestamps, and NULLs) via `ROW_NUMBER() OVER ()`!
            let v = values_item_sql(f);
            let lf = list_filter(&v);
            let ord = list_ord_col.unwrap_or("0");
            let raw_list = format!(
                "COALESCE(arg_min({v}, {ord}, {DUCKDB_VALUES_MAX_ITEMS}){lf}, CAST([] AS VARCHAR[]))"
            );
            duckdb_cap_list_cell_sql(&raw_list)
        }
        AggFunc::Median(f) => format!(
            "CAST(quantile_cont({}, 0.5){fclause} AS DOUBLE)",
            col_as_double_sql(f, col_types)
        ),
        AggFunc::Percentile(f, p_x100) => {
            let frac = ((*p_x100 as f64) / 10_000.0).clamp(0.0, 1.0);
            format!(
                "CAST(quantile_cont({}, {frac:?}){fclause} AS DOUBLE)",
                col_as_double_sql(f, col_types)
            )
        }
        AggFunc::Filtered { inner, filter } => {
            let pred_sql = filter_expr_to_duckdb_sql(filter)?;
            let combined = match extra_filter {
                Some(ef) => format!("(COALESCE({ef}, FALSE) AND COALESCE({pred_sql}, FALSE))"),
                None => pred_sql,
            };
            agg_func_to_duckdb_sql_with_opts(
                inner,
                col_types,
                Some(&combined),
                grouped,
                list_ord_col,
            )?
        }
        AggFunc::EvalArg { kind, expr } => {
            let raw_sql = eval_expr_to_duckdb_sql(expr, col_types)?;
            let str_ne = format!("NULLIF(COALESCE(CAST(({raw_sql}) AS VARCHAR), ''), '')");
            match kind {
                EvalAggKind::CountField => format!("COUNT({str_ne}){fclause}"),
                EvalAggKind::Sum => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("COALESCE(CAST(SUM({num_sql}){fclause} AS DOUBLE), 0.0)")
                }
                EvalAggKind::Avg => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("COALESCE(CAST(AVG({num_sql}){fclause} AS DOUBLE), 0.0)")
                }
                EvalAggKind::Min => format!("MIN({raw_sql}){fclause}"),
                EvalAggKind::Max => format!("MAX({raw_sql}){fclause}"),
                EvalAggKind::DistinctCount => format!("COUNT(DISTINCT {str_ne}){fclause}"),
                EvalAggKind::EstDistinctCount => {
                    format!("CAST(approx_count_distinct({str_ne}){fclause} AS BIGINT)")
                }
                EvalAggKind::Earliest => format!("arg_min({raw_sql}, \"event_time_ms\"){fclause}"),
                EvalAggKind::Latest => format!("arg_max({raw_sql}, \"event_time_ms\"){fclause}"),
                EvalAggKind::First => format!("first({raw_sql}){fclause}"),
                EvalAggKind::Last => format!("last({raw_sql}){fclause}"),
                EvalAggKind::Stdev => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("CAST(stddev_pop({num_sql}){fclause} AS DOUBLE)")
                }
                EvalAggKind::Var => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("CAST(var_pop({num_sql}){fclause} AS DOUBLE)")
                }
                EvalAggKind::Range => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("CAST((MAX({num_sql}){fclause} - MIN({num_sql}){fclause}) AS DOUBLE)")
                }
                EvalAggKind::Values => {
                    let v = format!(
                        "NULLIF(nano_trunc_utf8(COALESCE(CAST(({raw_sql}) AS VARCHAR), '')), '')"
                    );
                    let lf = list_filter(&v);
                    let mut refs = BTreeSet::new();
                    expr.referenced_fields(&mut refs);
                    let wide = refs.iter().any(|f| is_wide_values_col(f));
                    let raw_list = if grouped && !wide {
                        format!(
                            "COALESCE(list_slice(list(DISTINCT {v} ORDER BY {v}){lf}, 1, {DUCKDB_VALUES_MAX_ITEMS}), CAST([] AS VARCHAR[]))"
                        )
                    } else {
                        format!(
                            "COALESCE(min(DISTINCT {v}, {DUCKDB_VALUES_MAX_ITEMS}){lf}, CAST([] AS VARCHAR[]))"
                        )
                    };
                    duckdb_cap_list_cell_sql(&raw_list)
                }
                EvalAggKind::List => {
                    // P1-19 + R2-10: Bounded streaming `arg_min(v, list_ord_col, 100)` preserving
                    // exact incoming order via `ROW_NUMBER() OVER ()` (never unbounded `list(v)`).
                    let v = format!(
                        "NULLIF(nano_trunc_utf8(COALESCE(CAST(({raw_sql}) AS VARCHAR), '')), '')"
                    );
                    let lf = list_filter(&v);
                    let ord = list_ord_col.unwrap_or("0");
                    let raw_list = format!(
                        "COALESCE(arg_min({v}, {ord}, {DUCKDB_VALUES_MAX_ITEMS}){lf}, CAST([] AS VARCHAR[]))"
                    );
                    duckdb_cap_list_cell_sql(&raw_list)
                }
                EvalAggKind::Median => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    format!("CAST(quantile_cont({num_sql}, 0.5){fclause} AS DOUBLE)")
                }
                EvalAggKind::Percentile(p_x100) => {
                    let num_sql = eval_expr_as_opt_double_sql(expr, col_types)?;
                    let frac = ((*p_x100 as f64) / 10_000.0).clamp(0.0, 1.0);
                    format!("CAST(quantile_cont({num_sql}, {frac:?}){fclause} AS DOUBLE)")
                }
            }
        }
    })
}

#[cfg(test)]
fn agg_func_to_duckdb_sql(func: &AggFunc, col_types: &HashMap<String, DataType>) -> String {
    agg_func_to_duckdb_sql_with_opts(func, col_types, None, false, None)
        .expect("agg_func_to_duckdb_sql_with_opts failed in test")
}

fn eval_expr_as_double_sql(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    if let EvalExpr::Field(f) = expr {
        return Ok(format!("COALESCE({}, 0.0)", col_as_double_sql(f, col_types)));
    }
    let dt = infer_eval_output_type(expr, col_types);
    let s = eval_expr_to_duckdb_sql(expr, col_types)?;
    if matches!(dt, DataType::Boolean) {
        Ok(format!(
            "(CASE WHEN ({s}) IS NULL THEN 0.0 WHEN ({s}) THEN 1.0 ELSE 0.0 END)"
        ))
    } else if is_numeric_dtype(&dt) {
        Ok(format!("COALESCE(CAST(({s}) AS DOUBLE), 0.0)"))
    } else {
        Ok(format!("COALESCE(TRY_CAST(({s}) AS DOUBLE), 0.0)"))
    }
}

fn eval_expr_as_opt_double_sql(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    if let EvalExpr::Field(f) = expr {
        return Ok(col_as_double_sql(f, col_types));
    }
    let dt = infer_eval_output_type(expr, col_types);
    let s = eval_expr_to_duckdb_sql(expr, col_types)?;
    if matches!(dt, DataType::Boolean) {
        Ok(format!(
            "(CASE WHEN ({s}) IS NULL THEN NULL WHEN ({s}) THEN 1.0 ELSE 0.0 END)"
        ))
    } else if is_numeric_dtype(&dt) {
        Ok(format!("CAST(({s}) AS DOUBLE)"))
    } else {
        Ok(strict_text_double_sql(&s))
    }
}

fn eval_expr_as_varchar_sql(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    let s = eval_expr_to_duckdb_sql(expr, col_types)?;
    Ok(format!("COALESCE(CAST(({s}) AS VARCHAR), '')"))
}

fn eval_expr_as_bool_sql(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    let dt = infer_eval_output_type(expr, col_types);
    let s = eval_expr_to_duckdb_sql(expr, col_types)?;
    if matches!(dt, DataType::Boolean) {
        Ok(format!("COALESCE(({s}), FALSE)"))
    } else if is_numeric_dtype(&dt) {
        Ok(format!("COALESCE((({s}) <> 0), FALSE)"))
    } else {
        Ok(format!(
            "(lower(trim(COALESCE(CAST(({s}) AS VARCHAR), ''))) NOT IN ('', '0', 'false'))"
        ))
    }
}

fn coerce_branch_sql(
    expr: &EvalExpr,
    target_dt: &DataType,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    let cur_dt = infer_eval_output_type(expr, col_types);
    let raw = eval_expr_to_duckdb_sql(expr, col_types)?;
    if matches!(
        target_dt,
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
    ) && !matches!(
        cur_dt,
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
    ) {
        Ok(format!("COALESCE(CAST(({raw}) AS VARCHAR), '')"))
    } else if matches!(target_dt, DataType::Float64) && is_numeric_dtype(&cur_dt) {
        Ok(format!("CAST(({raw}) AS DOUBLE)"))
    } else {
        Ok(raw)
    }
}

/// Maximum eval-expression nesting the Gear-2 SQL compiler will recurse through (f012). Matches
/// the nPL parser's `MAX_PARSE_DEPTH`, so it only trips on ASTs built outside the parser.
pub(crate) const MAX_EVAL_SQL_DEPTH: usize = 128;

/// Byte budget for the DuckDB SQL compiled from ONE eval expression (f012). Several emitters
/// splice an argument's SQL more than once (`isnull(x)` → `(x) IS NULL OR CAST((x) ...)`), so
/// nesting them doubles the text per level: `isnull(isnull(...))` 40 deep was `O(2^40)` bytes.
/// Every recursive step checks its output against this budget, so a blow-up stops within a
/// constant factor of the budget instead of exhausting memory.
pub(crate) const MAX_EVAL_SQL_BYTES: usize = 256 * 1024;

thread_local! {
    /// Current recursion depth of [`eval_expr_to_duckdb_sql`] on this thread.
    static EVAL_SQL_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII depth counter for [`eval_expr_to_duckdb_sql`] (restored on every exit path, `?` included).
struct EvalSqlDepthGuard;

impl EvalSqlDepthGuard {
    fn enter() -> Result<Self> {
        EVAL_SQL_DEPTH.with(|d| {
            let cur = d.get();
            if cur >= MAX_EVAL_SQL_DEPTH {
                bail!(
                    "eval expression is nested too deeply for Gear-2 SQL (max {MAX_EVAL_SQL_DEPTH} levels)"
                );
            }
            d.set(cur + 1);
            Ok(EvalSqlDepthGuard)
        })
    }
}

impl Drop for EvalSqlDepthGuard {
    fn drop(&mut self) {
        EVAL_SQL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

fn check_eval_sql_budget(sql: String) -> Result<String> {
    if sql.len() > MAX_EVAL_SQL_BYTES {
        bail!(
            "eval expression compiles to more than {MAX_EVAL_SQL_BYTES} bytes of Gear-2 SQL; \
             simplify the nested functions or split them across eval stages"
        );
    }
    Ok(sql)
}

/// Compile one eval expression to DuckDB SQL, bounded in depth and output size (f012).
fn eval_expr_to_duckdb_sql(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    let _depth = EvalSqlDepthGuard::enter()?;
    check_eval_sql_budget(eval_expr_to_duckdb_sql_unbounded(expr, col_types)?)
}

#[inline(never)]
fn compile_cidrmatch_eval_sql(
    args: &[EvalExpr],
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    if args.len() < 2 {
        bail!("cidrmatch() requires at least 2 arguments");
    }
    // Fast inline SQL path when all CIDR arguments are valid string literals;
    // falls back to the `nano_cidr_match` parity UDF when any CIDR argument is a
    // dynamic row expression (P1-03, e.g. `cidr_match(src_endpoint.ip, unmapped.network)`).
    let literal_fast: Option<(&EvalExpr, Vec<ParsedCidr>)> = if args.len() == 2 {
        match (&args[0], &args[1]) {
            (EvalExpr::StrLit(s), ip_e) if parse_ip_cidr(s).is_some() => {
                Some((ip_e, vec![parse_ip_cidr(s).unwrap()]))
            }
            (ip_e, EvalExpr::StrLit(s)) if parse_ip_cidr(s).is_some() => {
                Some((ip_e, vec![parse_ip_cidr(s).unwrap()]))
            }
            _ => None,
        }
    } else {
        let mut parsed = Vec::with_capacity(args.len() - 1);
        let mut all_lit = true;
        for a in &args[1..] {
            if let EvalExpr::StrLit(s) = a {
                if let Some(c) = parse_ip_cidr(s) {
                    parsed.push(c);
                    continue;
                }
            }
            all_lit = false;
            break;
        }
        if all_lit {
            Some((&args[0], parsed))
        } else {
            None
        }
    };
    if let Some((ip_expr, cidrs)) = literal_fast {
        let ip_sql = eval_expr_as_varchar_sql(ip_expr, col_types)?;
        let checks: Vec<String> = cidrs
            .into_iter()
            .map(|c| duckdb_ip_cidr_sql(&ip_sql, c))
            .collect();
        Ok(format!("({})", checks.join(" OR ")))
    } else if args.len() == 2 {
        let a0 = eval_expr_as_varchar_sql(&args[0], col_types)?;
        let a1 = eval_expr_as_varchar_sql(&args[1], col_types)?;
        Ok(format!("nano_cidr_match({a0}, {a1}, true)"))
    } else {
        let ip_sql = eval_expr_as_varchar_sql(&args[0], col_types)?;
        let mut checks = Vec::with_capacity(args.len() - 1);
        for a in &args[1..] {
            if let EvalExpr::StrLit(s) = a {
                if let Some(c) = parse_ip_cidr(s) {
                    checks.push(duckdb_ip_cidr_sql(&ip_sql, c));
                    continue;
                }
            }
            let c_sql = eval_expr_as_varchar_sql(a, col_types)?;
            checks.push(format!("nano_cidr_match({ip_sql}, {c_sql}, false)"));
        }
        Ok(format!("({})", checks.join(" OR ")))
    }
}

fn eval_expr_to_duckdb_sql_unbounded(
    expr: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    match expr {
        EvalExpr::Field(f) => Ok(quote_ident(f)),
        EvalExpr::StrLit(s) => Ok(sql_string_lit(s)),
        EvalExpr::NumLit(n) => {
            if n.is_finite() {
                Ok(format!("{n:?}"))
            } else {
                Ok("NULL".to_string())
            }
        }
        EvalExpr::BoolLit(b) => Ok(if *b {
            "TRUE".to_string()
        } else {
            "FALSE".to_string()
        }),
        EvalExpr::Unary { op, expr: inner } => match op {
            UnaryOp::Not => Ok(format!("(NOT ({}))", eval_expr_as_bool_sql(inner, col_types)?)),
            UnaryOp::Neg => Ok(format!("(-({}))", eval_expr_as_double_sql(inner, col_types)?)),
        },
        EvalExpr::FuncCall { name, args } => compile_eval_funccall_sql(expr, name, args, col_types),
        EvalExpr::Binary { op, left, right } => compile_eval_binary_sql(op, left, right, col_types),
    }
}

#[inline(never)]
fn compile_eval_funccall_sql(
    expr: &EvalExpr,
    name: &str,
    args: &[EvalExpr],
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    let lname = name.to_ascii_lowercase();
    if let Some(sql) = compile_eval_funccall_control_sql(expr, &lname, args, col_types)? {
        return Ok(sql);
    }
    if let Some(sql) = compile_eval_funccall_math_cast_sql(&lname, args, col_types)? {
        return Ok(sql);
    }
    compile_eval_funccall_string_net_time_sql(&lname, args, col_types)
}

#[inline(never)]
fn compile_eval_funccall_control_sql(
    expr: &EvalExpr,
    lname: &str,
    args: &[EvalExpr],
    col_types: &HashMap<String, DataType>,
) -> Result<Option<String>> {
    Ok(Some(match lname {
        "if" | "iif" => {
            if args.len() != 3 {
                bail!("if() requires 3 arguments, got {}", args.len());
            }
            let cond_sql = eval_expr_as_bool_sql(&args[0], col_types)?;
            let out_ty = infer_eval_output_type(expr, col_types);
            let then_sql = coerce_branch_sql(&args[1], &out_ty, col_types)?;
            let else_sql = coerce_branch_sql(&args[2], &out_ty, col_types)?;
            format!("(CASE WHEN {cond_sql} THEN {then_sql} ELSE {else_sql} END)")
        }
        "case" => {
            if args.len() < 2 {
                bail!("case() requires at least 2 arguments");
            }
            let out_ty = infer_eval_output_type(expr, col_types);
            let mut sql = String::from("(CASE");
            let mut i = 0;
            while i + 1 < args.len() {
                let cond_sql = eval_expr_as_bool_sql(&args[i], col_types)?;
                let val_sql = coerce_branch_sql(&args[i + 1], &out_ty, col_types)?;
                sql.push_str(&format!(" WHEN {cond_sql} THEN {val_sql}"));
                i += 2;
            }
            if i < args.len() {
                let def_sql = coerce_branch_sql(&args[i], &out_ty, col_types)?;
                sql.push_str(&format!(" ELSE {def_sql}"));
            } else if matches!(
                out_ty,
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
            ) {
                sql.push_str(" ELSE ''");
            } else {
                sql.push_str(" ELSE NULL");
            }
            sql.push_str(" END)");
            sql
        }
        "isnull" | "is_null" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("isnull() requires 1 argument"))?;
            let a_sql = eval_expr_to_duckdb_sql(arg, col_types)?;
            format!("(({a_sql}) IS NULL OR CAST(({a_sql}) AS VARCHAR) = '')")
        }
        "isnotnull" | "is_not_null" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("isnotnull() requires 1 argument"))?;
            let a_sql = eval_expr_to_duckdb_sql(arg, col_types)?;
            format!("(({a_sql}) IS NOT NULL AND CAST(({a_sql}) AS VARCHAR) <> '')")
        }
        "not" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("not() requires 1 argument"))?;
            format!("(NOT ({}))", eval_expr_as_bool_sql(arg, col_types)?)
        }
        "coalesce" | "nvl" => {
            if args.is_empty() {
                bail!("coalesce() requires at least 1 argument");
            }
            let out_ty = infer_eval_output_type(expr, col_types);
            if is_numeric_dtype(&out_ty) || matches!(out_ty, DataType::Boolean) {
                let compiled: Result<Vec<String>> = args
                    .iter()
                    .map(|a| coerce_branch_sql(a, &out_ty, col_types))
                    .collect();
                format!("COALESCE({})", compiled?.join(", "))
            } else {
                // In OCSF/nano-ocsf, missing strings are `""`, so skip empty strings just
                // like SQL NULL before falling back to the final argument / `''`.
                let mut parts = Vec::with_capacity(args.len() + 1);
                for a in args {
                    let s = eval_expr_as_varchar_sql(a, col_types)?;
                    parts.push(format!("NULLIF({s}, '')"));
                }
                parts.push("''".to_string());
                format!("COALESCE({})", parts.join(", "))
            }
        }
        "nullif" => {
            if args.len() != 2 {
                bail!("nullif() requires 2 arguments");
            }
            let lt = infer_eval_output_type(&args[0], col_types);
            let rt = infer_eval_output_type(&args[1], col_types);
            let a = eval_expr_to_duckdb_sql(&args[0], col_types)?;
            let b = eval_expr_to_duckdb_sql(&args[1], col_types)?;
            if !is_numeric_dtype(&lt)
                && !is_numeric_dtype(&rt)
                && !matches!(lt, DataType::Boolean)
                && !matches!(rt, DataType::Boolean)
            {
                format!(
                    "(CASE WHEN nano_lower(COALESCE(CAST(({a}) AS VARCHAR), '')) = nano_lower(COALESCE(CAST(({b}) AS VARCHAR), '')) THEN NULL ELSE ({a}) END)"
                )
            } else {
                format!("NULLIF(({a}), ({b}))")
            }
        }
        "in" => {
            if args.len() < 2 {
                bail!("in() requires at least 2 arguments");
            }
            let needle = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let items: Result<Vec<String>> = args[1..]
                .iter()
                .map(|a| Ok(format!("nano_lower({})", eval_expr_as_varchar_sql(a, col_types)?)))
                .collect();
            format!("(nano_lower({needle}) IN ({}))", items?.join(", "))
        }
        "null" => "NULL".to_string(),
        "true" => "TRUE".to_string(),
        "false" => "FALSE".to_string(),
        _ => return Ok(None),
    }))
}

#[inline(never)]
fn compile_eval_funccall_math_cast_sql(
    lname: &str,
    args: &[EvalExpr],
    col_types: &HashMap<String, DataType>,
) -> Result<Option<String>> {
    Ok(Some(match lname {
        "round" => match args.len() {
            1 => format!("round({})", eval_expr_as_double_sql(&args[0], col_types)?),
            2 => format!(
                "round({}, CAST({} AS INTEGER))",
                eval_expr_as_double_sql(&args[0], col_types)?,
                eval_expr_as_double_sql(&args[1], col_types)?
            ),
            n => bail!("round() requires 1 or 2 arguments, got {n}"),
        },
        "abs" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("abs() requires 1 argument"))?;
            format!("abs({})", eval_expr_as_double_sql(arg, col_types)?)
        }
        "floor" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("floor() requires 1 argument"))?;
            format!("floor({})", eval_expr_as_double_sql(arg, col_types)?)
        }
        "ceil" | "ceiling" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("ceil() requires 1 argument"))?;
            format!("ceil({})", eval_expr_as_double_sql(arg, col_types)?)
        }
        "tostring" | "to_string" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("tostring() requires 1 argument"))?;
            eval_expr_as_varchar_sql(arg, col_types)?
        }
        "tonumber" | "to_number" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("tonumber() requires 1 argument"))?;
            eval_expr_as_double_sql(arg, col_types)?
        }
        "tolong" | "toint" | "to_int" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("tolong() requires 1 argument"))?;
            format!(
                "TRY_CAST(trunc(TRY_CAST(({}) AS DOUBLE)) AS BIGINT)",
                eval_expr_as_varchar_sql(arg, col_types)?
            )
        }
        "typeof" | "type" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("typeof() requires 1 argument"))?;
            format!("typeof({})", eval_expr_to_duckdb_sql(arg, col_types)?)
        }
        "sqrt" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("sqrt() requires 1 argument"))?;
            let x = eval_expr_as_opt_double_sql(arg, col_types)?;
            format!("(CASE WHEN ({x}) >= 0.0 THEN sqrt({x}) ELSE NULL END)")
        }
        "pow" | "power" => {
            if args.len() != 2 {
                bail!("pow() requires 2 arguments");
            }
            let b = eval_expr_as_opt_double_sql(&args[0], col_types)?;
            let e = eval_expr_as_opt_double_sql(&args[1], col_types)?;
            format!("TRY(pow(({b}), ({e})))")
        }
        "log" | "ln" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("log() requires 1 argument"))?;
            let x = eval_expr_as_opt_double_sql(arg, col_types)?;
            format!("(CASE WHEN ({x}) > 0.0 THEN ln({x}) ELSE NULL END)")
        }
        "log10" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("log10() requires 1 argument"))?;
            let x = eval_expr_as_opt_double_sql(arg, col_types)?;
            format!("(CASE WHEN ({x}) > 0.0 THEN log10({x}) ELSE NULL END)")
        }
        "min" | "least" => {
            if args.is_empty() {
                bail!("min() requires at least 1 argument");
            }
            // Round 3 #8: non-numeric / missing arguments are skipped (NULL, which
            // least() ignores), as in Gear-1; all of them missing gives NULL.
            let items: Result<Vec<String>> = args
                .iter()
                .map(|a| eval_expr_as_opt_double_sql(a, col_types))
                .collect();
            format!("least({})", items?.join(", "))
        }
        "max" | "greatest" => {
            if args.is_empty() {
                bail!("max() requires at least 1 argument");
            }
            // Round 3 #8: non-numeric / missing arguments are skipped (NULL, which
            // greatest() ignores), as in Gear-1; all of them missing gives NULL.
            let items: Result<Vec<String>> = args
                .iter()
                .map(|a| eval_expr_as_opt_double_sql(a, col_types))
                .collect();
            format!("greatest({})", items?.join(", "))
        }
        _ => return Ok(None),
    }))
}

#[inline(never)]
fn compile_eval_funccall_string_net_time_sql(
    lname: &str,
    args: &[EvalExpr],
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    Ok(match lname {
        "replace" => {
            if args.len() != 3 {
                bail!("replace() requires 3 arguments");
            }
            let s = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let from = eval_expr_as_varchar_sql(&args[1], col_types)?;
            let to = eval_expr_as_varchar_sql(&args[2], col_types)?;
            format!("replace({s}, {from}, {to})")
        }
        "lower" | "tolower" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("lower() requires 1 argument"))?;
            format!("nano_lower({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "upper" | "toupper" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("upper() requires 1 argument"))?;
            format!("upper({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "reverse" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("reverse() requires 1 argument"))?;
            format!("reverse({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "sha256" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("sha256() requires 1 argument"))?;
            format!("sha256({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "md5" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("md5() requires 1 argument"))?;
            format!("md5({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "entropy" | "shannon_entropy" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("entropy() requires 1 argument"))?;
            duckdb_entropy_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "base64_encode" | "base64encode" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("base64_encode() requires 1 argument"))?;
            format!(
                "base64(encode({}))",
                eval_expr_as_varchar_sql(arg, col_types)?
            )
        }
        "base64_decode" | "base64decode" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("base64_decode() requires 1 argument"))?;
            format!(
                "COALESCE(TRY(decode(from_base64({}))), '')",
                eval_expr_as_varchar_sql(arg, col_types)?
            )
        }
        "hex_decode" | "hexdecode" | "fromhex" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("hex_decode() requires 1 argument"))?;
            format!(
                "COALESCE(TRY(decode(from_hex(regexp_replace(trim({}), '^0[xX]', '')))), '')",
                eval_expr_as_varchar_sql(arg, col_types)?
            )
        }
        "extract_domain" | "extractdomain" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("extract_domain() requires 1 argument"))?;
            duckdb_extract_domain_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "extract_tld" | "extracttld" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("extract_tld() requires 1 argument"))?;
            duckdb_extract_tld_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "is_rfc1918" | "is_private_ip" | "isprivateip" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("is_rfc1918() requires 1 argument"))?;
            duckdb_is_rfc1918_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "is_public_ip" | "ispublicip" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("is_public_ip() requires 1 argument"))?;
            let ip = eval_expr_as_varchar_sql(arg, col_types)?;
            format!(
                "(({} = 4) AND NOT {} AND NOT regexp_matches(trim({ip}), '^(169\\.254\\.|0\\.)'))",
                duckdb_ip_version_sql(&ip),
                duckdb_is_rfc1918_sql(&ip)
            )
        }
        "is_loopback" | "isloopback" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("is_loopback() requires 1 argument"))?;
            let ip = eval_expr_as_varchar_sql(arg, col_types)?;
            format!("regexp_matches(trim({ip}), '^(127\\.|::1$)')")
        }
        "ip_version" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("ip_version() requires 1 argument"))?;
            duckdb_ip_version_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "cidrmatch" | "cidr_match" => compile_cidrmatch_eval_sql(args, col_types)?,
        "defang" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("defang() requires 1 argument"))?;
            let s = eval_expr_as_varchar_sql(arg, col_types)?;
            format!("replace(replace({s}, 'http', 'hxxp'), '.', '[.]')")
        }
        "refang" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("refang() requires 1 argument"))?;
            let s = eval_expr_as_varchar_sql(arg, col_types)?;
            format!("replace(replace(replace({s}, 'hxxp', 'http'), '[.]', '.'), '[://]', '://')")
        }
        "urlencode" | "url_encode" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("urlencode() requires 1 argument"))?;
            duckdb_urlencode_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "urldecode" | "url_decode" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("urldecode() requires 1 argument"))?;
            duckdb_urldecode_sql(&eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "now" => format!("{:?}", chrono::Utc::now().timestamp_millis() as f64 / 1000.0),
        "date_trunc" | "datetrunc" => {
            if args.len() != 2 {
                bail!("date_trunc() requires 2 arguments (unit, timestamp)");
            }
            let EvalExpr::StrLit(raw_unit) = &args[0] else {
                bail!("date_trunc() unit (1st argument) must be a string literal");
            };
            let unit = match raw_unit.trim().to_ascii_lowercase().as_str() {
                "second" => "second",
                "minute" => "minute",
                "hour" => "hour",
                "day" => "day",
                "week" => "week",
                "month" => "month",
                "quarter" => "quarter",
                "year" => "year",
                other => bail!("date_trunc() unsupported unit `{other}`"),
            };
            let ts_v = eval_expr_as_varchar_sql(&args[1], col_types)?;
            let ts_utc = duckdb_ts_utc_sql(&ts_v);
            format!("strftime(date_trunc('{unit}', {ts_utc}), '%Y-%m-%dT%H:%M:%SZ')")
        }
        "date_part" | "datepart" => {
            if args.len() != 2 {
                bail!("date_part() requires 2 arguments (part, timestamp)");
            }
            let EvalExpr::StrLit(raw_part) = &args[0] else {
                bail!("date_part() part (1st argument) must be a string literal");
            };
            let part = match raw_part.trim().to_ascii_lowercase().as_str() {
                "year" => "year",
                "quarter" => "quarter",
                "month" => "month",
                "week" => "isoweek",
                "day" => "day",
                "hour" => "hour",
                "minute" => "minute",
                "second" => "second",
                "dayofweek" | "dow" | "isodow" => "isodow",
                "dayofyear" | "doy" => "doy",
                "epoch" => "epoch",
                other => bail!("date_part() unsupported part `{other}`"),
            };
            let ts_v = eval_expr_as_varchar_sql(&args[1], col_types)?;
            let ts_utc = duckdb_ts_utc_sql(&ts_v);
            format!("CAST(date_part('{part}', {ts_utc}) AS DOUBLE)")
        }
        "strftime" => {
            if args.len() != 2 {
                bail!("strftime() requires 2 arguments (timestamp, format)");
            }
            let ts_v = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let ts_utc = duckdb_ts_utc_sql(&ts_v);
            let fmt = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("strftime({ts_utc}, {fmt})")
        }
        "strptime" => {
            if args.len() != 2 {
                bail!("strptime() requires 2 arguments (string, format)");
            }
            let s = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let fmt = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("epoch(TRY(strptime({s}, {fmt})))")
        }
        "len" | "length" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("len() requires 1 argument"))?;
            format!("length({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "trim" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("trim() requires 1 argument"))?;
            format!("trim({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "ltrim" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("ltrim() requires 1 argument"))?;
            format!("ltrim({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "rtrim" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("rtrim() requires 1 argument"))?;
            format!("rtrim({})", eval_expr_as_varchar_sql(arg, col_types)?)
        }
        "substr" | "substring" => {
            if args.len() < 2 || args.len() > 3 {
                bail!("substr() requires 2 or 3 arguments");
            }
            let s = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let raw_start = format!(
                "CAST(trunc({}) AS BIGINT)",
                eval_expr_as_double_sql(&args[1], col_types)?
            );
            // DuckDB's `substring(s, 0, n)` consumes one position before index 1,
            // whereas Rust `npl.rs` treats 0 as 1-based start while preserving
            // negative offsets from the right (NAN-6078 F-12).
            let start = format!(
                "(CASE WHEN ({raw_start}) >= 0 THEN GREATEST(({raw_start}), 1) ELSE ({raw_start}) END)"
            );
            if let Some(len_arg) = args.get(2) {
                let len = format!(
                    "GREATEST(CAST(trunc({}) AS BIGINT), 0)",
                    eval_expr_as_double_sql(len_arg, col_types)?
                );
                format!("substring({s}, {start}, {len})")
            } else {
                format!("substring({s}, {start})")
            }
        }
        "concat" => {
            if args.is_empty() {
                "''".to_string()
            } else {
                let items: Result<Vec<String>> = args
                    .iter()
                    .map(|a| eval_expr_as_varchar_sql(a, col_types))
                    .collect();
                format!("concat({})", items?.join(", "))
            }
        }
        "contains" => {
            if args.len() != 2 {
                bail!("contains() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let needle = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("contains({hay}, {needle})")
        }
        "icontains" => {
            if args.len() != 2 {
                bail!("icontains() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let needle = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("contains(nano_lower({hay}), nano_lower({needle}))")
        }
        "startswith" | "starts_with" => {
            if args.len() != 2 {
                bail!("startswith() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let needle = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("starts_with({hay}, {needle})")
        }
        "endswith" | "ends_with" => {
            if args.len() != 2 {
                bail!("endswith() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let needle = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("ends_with({hay}, {needle})")
        }
        "like" => {
            if args.len() != 2 {
                bail!("like() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let pat = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("(({hay}) ILIKE ({pat}))")
        }
        "match" | "regex_match" => {
            if args.len() != 2 {
                bail!("match() requires 2 arguments");
            }
            let hay = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let pat = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("nano_regex({hay}, {pat}, false)")
        }
        "regexp_extract" => {
            if args.len() < 2 || args.len() > 3 {
                bail!("regexp_extract() requires 2 or 3 arguments");
            }
            let s = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let pat = eval_expr_as_varchar_sql(&args[1], col_types)?;
            if let Some(grp) = args.get(2) {
                let g = format!(
                    "CAST({} AS INTEGER)",
                    eval_expr_as_double_sql(grp, col_types)?
                );
                format!("regexp_extract({s}, {pat}, {g})")
            } else {
                format!("regexp_extract({s}, {pat})")
            }
        }
        "split" => {
            if args.len() != 2 {
                bail!("split() requires 2 arguments");
            }
            let s = eval_expr_as_varchar_sql(&args[0], col_types)?;
            let delim = eval_expr_as_varchar_sql(&args[1], col_types)?;
            format!("string_split({s}, {delim})")
        }
        "mvindex" => {
            if args.len() < 2 {
                bail!("mvindex() requires at least 2 arguments");
            }
            let arr_dt = infer_eval_output_type(&args[0], col_types);
            let arr_sql = if matches!(arr_dt, DataType::List(_) | DataType::LargeList(_)) {
                eval_expr_to_duckdb_sql(&args[0], col_types)?
            } else {
                let v = eval_expr_as_varchar_sql(&args[0], col_types)?;
                format!("CASE WHEN ({v}) = '' THEN CAST([] AS VARCHAR[]) ELSE [{v}] END")
            };
            let idx_sql = format!(
                "CAST({} AS BIGINT)",
                eval_expr_as_double_sql(&args[1], col_types)?
            );
            format!(
                "COALESCE(list_extract(({arr_sql}), CASE WHEN ({idx_sql}) >= 0 THEN ({idx_sql}) + 1 ELSE len({arr_sql}) + ({idx_sql}) + 1 END), '')"
            )
        }
        "mvcount" => {
            let arg = args
                .first()
                .ok_or_else(|| anyhow!("mvcount() requires 1 argument"))?;
            let dt = infer_eval_output_type(arg, col_types);
            if matches!(dt, DataType::List(_) | DataType::LargeList(_)) {
                let arr_sql = eval_expr_to_duckdb_sql(arg, col_types)?;
                format!("CAST(len({arr_sql}) AS BIGINT)")
            } else {
                let v = eval_expr_as_varchar_sql(arg, col_types)?;
                format!("(CASE WHEN ({v}) = '' THEN CAST(0 AS BIGINT) ELSE CAST(1 AS BIGINT) END)")
            }
        }
        "mvjoin" => {
            if args.len() != 2 {
                bail!("mvjoin() requires 2 arguments");
            }
            let dt = infer_eval_output_type(&args[0], col_types);
            let sep = eval_expr_as_varchar_sql(&args[1], col_types)?;
            if matches!(dt, DataType::List(_) | DataType::LargeList(_)) {
                let arr_sql = eval_expr_to_duckdb_sql(&args[0], col_types)?;
                format!("COALESCE(array_to_string(({arr_sql}), {sep}), '')")
            } else {
                eval_expr_as_varchar_sql(&args[0], col_types)?
            }
        }
        "mvfind" => {
            if args.len() != 2 {
                bail!("mvfind() requires 2 arguments");
            }
            let dt = infer_eval_output_type(&args[0], col_types);
            let pat = eval_expr_as_varchar_sql(&args[1], col_types)?;
            if matches!(dt, DataType::List(_) | DataType::LargeList(_)) {
                let arr_sql = eval_expr_to_duckdb_sql(&args[0], col_types)?;
                format!(
                    "(CAST(list_position(list_transform(({arr_sql}), lambda __mv_el: regexp_matches(COALESCE(CAST(__mv_el AS VARCHAR), ''), {pat})), TRUE) AS BIGINT) - 1)"
                )
            } else {
                let v = eval_expr_as_varchar_sql(&args[0], col_types)?;
                format!(
                    "(CASE WHEN regexp_matches(({v}), {pat}) THEN CAST(0 AS BIGINT) ELSE CAST(NULL AS BIGINT) END)"
                )
            }
        }
        other => bail!("unsupported eval function `{other}` in DuckDB"),
    })
}

#[inline(never)]
fn compile_eval_binary_sql(
    op: &BinOp,
    left: &EvalExpr,
    right: &EvalExpr,
    col_types: &HashMap<String, DataType>,
) -> Result<String> {
    Ok(match op {
        BinOp::Concat => {
            let l = eval_expr_as_varchar_sql(left, col_types)?;
            let r = eval_expr_as_varchar_sql(right, col_types)?;
            format!("({l} || {r})")
        }
        BinOp::Add => format!(
            "({} + {})",
            eval_expr_as_double_sql(left, col_types)?,
            eval_expr_as_double_sql(right, col_types)?
        ),
        BinOp::Sub => format!(
            "({} - {})",
            eval_expr_as_double_sql(left, col_types)?,
            eval_expr_as_double_sql(right, col_types)?
        ),
        BinOp::Mul => format!(
            "({} * {})",
            eval_expr_as_double_sql(left, col_types)?,
            eval_expr_as_double_sql(right, col_types)?
        ),
        BinOp::Div => format!(
            "COALESCE({} / NULLIF({}, 0.0), 0.0)",
            eval_expr_as_double_sql(left, col_types)?,
            eval_expr_as_double_sql(right, col_types)?
        ),
        // Round 3 #8: truncated remainder (sign of the dividend), as Gear-1 and Tier-0
        // compute it; DuckDB's fmod differed for negative operands.
        BinOp::Mod => {
            let a = eval_expr_as_double_sql(left, col_types)?;
            let b = eval_expr_as_double_sql(right, col_types)?;
            format!("COALESCE(({a}) - ({b}) * trunc(({a}) / NULLIF(({b}), 0.0)), 0.0)")
        }
        BinOp::And => format!(
            "({} AND {})",
            eval_expr_as_bool_sql(left, col_types)?,
            eval_expr_as_bool_sql(right, col_types)?
        ),
        BinOp::Or => format!(
            "({} OR {})",
            eval_expr_as_bool_sql(left, col_types)?,
            eval_expr_as_bool_sql(right, col_types)?
        ),
        BinOp::Contains => {
            let l = eval_expr_as_varchar_sql(left, col_types)?;
            let r = eval_expr_as_varchar_sql(right, col_types)?;
            format!("contains(nano_lower({l}), nano_lower({r}))")
        }
        BinOp::Like => {
            let l = eval_expr_as_varchar_sql(left, col_types)?;
            let r = eval_expr_as_varchar_sql(right, col_types)?;
            format!("(({l}) ILIKE ({r}))")
        }
        BinOp::Eq | BinOp::Neq => {
            let lt = infer_eval_output_type(left, col_types);
            let rt = infer_eval_output_type(right, col_types);
            let eq_sql = if matches!(lt, DataType::Boolean) && matches!(rt, DataType::Boolean) {
                let ls = eval_expr_as_bool_sql(left, col_types)?;
                let rs = eval_expr_as_bool_sql(right, col_types)?;
                format!("(({ls}) = ({rs}))")
            } else if is_integer_dtype(&lt) && is_integer_dtype(&rt) {
                let ls = eval_expr_to_duckdb_sql(left, col_types)?;
                let rs = eval_expr_to_duckdb_sql(right, col_types)?;
                format!("(CAST(({ls}) AS HUGEINT) IS NOT DISTINCT FROM CAST(({rs}) AS HUGEINT))")
            } else if is_numeric_dtype(&lt) && is_numeric_dtype(&rt) {
                let ls = eval_expr_as_opt_double_sql(left, col_types)?;
                let rs = eval_expr_as_opt_double_sql(right, col_types)?;
                format!("(({ls}) IS NOT DISTINCT FROM ({rs}))")
            } else if matches!(left, EvalExpr::NumLit(_)) || matches!(right, EvalExpr::NumLit(_)) {
                let ls = eval_expr_as_opt_double_sql(left, col_types)?;
                let rs = eval_expr_as_opt_double_sql(right, col_types)?;
                format!("COALESCE((({ls}) = ({rs})), FALSE)")
            } else {
                // Round 3 #8: numeric when both sides parse as finite numbers, else text.
                let ls = eval_expr_as_varchar_sql(left, col_types)?;
                let rs = eval_expr_as_varchar_sql(right, col_types)?;
                format!(
                    "(CASE WHEN (CASE WHEN regexp_full_match(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) IS NOT NULL \
                          AND (CASE WHEN regexp_full_match(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) IS NOT NULL \
                     THEN (CASE WHEN regexp_full_match(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) = (CASE WHEN regexp_full_match(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?[0-9]+') THEN TRY_CAST(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS HUGEINT) END) \
                     WHEN isfinite((CASE WHEN regexp_full_match(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
                          AND isfinite((CASE WHEN regexp_full_match(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END)) \
                     THEN (CASE WHEN regexp_full_match(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({ls}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) = (CASE WHEN regexp_full_match(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)), '[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?') THEN TRY_CAST(trim({rs}, chr(32) || chr(9) || chr(10) || chr(11) || chr(12) || chr(13)) AS DOUBLE) END) \
                     ELSE COALESCE(nano_lower({ls}) = nano_lower({rs}), FALSE) END)"
                )
            };
            if matches!(op, BinOp::Neq) {
                format!("(NOT {eq_sql})")
            } else {
                eq_sql
            }
        }
        BinOp::Lt | BinOp::Lte | BinOp::Gt | BinOp::Gte => {
            let sym = match op {
                BinOp::Lt => "<",
                BinOp::Lte => "<=",
                BinOp::Gt => ">",
                BinOp::Gte => ">=",
                _ => unreachable!(),
            };
            let lt = infer_eval_output_type(left, col_types);
            let rt = infer_eval_output_type(right, col_types);
            if is_integer_dtype(&lt) && is_integer_dtype(&rt) {
                let ls = eval_expr_to_duckdb_sql(left, col_types)?;
                let rs = eval_expr_to_duckdb_sql(right, col_types)?;
                format!(
                    "COALESCE((CAST(({ls}) AS HUGEINT) {sym} CAST(({rs}) AS HUGEINT)), FALSE)"
                )
            } else if is_numeric_dtype(&lt) || is_numeric_dtype(&rt) {
                let ls = eval_expr_as_opt_double_sql(left, col_types)?;
                let rs = eval_expr_as_opt_double_sql(right, col_types)?;
                format!("COALESCE((({ls}) {sym} ({rs})), FALSE)")
            } else {
                // R3-a4-11: one ordering rule shared with the adapter pushdown; integers
                // compare exactly, like Gear-1 eval (`eval_vals_cmp`).
                let ls = eval_expr_as_varchar_sql(left, col_types)?;
                let rs = eval_expr_as_varchar_sql(right, col_types)?;
                duckdb_text_order_two_sql(&ls, &rs, sym)
            }
        }
    })
}

fn arrow_type_to_duckdb_sql(dt: &DataType) -> Result<&'static str> {
    Ok(match dt {
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => "VARCHAR NOT NULL DEFAULT ''",
        DataType::Int8 => "TINYINT",
        DataType::Int16 => "SMALLINT",
        DataType::Int32 => "INTEGER",
        DataType::Int64 => "BIGINT",
        DataType::UInt8 => "UTINYINT",
        DataType::UInt16 => "USMALLINT",
        DataType::UInt32 => "UINTEGER",
        DataType::UInt64 => "UBIGINT",
        DataType::Float32 => "FLOAT",
        DataType::Float64 => "DOUBLE",
        DataType::Boolean => "BOOLEAN",
        DataType::Binary | DataType::FixedSizeBinary(_) => "BLOB",
        other => bail!("unsupported Arrow DataType for DuckDB table: {other:?}"),
    })
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn sql_string_lit(s: &str) -> String {
    if s.contains('\0') {
        // R3-a4-8: DuckDB cannot read a NUL byte inside a quoted literal; spell it `chr(0)`.
        let parts: Vec<String> = s.split('\0').map(|p| format!("'{}'", p.replace('\'', "''"))).collect();
        return format!("({})", parts.join(" || chr(0) || "));
    }
    format!("'{}'", s.replace('\'', "''"))
}

/// Convert Arrow `RecordBatch`es returned by DuckDB into `(column_names, rows)` with `DEFAULT_RESULT_LIMIT` cap.
pub fn record_batches_to_rows(batches: &[RecordBatch]) -> (Vec<String>, Vec<BTreeMap<String, Value>>) {
    record_batches_to_rows_limited(batches, DEFAULT_RESULT_LIMIT)
}

/// Convert Arrow `RecordBatch`es returned by DuckDB into `(column_names, rows)`, capping at `limit` rows
/// so unbounded queries cannot OOM Rust heap.
pub fn record_batches_to_rows_limited(
    batches: &[RecordBatch],
    limit: usize,
) -> (Vec<String>, Vec<BTreeMap<String, Value>>) {
    record_batches_to_rows_with_array_leaves(batches, limit, &HashSet::new())
}

/// Convert Arrow `RecordBatch`es returned by DuckDB into `(column_names, rows)`, decoding
/// multi-element JSON-encoded Dremel array-leaf columns back into `Value::Array` and enforcing
/// [`configured_gear2_max_result_bytes`] so materialized `Vec<BTreeMap>` rows stay memory-bounded.
pub fn record_batches_to_rows_with_array_leaves(
    batches: &[RecordBatch],
    limit: usize,
    array_leaf_cols: &HashSet<String>,
) -> (Vec<String>, Vec<BTreeMap<String, Value>>) {
    let (cols, rows, _) = record_batches_to_rows_with_array_leaves_capped(
        batches,
        limit,
        array_leaf_cols,
        configured_gear2_max_result_bytes(),
    );
    (cols, rows)
}

/// Like [`record_batches_to_rows_with_array_leaves`], enforcing an explicit `byte_cap` (`0`
/// disables) over the materialized `BTreeMap<String, Value>` rows and returning `bytes_capped = true`
/// when conversion stopped early due to the byte budget (Carbon #482 #4).
pub fn record_batches_to_rows_with_array_leaves_capped(
    batches: &[RecordBatch],
    limit: usize,
    array_leaf_cols: &HashSet<String>,
    byte_cap: usize,
) -> (Vec<String>, Vec<BTreeMap<String, Value>>, bool) {
    let Some(first) = batches.first() else {
        return (Vec::new(), Vec::new(), false);
    };
    let cols: Vec<String> = first
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let is_arr_col: Vec<bool> = cols
        .iter()
        .map(|c| array_leaf_cols.contains(c))
        .collect();
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    let cap = total_rows.min(limit);
    let mut rows = Vec::with_capacity(cap.min(4_096));
    let mut total_bytes = 0usize;
    let mut bytes_capped = false;
    'outer: for batch in batches {
        for r in 0..batch.num_rows() {
            if rows.len() >= cap {
                break 'outer;
            }
            let mut map = BTreeMap::new();
            for (c_idx, name) in cols.iter().enumerate() {
                let mut v = arrow_cell_to_json(batch.column(c_idx).as_ref(), r);
                if is_arr_col[c_idx] {
                    if let Value::String(ref s) = v {
                        if s.starts_with('[') && s.ends_with(']') {
                            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(s) {
                                if items.len() >= 2 || items.iter().any(Value::is_object) {
                                    v = Value::Array(items);
                                }
                            }
                        }
                    }
                }
                map.insert(name.clone(), v);
            }
            if byte_cap > 0 {
                let row_est = estimate_row_map_bytes(&map);
                // P2-09: Enforce `byte_cap` strictly on every row, including row 0, so a single
                // oversized row can never blow past the configured result byte budget.
                if total_bytes.saturating_add(row_est) > byte_cap {
                    bytes_capped = true;
                    break 'outer;
                }
                total_bytes = total_bytes.saturating_add(row_est);
            }
            rows.push(map);
        }
    }
    (cols, rows, bytes_capped)
}

fn arrow_cell_to_json(arr: &dyn Array, row: usize) -> Value {
    if arr.is_null(row) {
        return Value::String(String::new());
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeStringArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringViewArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int32Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int16Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int8Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt64Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt32Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt16Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt8Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float64Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float32Array>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<BooleanArray>() {
        return json!(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Decimal128Array>() {
        let scale = a.scale();
        let raw = a.value(row);
        if scale == 0 {
            return json!(raw as i64);
        }
        return json!((raw as f64) / 10f64.powi(scale as i32));
    }
    if let Some(a) = arr.as_any().downcast_ref::<ListArray>() {
        let vals = a.value(row);
        let items: Vec<Value> = (0..vals.len())
            .map(|i| arrow_cell_to_json(vals.as_ref(), i))
            .collect();
        return Value::Array(items);
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeListArray>() {
        let vals = a.value(row);
        let items: Vec<Value> = (0..vals.len())
            .map(|i| arrow_cell_to_json(vals.as_ref(), i))
            .collect();
        return Value::Array(items);
    }
    Value::String(String::new())
}

#[inline]
fn estimate_row_vec_bytes(row: &[Value]) -> usize {
    let mut sum = 32usize;
    for v in row {
        sum = sum
            .saturating_add(24)
            .saturating_add(estimate_json_value_bytes(v));
    }
    sum
}

/// Convert owned Arrow `RecordBatch`es into `(column_names, positional_rows, bytes_capped)` while
/// preserving SQL `NULL` as `Value::Null` (essential for `LEFT`/`FULL OUTER JOIN` queries),
/// freeing each `RecordBatch` as it is consumed, and enforcing both `max_rows` and `byte_cap`.
fn record_batches_to_value_rows_capped(
    batches: Vec<RecordBatch>,
    max_rows: usize,
    byte_cap: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<String>, Vec<Vec<Value>>, bool)> {
    let Some(first) = batches.first() else {
        return Ok((Vec::new(), Vec::new(), false));
    };
    let cols: Vec<String> = first
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    let num_cols = cols.len();
    let total_rows: usize = batches.iter().map(RecordBatch::num_rows).sum();
    let cap = total_rows.min(max_rows);
    let mut rows: Vec<Vec<Value>> = Vec::with_capacity(cap.min(4_096));
    let mut total_bytes = 0usize;
    let mut bytes_capped = false;

    'outer: for batch in batches {
        for r in 0..batch.num_rows() {
            if rows.len() >= cap {
                break 'outer;
            }
            if (r & 0x3ff) == 0 && cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("query cancelled");
            }
            let mut row = Vec::with_capacity(num_cols);
            for c_idx in 0..num_cols {
                row.push(arrow_cell_to_json_preserve_null(batch.column(c_idx).as_ref(), r));
            }
            if byte_cap > 0 {
                let row_est = estimate_row_vec_bytes(&row);
                if total_bytes.saturating_add(row_est) > byte_cap {
                    bytes_capped = true;
                    break 'outer;
                }
                total_bytes = total_bytes.saturating_add(row_est);
            }
            rows.push(row);
        }
        drop(batch);
    }

    Ok((cols, rows, bytes_capped))
}

fn arrow_cell_to_json_preserve_null(arr: &dyn Array, row: usize) -> Value {
    if arr.is_null(row) {
        return Value::Null;
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeStringArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<StringViewArray>() {
        return Value::String(a.value(row).to_string());
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int64Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int32Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int16Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Int8Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt64Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt32Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt16Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<UInt8Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float64Array>() {
        return serde_json::Number::from_f64(a.value(row))
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(a) = arr.as_any().downcast_ref::<Float32Array>() {
        return serde_json::Number::from_f64(a.value(row) as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(a) = arr.as_any().downcast_ref::<BooleanArray>() {
        return Value::Bool(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<Decimal128Array>() {
        let scale = a.scale();
        let raw = a.value(row);
        if scale == 0 {
            if let Ok(i) = i64::try_from(raw) {
                return Value::from(i);
            }
            if let Ok(u) = u64::try_from(raw) {
                return Value::from(u);
            }
        }
        return serde_json::Number::from_f64((raw as f64) / 10f64.powi(scale as i32))
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(a) = arr.as_any().downcast_ref::<ListArray>() {
        let vals = a.value(row);
        let items: Vec<Value> = (0..vals.len())
            .map(|i| arrow_cell_to_json_preserve_null(vals.as_ref(), i))
            .collect();
        return Value::Array(items);
    }
    if let Some(a) = arr.as_any().downcast_ref::<LargeListArray>() {
        let vals = a.value(row);
        let items: Vec<Value> = (0..vals.len())
            .map(|i| arrow_cell_to_json_preserve_null(vals.as_ref(), i))
            .collect();
        return Value::Array(items);
    }
    if let Some(a) = arr.as_any().downcast_ref::<crate::arrow::array::StructArray>() {
        let mut obj = serde_json::Map::with_capacity(a.num_columns());
        for (field, col) in a.fields().iter().zip(a.columns().iter()) {
            obj.insert(
                field.name().clone(),
                arrow_cell_to_json_preserve_null(col.as_ref(), row),
            );
        }
        return Value::Object(obj);
    }
    if let Some(a) = arr
        .as_any()
        .downcast_ref::<crate::arrow::array::TimestampMillisecondArray>()
    {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr
        .as_any()
        .downcast_ref::<crate::arrow::array::TimestampMicrosecondArray>()
    {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr
        .as_any()
        .downcast_ref::<crate::arrow::array::TimestampSecondArray>()
    {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr
        .as_any()
        .downcast_ref::<crate::arrow::array::TimestampNanosecondArray>()
    {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<crate::arrow::array::Date32Array>() {
        return Value::from(a.value(row));
    }
    if let Some(a) = arr.as_any().downcast_ref::<crate::arrow::array::Date64Array>() {
        return Value::from(a.value(row));
    }
    Value::Null
}

// =============================================================================
// Cold-Tier Apache Parquet Export & Transparent Hot NVMe + Cold Parquet Federation
// =============================================================================

static PARQUET_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const COLD_PARQUET_CHUNK_ROWS: usize = 8_192;

const RESERVED_PARQUET_COLS: &[&str] = &[
    "_id",
    "event_time_ms",
    "ingest_time_ms",
    "class_uid",
    "ocsf_version",
    "tenant_id",
    "source_type_id",
    "source_type",
    "_ocsf_json",
];

/// `true` if `col` collides (ASCII case-insensitively, as DuckDB resolves identifiers) with one
/// of the canonical [`RESERVED_PARQUET_COLS`] or an internal helper name (f032).
fn is_reserved_parquet_col(col: &str) -> bool {
    col.is_empty()
        || col.starts_with('_')
        || col.eq_ignore_ascii_case("unmapped_tail")
        || RESERVED_PARQUET_COLS.iter().any(|r| r.eq_ignore_ascii_case(col))
}

/// Deduplicate column names the way DuckDB compares identifiers: ASCII case-insensitively
/// (f032). Payload keys are attacker-influenced, and `foo` + `Foo` in one `CREATE TABLE` is a
/// duplicate-column error that failed a whole Parquet seal (WAL replay then crash-looped) or a
/// whole select-all query. One deterministic name survives per folded key: the all-lowercase
/// spelling when present (OCSF keys are snake_case), else the byte-wise smallest. Data under
/// the dropped spelling is not lost: `_ocsf_json` keeps the full payload. Output is sorted.
pub(crate) fn dedupe_cols_case_insensitive<I, S>(cols: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut by_folded: BTreeMap<String, String> = BTreeMap::new();
    for c in cols {
        let c: String = c.into();
        let folded = c.to_ascii_lowercase();
        match by_folded.get_mut(&folded) {
            None => {
                by_folded.insert(folded, c);
            }
            Some(cur) => {
                let cur_is_lower = *cur == folded;
                let c_is_lower = c == folded;
                if (c_is_lower && !cur_is_lower) || (c_is_lower == cur_is_lower && c < *cur) {
                    *cur = c;
                }
            }
        }
    }
    let mut out: Vec<String> = by_folded.into_values().collect();
    out.sort();
    out
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InferredColKind {
    Int64,
    UInt64,
    Float64,
    Bool,
    Utf8,
}

fn classify_json_col_kind<'a, I>(vals: I) -> InferredColKind
where
    I: IntoIterator<Item = Option<&'a Value>>,
{
    let mut saw_any = false;
    let mut all_i64 = true;
    let mut all_u64 = true;
    let mut all_f64 = true;
    let mut all_bool = true;

    for v_opt in vals {
        let Some(v) = v_opt else {
            continue;
        };
        match v {
            Value::Null => continue,
            Value::String(s) if s.is_empty() => continue,
            Value::Bool(_) => {
                saw_any = true;
                all_i64 = false;
                all_u64 = false;
                all_f64 = false;
            }
            Value::Number(n) => {
                saw_any = true;
                all_bool = false;
                if n.as_i64().is_none() {
                    all_i64 = false;
                }
                if n.as_u64().is_none() {
                    all_u64 = false;
                }
                if n.as_f64().is_none_or(|f| !f.is_finite()) {
                    all_f64 = false;
                }
            }
            _ => {
                return InferredColKind::Utf8;
            }
        }
    }

    if !saw_any {
        return InferredColKind::Utf8;
    }
    if all_bool {
        InferredColKind::Bool
    } else if all_i64 {
        InferredColKind::Int64
    } else if all_u64 {
        InferredColKind::UInt64
    } else if all_f64 {
        InferredColKind::Float64
    } else {
        InferredColKind::Utf8
    }
}

fn validate_sha256_hex(hex_str: &str) -> Result<&str> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("invalid cold Parquet SHA-256 digest {hex_str:?}");
    }
    Ok(hex_str)
}

fn verify_parquet_magic(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 8 || &bytes[..4] != b"PAR1" || &bytes[bytes.len() - 4..] != b"PAR1" {
        bail!(
            "invalid Apache Parquet payload (len={}, missing PAR1 magic)",
            bytes.len()
        );
    }
    Ok(())
}

/// Export a slice of [`OcsfRecord`]s into a real Zstd-compressed Apache Parquet byte buffer via
/// bundled MIT DuckDB (`COPY ... (FORMAT PARQUET, COMPRESSION ZSTD)`).
///
/// Always emits the 9 canonical OCSF/RBAC columns (`_id`, `event_time_ms`, `ingest_time_ms`,
/// `class_uid`, `ocsf_version`, `tenant_id`, `source_type_id`, `source_type`, `_ocsf_json`) plus
/// typed promoted scalar columns for interoperability with DuckDB, Spark, Polars, and PyArrow.
pub fn export_records_to_parquet_bytes(
    records: &[OcsfRecord],
    tenant_id: &str,
    promoted_scalar_cols: &[String],
    scratch_dir: &Path,
) -> Result<Vec<u8>> {
    export_records_to_parquet_bytes_with_tenants(
        records,
        tenant_id,
        None,
        promoted_scalar_cols,
        scratch_dir,
    )
}

/// Parquet file-level `KV_METADATA` key written by [`export_segment_to_parquet_bytes`]:
/// `"1"` proves every non-system scalar column present in the source segment was promoted into a
/// physical Parquet column (zero 128-column truncation, zero case-folded collisions, zero
/// non-system reserved drops including `_json_meta`, zero `__spilled_root__` risk, and exact
/// `nano_array_paths` metadata recorded), so cold readers can treat an absent scalar column as
/// NULL/empty with ZERO `_ocsf_json` I/O.
pub(crate) const COLD_PARQUET_PROMOTED_COMPLETE_META_KEY: &str = "nano_promoted_complete";

/// Parquet file-level `KV_METADATA` key storing the sorted JSON array of normalized array-of-struct
/// paths (`footer.all_array_paths`) present in the source segment when `nano_promoted_complete="1"`.
pub(crate) const COLD_PARQUET_ARRAY_PATHS_META_KEY: &str = "nano_array_paths";

/// Maximum serialized byte length for [`COLD_PARQUET_ARRAY_PATHS_META_KEY`] in Parquet `KV_METADATA`.
const MAX_COLD_PARQUET_ARRAY_PATHS_META_BYTES: usize = 64 * 1024;

/// Exact-case canonical segment system/envelope columns that are already materialized verbatim
/// as the 9 fixed Parquet envelope columns or `unmapped_tail`. Any other column rejected by
/// `is_reserved_parquet_col` (such as `_json_meta`, custom `_...` keys, or case-colliding
/// `Class_UID` / `Source_Type`) means `_ocsf_json` holds data not represented in promoted scalar
/// columns, so `nano_promoted_complete` MUST fail closed to `"0"`.
fn is_canonical_segment_system_col(col: &str) -> bool {
    matches!(
        col,
        "_id"
            | "_event_time_ms"
            | "_ingest_time_ms"
            | "_class_uid"
            | "_source_type_id"
            | "_source_type"
            | "_ocsf_version"
            | "unmapped_tail"
            | "event_time_ms"
            | "ingest_time_ms"
            | "class_uid"
            | "ocsf_version"
            | "tenant_id"
            | "source_type_id"
            | "source_type"
    )
}

/// Default Zstd compression level for cold Parquet exports (`NANO_OCSF_PARQUET_ZSTD_LEVEL`).
/// Level 6 cuts `_ocsf_json` + promoted-column Parquet size noticeably vs DuckDB's default level 3
/// while keeping L2 cold-tiering CPU fast and 100% compatible with DuckDB, Arrow, Spark, and Polars.
pub const DEFAULT_COLD_PARQUET_ZSTD_LEVEL: u8 = 6;
/// Environment variable overriding [`DEFAULT_COLD_PARQUET_ZSTD_LEVEL`] (`1..=22`).
pub const COLD_PARQUET_ZSTD_LEVEL_ENV: &str = "NANO_OCSF_PARQUET_ZSTD_LEVEL";

/// Flush & checkpoint the file-backed DuckDB export DB every `16,384` appended rows so wide L2
/// segments (250k+ rows, 128 cols + `_ocsf_json`) spill base-table row groups to `export.duckdb`
/// on disk instead of pinning large uncommitted transactions in RAM.
const COLD_PARQUET_CHECKPOINT_ROWS: usize = 16_384;

/// Maximum promoted scalar columns exported alongside the 9 canonical OCSF/RBAC columns.
pub(crate) const COLD_PARQUET_MAX_PROMOTED_SCALAR_COLS: usize = 128;

/// Resolve configured Zstd compression level for cold Parquet exports (`1..=22`, default `6`).
pub fn configured_cold_parquet_zstd_level() -> u8 {
    std::env::var(COLD_PARQUET_ZSTD_LEVEL_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|lvl| lvl.clamp(1, 22))
        .unwrap_or(DEFAULT_COLD_PARQUET_ZSTD_LEVEL)
}

/// RAII session owning a file-backed temporary DuckDB export connection and its spill directory.
/// Guarantees the DuckDB [`Connection`] is ALWAYS dropped (closing `export.duckdb` file handles)
/// BEFORE `spill_dir` is recursively deleted — even on early `?` error returns — and trims the
/// C++ allocator afterward.
struct ColdParquetExportSession {
    conn: Option<Connection>,
    memory_limit_mib: u64,
    _owned_spill: OwnedExecutorTempDir,
}

impl ColdParquetExportSession {
    fn conn(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("ColdParquetExportSession connection accessed before drop")
    }
}

impl Drop for ColdParquetExportSession {
    fn drop(&mut self) {
        drop(self.conn.take());
        trim_duckdb_allocator();
    }
}

fn is_high_priority_cold_hunt_col(col: &str) -> bool {
    matches!(
        col,
        "activity_id"
            | "activity_name"
            | "action_id"
            | "category_uid"
            | "disposition_id"
            | "logon_type_id"
            | "message"
            | "metadata.log_source"
            | "metadata.uid"
            | "severity_id"
            | "status_id"
            | "type_uid"
    ) || col.starts_with("src_endpoint.")
        || col.starts_with("dst_endpoint.")
        || col.starts_with("device.")
        || col.starts_with("actor.")
        || col.starts_with("user.")
        || col.starts_with("process.")
        || col.starts_with("file.")
        || col.starts_with("http_request.")
        || col.starts_with("http_response.")
        || col.starts_with("query.")
        || col.starts_with("connection_info.")
        || col.starts_with("traffic.")
        || col.starts_with("api.")
        || col.starts_with("cloud.")
        || col.starts_with("metadata.product.")
}

/// Cap promoted scalar columns at `cap`, keeping alphabetical order when `cols.len() <= cap` and
/// prioritizing high-value SIEM hunt columns (endpoints, identity, process, file, HTTP, DNS, enums)
/// before alphabetical tie-breaking when a wide segment exceeds `cap`.
fn select_promoted_cold_scalar_cols(cols: Vec<String>, cap: usize) -> (Vec<String>, bool) {
    if cols.len() <= cap {
        return (cols, false);
    }
    let mut priority = Vec::new();
    let mut rest = Vec::new();
    for c in cols {
        if is_high_priority_cold_hunt_col(&c) {
            priority.push(c);
        } else {
            rest.push(c);
        }
    }
    let mut selected = Vec::with_capacity(cap);
    for c in priority.into_iter().chain(rest) {
        if selected.len() >= cap {
            break;
        }
        selected.push(c);
    }
    selected.sort();
    (selected, true)
}

fn segment_may_have_spilled_root_for_export(reader: &SegmentReader) -> bool {
    reader.may_have_spilled_root_columns()
}

fn open_cold_parquet_export_conn(
    scratch_dir: &Path,
    scalar_cols: &[String],
    col_kinds: &[InferredColKind],
    memory_limit_override: Option<&str>,
) -> Result<ColdParquetExportSession> {
    let spill_seq = PARQUET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let spill_dir = scratch_dir.join(format!(
        "pq_export_{}_{}",
        process_spill_boot_id(),
        spill_seq
    ));
    let guarded = crate::query::spill_cleanup::OwnedSpillDir::wrap_existing(spill_dir.clone())?;
    let owned_spill = OwnedExecutorTempDir { _dir: guarded };

    // Use a file-backed DuckDB database inside `spill_dir` (NOT `Connection::open_in_memory()`!)
    // so DuckDB can checkpoint & evict `_cold_export` base-table row groups to disk when exporting
    // wide 100k–500k row L2 segments under tight RAM limits (`temp_directory` alone cannot spill
    // in-memory base tables!).
    let db_path = spill_dir.join("export.duckdb");
    let conn =
        Connection::open(&db_path).context("open internal file-backed DuckDB Parquet exporter")?;
    let memory_limit = memory_limit_override
        .map(str::to_string)
        .unwrap_or_else(crate::sizing::resolved_parquet_export_memory_limit);
    let memory_limit_mib = crate::sizing::parse_human_memory_mib(&memory_limit)
        .unwrap_or_else(crate::sizing::resolved_parquet_export_memory_limit_mib);
    let export_threads = if memory_limit_mib <= 512 { 1 } else { 2 };
    let session = ColdParquetExportSession {
        conn: Some(conn),
        memory_limit_mib,
        _owned_spill: owned_spill,
    };

    let export_allowed =
        normalize_allowed_directories(&[scratch_dir.to_path_buf(), spill_dir.clone()]);
    let mut export_pragmas = format!(
        "SET memory_limit = {};\n\
         SET temp_directory = {};\n\
         SET threads = {export_threads};\n\
         SET preserve_insertion_order = false;\n",
        sql_string_lit(&memory_limit),
        sql_string_lit(&spill_dir.to_string_lossy())
    );
    export_pragmas.push_str(DUCKDB_EXTENSION_LOCKDOWN_PRAGMAS);
    if let Some(allow_pragma) = format_allowed_directories_pragma(&export_allowed) {
        export_pragmas.push_str(&allow_pragma);
    }
    export_pragmas.push_str("SET enable_external_access = false;\nSET lock_configuration = true;\n");
    session.conn().execute_batch(&export_pragmas)?;

    let mut ddl_cols = vec![
        format!("{} VARCHAR NOT NULL DEFAULT ''", quote_ident("_id")),
        format!("{} BIGINT NOT NULL", quote_ident("event_time_ms")),
        format!("{} BIGINT NOT NULL", quote_ident("ingest_time_ms")),
        format!("{} BIGINT NOT NULL", quote_ident("class_uid")),
        format!(
            "{} VARCHAR NOT NULL DEFAULT ''",
            quote_ident("ocsf_version")
        ),
        format!("{} VARCHAR NOT NULL DEFAULT ''", quote_ident("tenant_id")),
        format!("{} BIGINT NOT NULL", quote_ident("source_type_id")),
        format!(
            "{} VARCHAR NOT NULL DEFAULT ''",
            quote_ident("source_type")
        ),
        format!("{} VARCHAR NOT NULL DEFAULT ''", quote_ident("_ocsf_json")),
    ];
    for (col, kind) in scalar_cols.iter().zip(col_kinds) {
        let ty = match kind {
            InferredColKind::Int64 => "BIGINT",
            InferredColKind::UInt64 => "UBIGINT",
            InferredColKind::Float64 => "DOUBLE",
            InferredColKind::Bool => "BOOLEAN",
            InferredColKind::Utf8 => "VARCHAR NOT NULL DEFAULT ''",
        };
        ddl_cols.push(format!("{} {ty}", quote_ident(col)));
    }
    let ddl = format!(
        "CREATE TABLE \"_cold_export\" ({});",
        ddl_cols.join(", ")
    );
    session.conn().execute_batch(&ddl)?;
    Ok(session)
}

fn append_records_chunk_to_parquet_appender(
    app: &mut Appender<'_>,
    chunk: &[OcsfRecord],
    tenant_id: &str,
    chunk_tenants: Option<&[String]>,
    scalar_cols: &[String],
    col_kinds: &[InferredColKind],
) -> Result<()> {
    let n = chunk.len();
    if n == 0 {
        return Ok(());
    }
    let mut ids = Vec::with_capacity(n);
    let mut ev_ts = Vec::with_capacity(n);
    let mut ing_ts = Vec::with_capacity(n);
    let mut classes = Vec::with_capacity(n);
    let mut versions = Vec::with_capacity(n);
    let mut tenants = Vec::with_capacity(n);
    let mut st_ids = Vec::with_capacity(n);
    let mut st_names = Vec::with_capacity(n);
    let mut jsons = Vec::with_capacity(n);

    for (i, rec) in chunk.iter().enumerate() {
        ids.push(uuid::Uuid::from_bytes(rec.id).to_string());
        ev_ts.push(rec.event_time_ms);
        ing_ts.push(rec.ingest_time_ms);
        classes.push(rec.class_uid as i64);
        versions.push(rec.ocsf_version.as_str().to_string());
        tenants.push(match chunk_tenants {
            Some(rt) => rt[i].clone(),
            None => tenant_id.to_string(),
        });
        st_ids.push(rec.source_type_id as i64);
        st_names.push(rec.source_type.clone());
        jsons.push(serde_json::to_string(&rec.payload)?);
    }

    let mut batch_cols: Vec<(String, ColumnBuffer)> = Vec::with_capacity(9 + scalar_cols.len());
    batch_cols.push(("_id".into(), ColumnBuffer::Utf8(ids)));
    batch_cols.push(("event_time_ms".into(), ColumnBuffer::Int64(ev_ts)));
    batch_cols.push(("ingest_time_ms".into(), ColumnBuffer::Int64(ing_ts)));
    batch_cols.push(("class_uid".into(), ColumnBuffer::Int64(classes)));
    batch_cols.push(("ocsf_version".into(), ColumnBuffer::Utf8(versions)));
    batch_cols.push(("tenant_id".into(), ColumnBuffer::Utf8(tenants)));
    batch_cols.push(("source_type_id".into(), ColumnBuffer::Int64(st_ids)));
    batch_cols.push(("source_type".into(), ColumnBuffer::Utf8(st_names)));
    batch_cols.push(("_ocsf_json".into(), ColumnBuffer::Utf8(jsons)));

    for (col, kind) in scalar_cols.iter().zip(col_kinds) {
        let buf = match kind {
            InferredColKind::Int64 => {
                let mut v = Vec::with_capacity(n);
                for rec in chunk {
                    v.push(json_get_path(&rec.payload, col).and_then(Value::as_i64));
                }
                ColumnBuffer::OptInt64(v)
            }
            InferredColKind::UInt64 => {
                let mut v = Vec::with_capacity(n);
                for rec in chunk {
                    v.push(json_get_path(&rec.payload, col).and_then(Value::as_u64));
                }
                ColumnBuffer::OptUInt64(v)
            }
            InferredColKind::Float64 => {
                let mut v = Vec::with_capacity(n);
                for rec in chunk {
                    v.push(
                        json_get_path(&rec.payload, col)
                            .and_then(Value::as_f64)
                            .filter(|f| f.is_finite()),
                    );
                }
                ColumnBuffer::OptFloat64(v)
            }
            InferredColKind::Bool => {
                let mut v = Vec::with_capacity(n);
                for rec in chunk {
                    v.push(json_get_path(&rec.payload, col).and_then(Value::as_bool));
                }
                ColumnBuffer::OptBool(v)
            }
            InferredColKind::Utf8 => {
                let mut v = Vec::with_capacity(n);
                for rec in chunk {
                    let s = json_get_path(&rec.payload, col)
                        .map(json_value_to_canonical_string)
                        .unwrap_or_default();
                    v.push(s);
                }
                ColumnBuffer::Utf8(v)
            }
        };
        batch_cols.push((col.clone(), buf));
    }

    let rb = build_arrow_batch(batch_cols)?;
    app.append_record_batch(rb)?;
    Ok(())
}

fn finish_cold_parquet_export(
    session: ColdParquetExportSession,
    scratch_dir: &Path,
    promoted_scalars_complete: bool,
    array_paths_json: Option<&str>,
    zstd_level: u8,
) -> Result<Vec<u8>> {
    let pid = std::process::id();
    let seq = PARQUET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = scratch_dir.join(format!(".cold_export_{pid}_{seq}.parquet"));
    let _cleanup = TempFileGuard(tmp_path.clone());

    let effective_complete = promoted_scalars_complete && array_paths_json.is_some();
    let complete_flag = if effective_complete { "1" } else { "0" };
    let zstd_lvl = zstd_level.clamp(1, 22);
    // Bound Parquet row-group uncompressed buffer size alongside the 65,536-row cap so wide
    // `_ocsf_json` L2 segments flush cleanly to Parquet even under tight 64–256 MiB RAM limits
    // without allocating giant multi-100 MiB contiguous row-group write buffers!
    let rg_bytes_mb: u64 = if session.memory_limit_mib <= 128 {
        8
    } else if session.memory_limit_mib <= 512 {
        16
    } else {
        32
    };
    // Checkpoint any remaining appended rows to `export.duckdb` on disk before `COPY` allocates
    // its Parquet encoder buffers so base-table pages are evictable under tight RAM.
    if let Err(e) = session
        .conn()
        .execute_batch("CHECKPOINT;")
        .context("DuckDB pre-COPY CHECKPOINT failed")
    {
        drop(session);
        return Err(e);
    }
    let kv_meta_sql = match (effective_complete, array_paths_json) {
        (true, Some(arr_json)) => format!(
            "KV_METADATA {{ '{COLD_PARQUET_PROMOTED_COMPLETE_META_KEY}': '1', '{COLD_PARQUET_ARRAY_PATHS_META_KEY}': {} }}",
            sql_string_lit(arr_json)
        ),
        _ => format!(
            "KV_METADATA {{ '{COLD_PARQUET_PROMOTED_COMPLETE_META_KEY}': '{complete_flag}' }}"
        ),
    };
    let copy_sql = format!(
        "COPY \"_cold_export\" TO {} (FORMAT PARQUET, COMPRESSION ZSTD, COMPRESSION_LEVEL {zstd_lvl}, ROW_GROUP_SIZE 65536, ROW_GROUP_SIZE_BYTES '{rg_bytes_mb}MB', {kv_meta_sql});",
        sql_string_lit(&tmp_path.to_string_lossy())
    );
    let copy_res = session
        .conn()
        .execute_batch(&copy_sql)
        .context("DuckDB COPY TO Parquet failed");
    // Drop DuckDB Connection BEFORE removing its `temp_directory` spill dir and reclaim glibc pages.
    drop(session);
    copy_res?;

    let bytes = std::fs::read(&tmp_path)
        .with_context(|| format!("read exported Parquet {}", tmp_path.display()))?;
    verify_parquet_magic(&bytes)?;
    Ok(bytes)
}

/// Infer Parquet column kinds for a [`SegmentReader`] strictly from stripe header metadata
/// (`O(stripes * cols)` with ZERO record materialization).
fn infer_segment_parquet_col_kinds(
    reader: &SegmentReader,
    scalar_cols: &[String],
) -> Vec<InferredColKind> {
    let stripe_count = reader.stripe_count();
    scalar_cols
        .iter()
        .map(|col| {
            let mut saw_str = false;
            let mut saw_i64 = false;
            let mut saw_i64_possibly_negative = false;
            let mut saw_u64 = false;
            let mut saw_f64 = false;
            let mut saw_bool = false;
            for s_idx in 0..stripe_count {
                let Some(s_dir) = reader.stripe_dir(s_idx) else {
                    continue;
                };
                let Some(meta) = s_dir.columns.get(col) else {
                    continue;
                };
                if meta.is_polymorphic {
                    return InferredColKind::Utf8;
                }
                match meta.dtype {
                    ColumnDtype::String | ColumnDtype::Fixed16 => saw_str = true,
                    ColumnDtype::Int64 => {
                        saw_i64 = true;
                        // `min_u64` for `Int64` is biased by `1 << 63` (`encode_i64_ordered`), so
                        // `m >= (1 << 63)` proves every value in this stripe is non-negative and
                        // safely widens to `UInt64` if another stripe holds `u64 > i64::MAX`.
                        if meta.min_u64.is_none_or(|m| m < (1u64 << 63)) {
                            saw_i64_possibly_negative = true;
                        }
                    }
                    ColumnDtype::UInt64 => saw_u64 = true,
                    ColumnDtype::Float64 => saw_f64 = true,
                    ColumnDtype::Bool => saw_bool = true,
                }
            }
            if saw_str {
                InferredColKind::Utf8
            } else if saw_bool && !saw_i64 && !saw_u64 && !saw_f64 {
                InferredColKind::Bool
            } else if saw_i64 && !saw_u64 && !saw_f64 && !saw_bool {
                InferredColKind::Int64
            } else if saw_u64 && !saw_f64 && !saw_bool && !saw_i64_possibly_negative {
                InferredColKind::UInt64
            } else if saw_u64 && !saw_f64 && !saw_bool {
                // Mixed negative `i64` + `u64 > i64::MAX`: preserve full 64-bit precision as Utf8
                // rather than truncating above `2^53` in `DOUBLE`.
                InferredColKind::Utf8
            } else if saw_f64 && !saw_bool {
                InferredColKind::Float64
            } else {
                InferredColKind::Utf8
            }
        })
        .collect()
}

/// Like [`export_records_to_parquet_bytes`], with an optional per-row tenant (same length as
/// `records`) for objects holding more than one tenant (GDPR cold rewrite, R2 review P1-4).
pub fn export_records_to_parquet_bytes_with_tenants(
    records: &[OcsfRecord],
    tenant_id: &str,
    row_tenants: Option<&[String]>,
    promoted_scalar_cols: &[String],
    scratch_dir: &Path,
) -> Result<Vec<u8>> {
    if let Some(rt) = row_tenants {
        if rt.len() != records.len() {
            bail!("row_tenants has {} entries for {} records", rt.len(), records.len());
        }
    }
    if records.is_empty() {
        bail!("cannot export 0 records to cold Parquet");
    }
    std::fs::create_dir_all(scratch_dir)
        .with_context(|| format!("create cold Parquet scratch dir {}", scratch_dir.display()))?;

    // Deduplicate & sort promoted scalar columns, excluding reserved/internal system names.
    // Both checks are ASCII case-insensitive because DuckDB identifiers are (f032): a payload
    // key `Class_UID` or a `foo`/`Foo` pair must not make `CREATE TABLE` fail the seal.
    let deduped_cols: Vec<String> = dedupe_cols_case_insensitive(
        promoted_scalar_cols
            .iter()
            .filter(|c| !is_reserved_parquet_col(c))
            .cloned(),
    );
    // Cap promoted columns so wide segments stay lean while `_ocsf_json` preserves 100% of fields.
    let (scalar_cols, _truncated_cols) =
        select_promoted_cold_scalar_cols(deduped_cols, COLD_PARQUET_MAX_PROMOTED_SCALAR_COLS);

    let col_kinds: Vec<InferredColKind> = scalar_cols
        .iter()
        .map(|col| classify_json_col_kind(records.iter().map(|r| json_get_path(&r.payload, col))))
        .collect();

    let session = open_cold_parquet_export_conn(scratch_dir, &scalar_cols, &col_kinds, None)?;

    {
        let mut rows_since_checkpoint = 0usize;
        let mut app = Some(session.conn().appender("_cold_export")?);
        for (chunk_idx, chunk) in records.chunks(COLD_PARQUET_CHUNK_ROWS).enumerate() {
            let base = chunk_idx * COLD_PARQUET_CHUNK_ROWS;
            let chunk_tenants = row_tenants.map(|rt| &rt[base..base + chunk.len()]);
            append_records_chunk_to_parquet_appender(
                app.as_mut().unwrap(),
                chunk,
                tenant_id,
                chunk_tenants,
                &scalar_cols,
                &col_kinds,
            )?;
            rows_since_checkpoint = rows_since_checkpoint.saturating_add(chunk.len());
            if rows_since_checkpoint >= COLD_PARQUET_CHECKPOINT_ROWS
                && base + chunk.len() < records.len()
            {
                app.as_mut().unwrap().flush()?;
                drop(app.take());
                session.conn().execute_batch("CHECKPOINT;")?;
                app = Some(session.conn().appender("_cold_export")?);
                rows_since_checkpoint = 0;
            }
        }
        if let Some(mut a) = app.take() {
            a.flush()?;
        }
    }

    // Caller supplied an explicit `promoted_scalar_cols` subset, so mark `promoted_scalars_complete = false`.
    finish_cold_parquet_export(
        session,
        scratch_dir,
        false,
        None,
        configured_cold_parquet_zstd_level(),
    )
}

/// Export an immutable `OCSF-Seg v1` [`SegmentReader`] to a Zstd-compressed Apache Parquet buffer.
///
/// Streams ONE stripe at a time into a file-backed DuckDB export database inside `spill_dir`,
/// checkpointing every `16,384` rows so exporting a 250k–500k-row wide L2 segment spills base
/// table row groups cleanly to disk without OOMing even under tight container RAM limits.
pub fn export_segment_to_parquet_bytes(
    reader: &SegmentReader,
    scratch_dir: &Path,
) -> Result<Vec<u8>> {
    export_segment_to_parquet_bytes_with_options(
        reader,
        scratch_dir,
        None,
        configured_cold_parquet_zstd_level(),
    )
}

pub(crate) fn export_segment_to_parquet_bytes_with_options(
    reader: &SegmentReader,
    scratch_dir: &Path,
    memory_limit_override: Option<&str>,
    zstd_level: u8,
) -> Result<Vec<u8>> {
    if reader.meta().row_count == 0 || reader.stripe_count() == 0 {
        bail!("cannot export 0 records to cold Parquet");
    }
    std::fs::create_dir_all(scratch_dir)
        .with_context(|| format!("create cold Parquet scratch dir {}", scratch_dir.display()))?;

    let mut dropped_non_system_reserved = false;
    let mut non_reserved_cols: Vec<String> = Vec::new();
    for col in reader.scalar_columns() {
        if is_reserved_parquet_col(col) {
            if !is_canonical_segment_system_col(col) {
                // Covers `_json_meta`, custom `_...` keys, or case-folded collisions like
                // `Class_UID` / `Source_Type` that only survive inside `_ocsf_json`.
                dropped_non_system_reserved = true;
            }
        } else {
            non_reserved_cols.push(col.clone());
        }
    }
    let non_reserved_count = non_reserved_cols.len();
    let deduped_cols: Vec<String> = dedupe_cols_case_insensitive(non_reserved_cols);
    let had_case_collision = deduped_cols.len() != non_reserved_count;
    let (scalar_cols, truncated_cols) =
        select_promoted_cold_scalar_cols(deduped_cols, COLD_PARQUET_MAX_PROMOTED_SCALAR_COLS);

    // Record exact normalized array paths (`footer.all_array_paths`) in Parquet `KV_METADATA` so
    // Gear-1 cold Parquet readers know with 100% precision which dotted roots live in arrays
    // inside `_ocsf_json` (instead of relying on a hardcoded root allowlist!).
    let mut norm_array_paths: Vec<String> = reader
        .array_paths()
        .iter()
        .map(|p| crate::storage::dremel::normalize_array_path(p).to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    norm_array_paths.sort();
    norm_array_paths.dedup();
    let array_paths_json = serde_json::to_string(&norm_array_paths)
        .ok()
        .filter(|s| s.len() <= MAX_COLD_PARQUET_ARRAY_PATHS_META_BYTES);

    let promoted_scalars_complete = !truncated_cols
        && !had_case_collision
        && !dropped_non_system_reserved
        && !segment_may_have_spilled_root_for_export(reader)
        && array_paths_json.is_some();

    let col_kinds = infer_segment_parquet_col_kinds(reader, &scalar_cols);
    let tenant_id = &reader.meta().tenant_id;
    let session = open_cold_parquet_export_conn(
        scratch_dir,
        &scalar_cols,
        &col_kinds,
        memory_limit_override,
    )?;

    let mut exported_rows = 0usize;
    {
        let mut rows_since_checkpoint = 0usize;
        let stripe_count = reader.stripe_count();
        let mut app = Some(session.conn().appender("_cold_export")?);
        for s_idx in 0..stripe_count {
            let stripe_records = read_stripe_records(reader, s_idx)?;
            if stripe_records.is_empty() {
                continue;
            }
            let stripe_len = stripe_records.len();
            exported_rows = exported_rows.saturating_add(stripe_len);
            let mut stripe_offset = 0usize;
            for chunk in stripe_records.chunks(COLD_PARQUET_CHUNK_ROWS) {
                append_records_chunk_to_parquet_appender(
                    app.as_mut().unwrap(),
                    chunk,
                    tenant_id,
                    None,
                    &scalar_cols,
                    &col_kinds,
                )?;
                stripe_offset = stripe_offset.saturating_add(chunk.len());
                rows_since_checkpoint = rows_since_checkpoint.saturating_add(chunk.len());
                let more_rows_follow = stripe_offset < stripe_len || s_idx + 1 < stripe_count;
                if rows_since_checkpoint >= COLD_PARQUET_CHECKPOINT_ROWS && more_rows_follow {
                    app.as_mut().unwrap().flush()?;
                    drop(app.take());
                    session.conn().execute_batch("CHECKPOINT;")?;
                    app = Some(session.conn().appender("_cold_export")?);
                    rows_since_checkpoint = 0;
                }
            }
            // Drop this stripe's `OcsfRecord` ASTs before decoding the next stripe.
            drop(stripe_records);
        }
        if let Some(mut a) = app.take() {
            a.flush()?;
        }
    }
    if exported_rows == 0 {
        drop(session);
        bail!("cannot export 0 records to cold Parquet");
    }

    finish_cold_parquet_export(
        session,
        scratch_dir,
        promoted_scalars_complete,
        array_paths_json.as_deref(),
        zstd_level,
    )
}

/// Telemetry emitted alongside federated Hot NVMe + Cold Parquet queries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdQueryStats {
    pub cold_segments_considered: usize,
    pub cold_segments_pruned_rbac: usize,
    pub cold_segments_pruned_time_or_class: usize,
    pub cold_segments_read: usize,
    pub cold_cache_hits: usize,
    pub cold_remote_fetches: usize,
    pub cold_rows_scanned: usize,
    pub cold_rows_matched: usize,
    /// `true` when a bounded cold Parquet scan hit its row or memory ceiling (`A2.6`).
    pub truncated: bool,
    /// `NEW-P1-07`: Highest `max_event_time_ms` among unscanned overlapping cold files when a
    /// top-K widening wave stopped early due to truncation (result byte/row/memory cap) BEFORE
    /// proving that remaining cold files cannot outrank the returned leaders.
    pub unscanned_cold_max_event_time_ms: Option<i64>,
}

/// Default hard row ceiling for materialized cold Parquet scans (`NANO_OCSF_COLD_PARQUET_MAX_ROWS`).
pub const DEFAULT_COLD_PARQUET_MAX_ROWS: usize = 250_000;
/// Environment variable overriding [`DEFAULT_COLD_PARQUET_MAX_ROWS`].
pub const COLD_PARQUET_MAX_ROWS_ENV: &str = "NANO_OCSF_COLD_PARQUET_MAX_ROWS";
/// Default hard memory/byte ceiling for materialized cold Parquet scans (`128 MiB`).
pub const DEFAULT_COLD_PARQUET_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Environment variable overriding [`DEFAULT_COLD_PARQUET_MAX_BYTES`].
pub const COLD_PARQUET_MAX_BYTES_ENV: &str = "NANO_OCSF_COLD_PARQUET_MAX_BYTES";

/// Resolve configured cold Parquet scan row ceiling from `NANO_OCSF_COLD_PARQUET_MAX_ROWS`
/// (default [`DEFAULT_COLD_PARQUET_MAX_ROWS`] = `250,000`, clamped `1..=5_000_000`).
pub fn configured_cold_parquet_max_rows() -> usize {
    std::env::var(COLD_PARQUET_MAX_ROWS_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 5_000_000))
        .unwrap_or(DEFAULT_COLD_PARQUET_MAX_ROWS)
}

/// Resolve configured cold Parquet scan memory/byte ceiling from `NANO_OCSF_COLD_PARQUET_MAX_BYTES`
/// (default [`DEFAULT_COLD_PARQUET_MAX_BYTES`] = `128 MiB`, clamped `64 KiB..=2 GiB`).
pub fn configured_cold_parquet_max_bytes() -> usize {
    std::env::var(COLD_PARQUET_MAX_BYTES_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(64 * 1024, 2 * 1024 * 1024 * 1024))
        .unwrap_or(DEFAULT_COLD_PARQUET_MAX_BYTES)
}

/// Summary telemetry returned by [`stream_cold_parquet_records`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ColdParquetStreamStats {
    pub rows_emitted: usize,
    pub bytes_read: usize,
    pub truncated: bool,
}

/// Lightweight metadata summary extracted from a cold `.parquet` file in O(1) RAM for catalog
/// recovery (`A2.2`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdParquetSummary {
    pub row_count: u64,
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
    pub class_uid: Option<u32>,
    pub ocsf_version: Option<OcsfVersion>,
    pub source_type_ids: Vec<u16>,
    pub source_type_names: BTreeMap<u16, String>,
    pub tenant_ids: Vec<String>,
}

/// One decoded row pulled from a cold Parquet object after SQL RBAC + time-bound pushdown.
#[derive(Debug, Clone)]
pub struct ColdParquetRow {
    pub id: String,
    pub event_time_ms: i64,
    pub ingest_time_ms: i64,
    pub class_uid: u32,
    pub ocsf_version: OcsfVersion,
    pub tenant_id: String,
    pub source_type_id: u16,
    pub source_type: String,
    pub ocsf_json: String,
}

/// Prune `cold_segments` strictly fail-closed on `RbacScope` (`tenant_id` AND `source_type_ids`)
/// plus optional `class_uid_hint` and `time_range_hint` BEFORE issuing a single object-store read!
pub fn prune_cold_segments<'a>(
    cold_segments: &'a [ColdSegmentRef],
    class_uid_hint: Option<u32>,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
) -> (Vec<&'a ColdSegmentRef>, ColdQueryStats) {
    let mut stats = ColdQueryStats {
        cold_segments_considered: cold_segments.len(),
        ..ColdQueryStats::default()
    };
    let mut surviving = Vec::new();
    let (min_q, max_q) = time_range_hint;

    for cref in cold_segments {
        // 1. Fail-closed tenant RBAC check.
        let tenant_ok = match &rbac.tenant_id {
            Some(req_tid) => cref.tenant_ids.iter().any(|t| t == req_tid),
            None => true,
        };
        if !tenant_ok {
            stats.cold_segments_pruned_rbac += 1;
            continue;
        }

        // 2. Fail-closed source_type_id RBAC check.
        let source_ok = if rbac.is_source_restricted() {
            !cref.source_type_ids.is_empty()
                && cref.source_type_ids.iter().any(|&id| rbac.allows(id))
        } else {
            true
        };
        if !source_ok {
            stats.cold_segments_pruned_rbac += 1;
            continue;
        }

        // 3. Class & time-window pruning.
        if class_uid_hint.is_some_and(|cls| cref.class_uid != cls) {
            stats.cold_segments_pruned_time_or_class += 1;
            continue;
        }
        if min_q.is_some_and(|lo| cref.max_event_time_ms < lo)
            || max_q.is_some_and(|hi| cref.min_event_time_ms > hi)
        {
            stats.cold_segments_pruned_time_or_class += 1;
            continue;
        }

        surviving.push(cref);
    }

    (surviving, stats)
}

/// Full plan-aware cold segment pruning (P1-9): applies fail-closed RBAC, `class_uid_hint`,
/// `time_range_hint`, `plan.class_uid_set`, `plan.source_type_hint` (safely treating quarantine
/// `source_type_id == 0` as opaque), and segment-constant filter pruning via
/// [`eval_segment_constant_filter`] BEFORE issuing any object-store read!
pub fn prune_cold_segments_for_plan<'a>(
    cold_segments: &'a [ColdSegmentRef],
    plan: &OptimizedNplPlan,
    rbac: &RbacScope,
) -> (Vec<&'a ColdSegmentRef>, ColdQueryStats) {
    let (mut surviving, mut stats) = prune_cold_segments(
        cold_segments,
        plan.class_uid_hint,
        plan.time_range_hint,
        rbac,
    );
    if surviving.is_empty() {
        return (surviving, stats);
    }
    let compiled = if matches!(plan.scan_filter, FilterExpr::True) {
        None
    } else {
        CiCompiledFilter::compile(&plan.scan_filter).ok()
    };
    let before = surviving.len();
    surviving.retain(|cref| {
        if let Some(ref set) = plan.class_uid_set {
            if cref.class_uid != 0 && !set.matches(cref.class_uid) {
                return false;
            }
        }
        if !cref.source_type_ids.is_empty()
            && !cref.source_type_ids.contains(&0)
            && cref
                .source_type_ids
                .iter()
                .all(|id| cref.source_type_names.contains_key(id))
            && !source_type_hint_matches_names(
                plan.source_type_hint.as_deref(),
                &cref.source_type_names,
            )
        {
            return false;
        }
        if let Some(ref cf) = compiled {
            if cref.class_uid != 0
                && eval_segment_constant_filter(
                    &cf.root,
                    cref.class_uid,
                    cold_single_source_type(cref),
                ) == Some(false)
            {
                return false;
            }
        }
        true
    });
    stats.cold_segments_pruned_time_or_class += before - surviving.len();
    (surviving, stats)
}

/// Extract the logical [`ObjectStore`] key from a [`ColdSegmentRef`], supporting both direct
/// relative `object_key`s and canonical multi-cloud URIs (`s3://`, `gs://`, `gcs://`,
/// `https://storage.googleapis.com/...`, `az://`, `azblob://`, `abfs[s]://`,
/// `https://<account>.blob.core.windows.net/...`, `r2://`, `rustfs://`, `file://`).
pub fn resolve_cold_object_key(cref: &ColdSegmentRef) -> Result<String> {
    let raw_key = cref.object_key.trim();
    if !raw_key.is_empty() && !raw_key.contains("://") {
        return Ok(raw_key.trim_start_matches('/').to_string());
    }
    let uri = if !raw_key.is_empty() {
        raw_key
    } else {
        cref.object_uri.trim()
    };
    if uri.is_empty() {
        bail!(
            "cold segment {} has neither object_key nor object_uri",
            cref.segment_id
        );
    }
    if let Ok(parsed) = parse_gcs_uri(uri) {
        if let Some(key) = parsed.prefix.filter(|s| !s.is_empty()) {
            return Ok(key);
        }
        bail!("GCS cold URI {uri:?} has no object key path");
    }
    if let Ok(parsed) = parse_azure_uri(uri) {
        if let Some(key) = parsed.prefix.filter(|s| !s.is_empty()) {
            return Ok(key);
        }
        bail!("Azure cold URI {uri:?} has no blob key path");
    }
    for scheme in ["s3://", "r2://", "rustfs://"] {
        if let Some(rest) = uri
            .strip_prefix(scheme)
            .or_else(|| uri.strip_prefix(&scheme.to_ascii_uppercase()))
        {
            if let Some((_bucket, key)) = rest.trim_start_matches('/').split_once('/') {
                let clean = key.trim_start_matches('/');
                if !clean.is_empty() {
                    return Ok(clean.to_string());
                }
            }
            bail!("cloud cold URI {uri:?} missing object key after bucket");
        }
    }
    if let Some(path_part) = uri.strip_prefix("file://") {
        let clean = path_part.trim_start_matches('/');
        if !clean.is_empty() {
            return Ok(clean.to_string());
        }
    }
    Ok(uri.trim_start_matches('/').to_string())
}

static SHARED_COLD_LRU_CACHES: LazyLock<Mutex<HashMap<PathBuf, Arc<NvmeLruCache>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn configured_cold_cache_max_bytes() -> u64 {
    std::env::var("NANO_COLD_TIER_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_COLD_CACHE_MAX_BYTES)
}

/// Resolve or create a process-shared bounded [`NvmeLruCache`] for `cache_dir` (with `:ro` ->
/// `NANO_OCSF_SCRATCH_DIR` fallback so read-only data mounts never fail with `EROFS`).
pub fn shared_cold_lru_cache(cache_dir: &Path) -> Result<Arc<NvmeLruCache>> {
    let writable_dir = resolve_writable_scratch_dir(cache_dir, "cold_cache")?;
    let mut guard = SHARED_COLD_LRU_CACHES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&writable_dir) {
        return Ok(Arc::clone(existing));
    }
    let cache = Arc::new(NvmeLruCache::open(
        &writable_dir,
        configured_cold_cache_max_bytes(),
    )?);
    guard.insert(writable_dir, Arc::clone(&cache));
    Ok(cache)
}

/// Reject native `.seg` cold segments that were mistakenly routed to a Parquet-only execution path.
///
/// Native cold `.seg` segments MUST execute through the Gear-1 `SegmentReader` hot/cold path rather
/// than feeding `.seg` bytes into Apache Parquet / DuckDB `read_parquet`.
pub fn reject_native_seg_in_parquet_path(cold_segments: &[ColdSegmentRef]) -> Result<()> {
    if let Some(seg_ref) = cold_segments.iter().find(|c| c.is_native_seg()) {
        bail!(
            "native .seg cold segment {:?} ({}) cannot be read by the cold Parquet decoder; \
             route native cold .seg segments through Gear-1 SegmentReader instead",
            seg_ref.segment_id,
            seg_ref.object_key
        );
    }
    Ok(())
}

fn cold_ref_to_catalog_segment(cref: &ColdSegmentRef) -> Result<CatalogSegmentRecord> {
    if cref.is_native_seg() {
        bail!(
            "native .seg cold segment {:?} ({}) cannot be read by the cold Parquet decoder; \
             route native cold .seg segments through Gear-1 SegmentReader instead",
            cref.segment_id,
            cref.object_key
        );
    }
    let digest = validate_sha256_hex(&cref.sha256)?;
    let obj_key = resolve_cold_object_key(cref)?;
    Ok(CatalogSegmentRecord {
        segment_id: cref.segment_id.clone(),
        node_id: "cold-tier".to_string(),
        object_key: obj_key,
        object_uri: cref.object_uri.clone(),
        format: SegmentFormat::Parquet,
        sha256: digest.to_string(),
        class_uid: cref.class_uid,
        ocsf_version: cref.ocsf_version,
        min_event_time_ms: cref.min_event_time_ms,
        max_event_time_ms: cref.max_event_time_ms,
        row_count: cref.row_count,
        bytes: cref.bytes,
        raw_wire_bytes: 0,
        source_type_ids: cref.source_type_ids.clone(),
        source_type_names: cref.source_type_names.clone(),
        tenant_ids: cref.tenant_ids.clone(),
        tier: CatalogTier::Cold,
        compaction_level: 2,
        created_at_ms: cref.tiered_at_ms,
        tombstoned_at_ms: None,
    })
}

/// Typed backpressure error returned when [`cold_fetch_gate()`] times out waiting for a cold
/// Parquet download concurrency slot, so callers propagate `503 ResourceExhausted` instead of
/// misclassifying gate saturation as a corrupt or unreachable S3 object.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ColdFetchGateTimeout {
    pub message: String,
}

/// Maximum per-SHA invalidation generations tracked before advancing `evicted_floor_generation`
/// (`P1-17`: keeps memory bounded while staying 100% sound if an old entry is evicted).
const COLD_CACHE_INVALIDATION_TRACKED_SHAS_CAP: usize = 16_384;

#[derive(Default)]
struct ColdCacheInvalidationState {
    generation: u64,
    evicted_floor_generation: u64,
    per_sha_generation: HashMap<String, u64>,
    sha_order: VecDeque<String>,
    /// Currently in-flight fetches for each normalized SHA-256, recording the generation captured
    /// BEFORE starting the remote GET (`P1-17`).
    active_fetches: HashMap<String, Vec<u64>>,
}

impl ColdCacheInvalidationState {
    fn sha_generation(&self, sha_lower: &str) -> u64 {
        self.per_sha_generation
            .get(sha_lower)
            .copied()
            .unwrap_or(self.evicted_floor_generation)
    }

    fn has_stale_in_flight(&self, sha_lower: &str) -> bool {
        let cur = self.sha_generation(sha_lower);
        self.active_fetches
            .get(sha_lower)
            .is_some_and(|gens| gens.iter().any(|&g| g < cur))
    }

    fn remove_active_fetch(&mut self, sha_lower: &str, pre_gen: u64) {
        if let Some(gens) = self.active_fetches.get_mut(sha_lower) {
            if let Some(pos) = gens.iter().position(|&g| g == pre_gen) {
                gens.swap_remove(pos);
            }
            if gens.is_empty() {
                self.active_fetches.remove(sha_lower);
            }
        }
    }
}

struct ColdCacheInvalidationFence {
    state: Mutex<ColdCacheInvalidationState>,
    cv: Condvar,
}

static COLD_CACHE_INVALIDATION_FENCE: LazyLock<ColdCacheInvalidationFence> = LazyLock::new(|| {
    ColdCacheInvalidationFence {
        state: Mutex::new(ColdCacheInvalidationState::default()),
        cv: Condvar::new(),
    }
});

/// Read the current monotonic invalidation generation for cold Parquet `sha256` (`P1-17`).
pub fn cold_parquet_cache_invalidation_generation(sha256: &str) -> u64 {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    let guard = COLD_CACHE_INVALIDATION_FENCE
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.sha_generation(&sha_lower)
}

/// Atomically advance the cold cache invalidation generation for `sha256` AND invalidate any
/// resident entry in `cache` under the same fence mutex (`P1-17`).
///
/// Any concurrent cold Parquet remote GET that started BEFORE this invalidation will observe the
/// bumped generation before returning/retaining its entry, immediately invalidate & unlink the
/// stale bytes, and fail rather than leaving erased/expired Parquet bytes in `NvmeLruCache`!
pub fn invalidate_cold_parquet_cached(cache: &NvmeLruCache, sha256: &str) -> bool {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    let invalidated = {
        let mut guard = COLD_CACHE_INVALIDATION_FENCE
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        let new_gen = guard.generation;
        let is_new = !guard.per_sha_generation.contains_key(&sha_lower);
        guard.per_sha_generation.insert(sha_lower.clone(), new_gen);
        if is_new {
            guard.sha_order.push_back(sha_lower.clone());
            while guard.sha_order.len() > COLD_CACHE_INVALIDATION_TRACKED_SHAS_CAP {
                if let Some(oldest_sha) = guard.sha_order.pop_front() {
                    if let Some(old_gen) = guard.per_sha_generation.remove(&oldest_sha) {
                        guard.evicted_floor_generation =
                            guard.evicted_floor_generation.max(old_gen);
                    }
                } else {
                    break;
                }
            }
        }
        cache.invalidate(&sha_lower, SegmentFormat::Parquet)
    };
    COLD_CACHE_INVALIDATION_FENCE.cv.notify_all();
    invalidated
}

struct ActiveColdFetchGuard {
    sha_lower: String,
    pre_gen: u64,
    armed: bool,
}

impl ActiveColdFetchGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveColdFetchGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = COLD_CACHE_INVALIDATION_FENCE
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove_active_fetch(&self.sha_lower, self.pre_gen);
            drop(guard);
            COLD_CACHE_INVALIDATION_FENCE.cv.notify_all();
        }
    }
}

/// P1-17: Capture the cold cache invalidation generation BEFORE starting a cold Parquet remote GET
/// and verify under `COLD_CACHE_INVALIDATION_FENCE` that the generation is unchanged after
/// `cache.get_or_fetch_pinned` completes. On mismatch, invalidate the entry while holding the
/// fence lock and drop the `PinnedSegmentFile` so the stale `.parquet` file is unlinked
/// immediately before any new reader can observe it!
fn fetch_pinned_with_invalidation_fence(
    seg: &CatalogSegmentRecord,
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache: &NvmeLruCache,
) -> Result<PinnedSegmentFile> {
    let sha_lower = seg.sha256.trim().to_ascii_lowercase();
    let pre_gen = {
        let mut guard = COLD_CACHE_INVALIDATION_FENCE
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let initial_gen = guard.sha_generation(&sha_lower);
        // Wait if an older invalidated fetch for this exact SHA-256 is still tearing down its
        // stale cache entry so we never hit stale bytes deposited right before invalidation.
        while guard.has_stale_in_flight(&sha_lower) {
            guard = COLD_CACHE_INVALIDATION_FENCE
                .cv
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        let gen = guard.sha_generation(&sha_lower);
        if gen != initial_gen {
            anyhow::bail!(
                "cold Parquet segment {} (sha={}) was invalidated while waiting at cold cache fetch gate (gen {} -> {}); aborting stale fetch (P1-17)",
                seg.segment_id,
                seg.sha256,
                initial_gen,
                gen
            );
        }
        guard
            .active_fetches
            .entry(sha_lower.clone())
            .or_default()
            .push(gen);
        gen
    };
    let mut fetch_guard = ActiveColdFetchGuard {
        sha_lower: sha_lower.clone(),
        pre_gen,
        armed: true,
    };

    /// Wraps `store` during `get_or_fetch_pinned` so that if `invalidate_cold_parquet_cached`
    /// bumps `sha_lower`'s generation while the remote GET is in flight, `download_to_path` /
    /// `get_all` immediately unlinks the temp file and returns `Err` BEFORE `NvmeLruCache` ever
    /// inserts the stale entry into its LRU map (`P1-17`).
    struct InvalidationFenceObjectStore<'a> {
        inner: &'a dyn ObjectStore,
        sha_lower: &'a str,
        pre_gen: u64,
    }

    impl InvalidationFenceObjectStore<'_> {
        fn check_not_invalidated(&self) -> crate::storage::Result<()> {
            let cur = cold_parquet_cache_invalidation_generation(self.sha_lower);
            if cur != self.pre_gen {
                return Err(crate::storage::StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    format!(
                        "cold Parquet object (sha256={}) invalidated during in-flight GET (gen {} -> {})",
                        self.sha_lower, self.pre_gen, cur
                    ),
                )));
            }
            Ok(())
        }
    }

    impl ObjectStore for InvalidationFenceObjectStore<'_> {
        fn head(&self, key: &str) -> crate::storage::Result<crate::storage::ObjectMeta> {
            self.inner.head(key)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
            self.inner.get_range(key, offset, len)
        }
        fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
            let bytes = self.inner.get_all(key)?;
            self.check_not_invalidated()?;
            Ok(bytes)
        }
        fn download_to_path(&self, key: &str, dest: &Path) -> crate::storage::Result<(u64, String)> {
            let res = self.inner.download_to_path(key, dest)?;
            if let Err(err) = self.check_not_invalidated() {
                let _ = std::fs::remove_file(dest);
                return Err(err);
            }
            Ok(res)
        }
        fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<crate::storage::ObjectMeta> {
            self.inner.put(key, data)
        }
        fn put_if_match(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> crate::storage::Result<crate::storage::ObjectMeta> {
            self.inner.put_if_match(key, data, expected_etag)
        }
        fn delete(&self, key: &str) -> crate::storage::Result<()> {
            self.inner.delete(key)
        }
        fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<crate::storage::ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
        fn record_cache_hit(&self, bytes: u64) {
            self.inner.record_cache_hit(bytes);
        }
    }

    let fenced_store = InvalidationFenceObjectStore {
        inner: store,
        sha_lower: &sha_lower,
        pre_gen,
    };

    let pinned = cache
        .get_or_fetch_pinned(seg, &fenced_store)
        .with_context(|| {
            format!(
                "fetch/pin cold Parquet object {} (provider={}, uri={})",
                seg.object_key, cref.provider, cref.object_uri
            )
        })?;

    let post_gen = {
        let mut guard = COLD_CACHE_INVALIDATION_FENCE
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = guard.sha_generation(&sha_lower);
        if cur != pre_gen {
            // Invalidate while holding the fence mutex (`pending_unlink = true` immediately makes
            // the entry invisible to new lookups), then drop `pinned` outside the lock so the file
            // is unlinked from NVMe before releasing `active_fetches` / notifying waiters!
            let _ = cache.invalidate(&sha_lower, SegmentFormat::Parquet);
            Some(cur)
        } else {
            guard.remove_active_fetch(&sha_lower, pre_gen);
            fetch_guard.disarm();
            None
        }
    };

    if let Some(new_gen) = post_gen {
        drop(pinned);
        {
            let mut guard = COLD_CACHE_INVALIDATION_FENCE
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove_active_fetch(&sha_lower, pre_gen);
            fetch_guard.disarm();
        }
        COLD_CACHE_INVALIDATION_FENCE.cv.notify_all();
        bail!(
            "cold Parquet object {} (sha256={}) was invalidated while remote fetch was in flight \
             (gen {} -> {}); dropped stale cached bytes",
            seg.object_key,
            sha_lower,
            pre_gen,
            new_gen
        );
    }

    COLD_CACHE_INVALIDATION_FENCE.cv.notify_all();
    Ok(pinned)
}

/// Pin a cold Parquet object inside a bounded [`NvmeLruCache`] (keyed by its immutable SHA-256
/// digest), downloading from `store` and verifying exact byte size + SHA-256 + Parquet `PAR1`
/// magic on miss, fenced against concurrent GDPR/TTL cache invalidation (`P1-17`).
///
/// The returned [`PinnedSegmentFile`] RAII guard guarantees concurrent LRU evictions can NEVER
/// unlink the `.parquet` file while DuckDB's `read_parquet` is reading it, and oversized objects
/// (`cref.bytes > cache.high_water_bytes()`) bypass LRU insertion via an auto-cleaned ephemeral file!
pub fn ensure_cold_parquet_cached_pinned(
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache: &NvmeLruCache,
) -> Result<PinnedSegmentFile> {
    let seg = cold_ref_to_catalog_segment(cref)?;
    fetch_pinned_with_invalidation_fence(&seg, cref, store, cache)
}

/// Like [`ensure_cold_parquet_cached_pinned`], acquiring [`cold_fetch_gate()`] (with tenant cap
/// and cooperative cancellation) whenever the object is NOT already resident in `cache`
/// (Carbon #481 #4 / #482 #5) and fencing against concurrent invalidation (`P1-17`).
pub fn ensure_cold_parquet_cached_pinned_gated(
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache: &NvmeLruCache,
    tenant: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<PinnedSegmentFile> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        bail!("query cancelled before cold Parquet fetch");
    }
    let seg = cold_ref_to_catalog_segment(cref)?;
    let _fetch_permit = if !cache.contains(&seg.sha256, seg.format) {
        Some(
            cold_fetch_gate()
                .acquire_timeout_for(tenant, default_duckdb_acquire_timeout(), cancel)
                .map_err(|e| {
                    if cancel.is_some_and(|c| c.load(Ordering::Acquire))
                        || e.to_string().to_ascii_lowercase().contains("cancel")
                    {
                        e
                    } else {
                        anyhow::Error::new(ColdFetchGateTimeout {
                            message: e.to_string(),
                        })
                    }
                })?,
        )
    } else {
        None
    };
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        bail!("query cancelled before cold Parquet fetch");
    }
    fetch_pinned_with_invalidation_fence(&seg, cref, store, cache)
}

/// Pin a cold Parquet object inside the shared bounded [`NvmeLruCache`] for `cache_dir` (with
/// `:ro` -> `NANO_OCSF_SCRATCH_DIR` fallback). Hold the returned [`PinnedSegmentFile`] guard for
/// the entire DuckDB `read_parquet` execution so concurrent LRU evictions cannot unlink the file
/// and oversized ephemeral files are cleaned up on `Drop`!
pub fn ensure_cold_parquet_cached_pinned_in_dir(
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache_dir: &Path,
) -> Result<PinnedSegmentFile> {
    let cache = shared_cold_lru_cache(cache_dir)?;
    ensure_cold_parquet_cached_pinned(cref, store, cache.as_ref())
}

/// Pin a cold Parquet object inside the shared bounded [`NvmeLruCache`] for `cache_dir` and
/// execute [`read_cold_parquet_records`] while holding the [`PinnedSegmentFile`] RAII guard for
/// the entire DuckDB read duration.
pub fn read_cold_parquet_records_pinned(
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache_dir: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
) -> Result<(Vec<ColdParquetRow>, bool)> {
    let pinned = ensure_cold_parquet_cached_pinned_in_dir(cref, store, cache_dir)?;
    let cache_hit = pinned.cache_hit();
    let rows = read_cold_parquet_records(pinned.path(), time_range_hint, rbac)?;
    drop(pinned);
    Ok((rows, cache_hit))
}

/// Ensure a cold Parquet object is present in a bounded [`NvmeLruCache`] at `cache_dir` (keyed by
/// its immutable SHA-256 digest), downloading from `store` (across `s3`, `gcs`, `azure`, `r2`,
/// `rustfs`, or `local`) and verifying exact byte size + SHA-256 + Parquet `PAR1` magic on miss.
///
/// Prefer [`ensure_cold_parquet_cached_pinned`] or [`ensure_cold_parquet_cached_pinned_in_dir`]
/// whenever reading via DuckDB so the [`PinnedSegmentFile`] guard stays held across query execution.
pub fn ensure_cold_parquet_cached(
    cref: &ColdSegmentRef,
    store: &dyn ObjectStore,
    cache_dir: &Path,
) -> Result<(PathBuf, bool)> {
    let cache = shared_cold_lru_cache(cache_dir)?;
    let pinned = ensure_cold_parquet_cached_pinned(cref, store, cache.as_ref())?;
    if pinned.is_oversized_bypass() {
        bail!(
            "cold Parquet segment {} ({} bytes) exceeds NVMe cache high-water mark ({} bytes); \
             call ensure_cold_parquet_cached_pinned to hold the ephemeral RAII guard across DuckDB execution",
            cref.segment_id,
            cref.bytes,
            cache.high_water_bytes()
        );
    }
    Ok((pinned.path().to_path_buf(), pinned.cache_hit()))
}

#[inline]
fn estimate_cold_row_bytes(row: &ColdParquetRow) -> usize {
    row.id
        .len()
        .saturating_add(row.tenant_id.len())
        .saturating_add(row.source_type.len())
        .saturating_add(row.ocsf_json.len())
        .saturating_add(64)
}

/// Dedicated concurrency semaphore bounding simultaneous internal DuckDB cold-Parquet readers
/// (`stream_cold_parquet_records` / `summarize_cold_parquet_metadata`) so cold streaming readers
/// cannot stack outside the 60% DuckDB budget on small containers (P1-6).
struct ColdParquetStreamSemaphore {
    max_permits: usize,
    active: Mutex<usize>,
    cv: Condvar,
}

struct ColdParquetStreamPermit(&'static ColdParquetStreamSemaphore);

impl ColdParquetStreamSemaphore {
    fn new(max_permits: usize) -> Self {
        Self {
            max_permits: max_permits.max(1),
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire(&'static self) -> ColdParquetStreamPermit {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active >= self.max_permits {
            active = self.cv.wait(active).unwrap_or_else(|e| e.into_inner());
        }
        *active += 1;
        ColdParquetStreamPermit(self)
    }
}

impl Drop for ColdParquetStreamPermit {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.0.cv.notify_one();
    }
}

#[inline]
fn cold_parquet_stream_max_permits_for_mem_mib(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        1
    } else if mem_mib <= 10_240 {
        2
    } else {
        4
    }
}

#[inline]
fn cold_parquet_reader_memory_limit_for_mem_mib(mem_mib: u64) -> &'static str {
    if mem_mib < 512 {
        "16MB"
    } else if mem_mib < 1_024 {
        "32MB"
    } else if mem_mib <= 5_120 {
        "128MB"
    } else {
        "256MB"
    }
}

static COLD_PARQUET_STREAM_SEM: OnceLock<ColdParquetStreamSemaphore> = OnceLock::new();

fn cold_parquet_stream_semaphore() -> &'static ColdParquetStreamSemaphore {
    COLD_PARQUET_STREAM_SEM.get_or_init(|| {
        let mem_mib = crate::sizing::effective_container_memory_mib();
        ColdParquetStreamSemaphore::new(cold_parquet_stream_max_permits_for_mem_mib(mem_mib))
    })
}

/// Extract lightweight catalog metadata (`row_count`, time bounds, `class_uid`, `ocsf_version`,
/// `source_type_ids`, `source_type_names`, `tenant_ids`) from a local `.parquet` file via a
/// pooled DuckDB aggregate query in O(1) RAM (ZERO row materialization).
pub fn summarize_cold_parquet_metadata(cache_path: &Path) -> Result<ColdParquetSummary> {
    let _stream_permit = cold_parquet_stream_semaphore().acquire();
    let mem_mib = crate::sizing::effective_container_memory_mib();
    let cold_reader_cfg = DuckDbConfig {
        memory_limit: cold_parquet_reader_memory_limit_for_mem_mib(mem_mib).to_string(),
        temp_directory: None,
        max_temp_directory_size: default_max_temp_directory_size(),
        threads: 2,
        preserve_insertion_order: false,
    };
    let cold_reader_dir = cache_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let pooled = cold_parquet_duckdb_pool()
        .acquire_federated_parquet(cold_reader_cfg, vec![cold_reader_dir])
        .context("acquire pooled DuckDB cold Parquet metadata summarizer")?;
    let conn = pooled.executor().connection();

    let res: Result<ColdParquetSummary> = (|| {
        let cols = describe_parquet_columns(conn, cache_path)?;
        let path_lit = sql_string_lit(&cache_path.to_string_lossy());
        let mut summary = ColdParquetSummary::default();

        let min_ts_expr = if cols.contains_key("event_time_ms") {
            "MIN(TRY_CAST(\"event_time_ms\" AS BIGINT))"
        } else {
            "CAST(NULL AS BIGINT)"
        };
        let max_ts_expr = if cols.contains_key("event_time_ms") {
            "MAX(TRY_CAST(\"event_time_ms\" AS BIGINT))"
        } else {
            "CAST(NULL AS BIGINT)"
        };
        let class_expr = if cols.contains_key("class_uid") {
            "MIN(TRY_CAST(\"class_uid\" AS BIGINT))"
        } else {
            "CAST(NULL AS BIGINT)"
        };
        let ver_expr = if cols.contains_key("ocsf_version") {
            "MIN(CAST(\"ocsf_version\" AS VARCHAR))"
        } else {
            "CAST(NULL AS VARCHAR)"
        };

        let agg_sql = format!(
            "SELECT COUNT(*), {min_ts_expr}, {max_ts_expr}, {class_expr}, {ver_expr} \
             FROM read_parquet({path_lit})"
        );
        let (cnt, min_ts, max_ts, class_opt, ver_opt): (
            i64,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
        ) = conn.query_row(&agg_sql, [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        summary.row_count = u64::try_from(cnt.max(0)).unwrap_or(0);
        summary.min_event_time_ms = min_ts;
        summary.max_event_time_ms = max_ts;
        summary.class_uid = class_opt.and_then(|c| u32::try_from(c).ok());
        summary.ocsf_version = ver_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(OcsfVersion::parse);

        if cols.contains_key("source_type_id") {
            let name_expr = if cols.contains_key("source_type") {
                "COALESCE(CAST(\"source_type\" AS VARCHAR), '')"
            } else {
                "''"
            };
            let st_sql = format!(
                "SELECT DISTINCT TRY_CAST(\"source_type_id\" AS BIGINT), {name_expr} \
                 FROM read_parquet({path_lit}) LIMIT 4096"
            );
            let mut stmt = conn.prepare(&st_sql)?;
            let mut rows = stmt.query([])?;
            let mut st_set = BTreeSet::new();
            while let Some(r) = rows.next()? {
                let id_opt: Option<i64> = r.get(0)?;
                let name: String = r.get(1)?;
                if let Some(id) = id_opt.and_then(|v| u16::try_from(v).ok()) {
                    st_set.insert(id);
                    if !name.is_empty() {
                        summary.source_type_names.entry(id).or_insert(name);
                    }
                }
            }
            summary.source_type_ids = st_set.into_iter().collect();
        }

        if cols.contains_key("tenant_id") {
            let t_sql = format!(
                "SELECT DISTINCT CAST(\"tenant_id\" AS VARCHAR) \
                 FROM read_parquet({path_lit}) \
                 WHERE \"tenant_id\" IS NOT NULL AND CAST(\"tenant_id\" AS VARCHAR) <> '' \
                 LIMIT 1024"
            );
            let mut stmt = conn.prepare(&t_sql)?;
            let mut rows = stmt.query([])?;
            let mut tenants = BTreeSet::new();
            while let Some(r) = rows.next()? {
                let t: String = r.get(0)?;
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    tenants.insert(trimmed.to_string());
                }
            }
            summary.tenant_ids = tenants.into_iter().collect();
        }

        Ok(summary)
    })();
    match res {
        Ok(s) => Ok(s),
        Err(e) => {
            pooled.mark_dirty();
            Err(e)
        }
    }
}

/// Stream RBAC- and time-filtered canonical rows directly from a local cached Parquet file into
/// `on_row` WITHOUT materializing an intermediate `Vec<ColdParquetRow>`, enforcing explicit
/// configurable row (`max_rows`, default [`configured_cold_parquet_max_rows`]) and byte/memory
/// (`max_bytes`, default [`configured_cold_parquet_max_bytes`]) guards (`A2.6`).
///
/// The callback returns `Ok(true)` to continue streaming or `Ok(false)` to stop early.
fn stream_cold_parquet_records_on_conn<F>(
    conn: &Connection,
    cache_path: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
    max_rows: Option<usize>,
    max_bytes: Option<usize>,
    mut on_row: F,
) -> Result<ColdParquetStreamStats>
where
    F: FnMut(ColdParquetRow) -> Result<bool>,
{
    if max_rows == Some(0) || max_bytes == Some(0) {
        return Ok(ColdParquetStreamStats::default());
    }
    if let Some(ref allowed) = rbac.allowed_source_type_ids {
        if allowed.is_empty() {
            return Ok(ColdParquetStreamStats::default());
        }
    }

    let row_cap = max_rows.unwrap_or_else(configured_cold_parquet_max_rows);
    let byte_cap = max_bytes.unwrap_or_else(configured_cold_parquet_max_bytes);

    let mut preds: Vec<String> = Vec::new();
    if let Some(ref tid) = rbac.tenant_id {
        preds.push(format!("\"tenant_id\" = {}", sql_string_lit(tid)));
    }
    if let Some(ref allowed) = rbac.allowed_source_type_ids {
        let list: Vec<String> = allowed.iter().map(|id| id.to_string()).collect();
        preds.push(format!("\"source_type_id\" IN ({})", list.join(", ")));
    }
    if !rbac.denied_source_type_ids.is_empty() {
        let list: Vec<String> = rbac
            .denied_source_type_ids
            .iter()
            .map(|id| id.to_string())
            .collect();
        preds.push(format!("\"source_type_id\" NOT IN ({})", list.join(", ")));
    }
    if let Some(lo) = time_range_hint.0 {
        preds.push(format!("\"event_time_ms\" >= {lo}"));
    }
    if let Some(hi) = time_range_hint.1 {
        preds.push(format!("\"event_time_ms\" <= {hi}"));
    }

    let where_clause = if preds.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", preds.join(" AND "))
    };
    let fetch_limit = row_cap.saturating_add(1);
    let sql = format!(
        "SELECT \"_id\", \"event_time_ms\", \"ingest_time_ms\", \"class_uid\", \
         \"ocsf_version\", \"tenant_id\", \"source_type_id\", \"source_type\", \"_ocsf_json\" \
         FROM read_parquet({}){where_clause} LIMIT {fetch_limit}",
        sql_string_lit(&cache_path.to_string_lossy())
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut rows_iter = stmt.query([])?;
    let mut stats = ColdParquetStreamStats::default();
    while let Some(r) = rows_iter.next()? {
        let tenant_id: String = r.get(5)?;
        let source_type_id_i64: i64 = r.get(6)?;
        let source_type_id = u16::try_from(source_type_id_i64).unwrap_or(0);
        // Defense-in-depth fail-closed RBAC verification in Rust!
        if !rbac.allows_tenant(&tenant_id) || !rbac.allows(source_type_id) {
            continue;
        }
        if stats.rows_emitted >= row_cap {
            stats.truncated = true;
            break;
        }
        let class_uid_i64: i64 = r.get(3)?;
        let ver_str: String = r.get(4)?;
        let row = ColdParquetRow {
            id: r.get(0)?,
            event_time_ms: r.get(1)?,
            ingest_time_ms: r.get(2)?,
            class_uid: u32::try_from(class_uid_i64).unwrap_or(0),
            ocsf_version: OcsfVersion::parse(&ver_str),
            tenant_id,
            source_type_id,
            source_type: r.get(7)?,
            ocsf_json: r.get(8)?,
        };
        let row_bytes = estimate_cold_row_bytes(&row);
        if stats.rows_emitted > 0 && stats.bytes_read.saturating_add(row_bytes) > byte_cap {
            stats.truncated = true;
            break;
        }
        stats.bytes_read = stats.bytes_read.saturating_add(row_bytes);
        stats.rows_emitted += 1;
        if !on_row(row)? {
            break;
        }
    }
    Ok(stats)
}

pub fn stream_cold_parquet_records<F>(
    cache_path: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
    max_rows: Option<usize>,
    max_bytes: Option<usize>,
    on_row: F,
) -> Result<ColdParquetStreamStats>
where
    F: FnMut(ColdParquetRow) -> Result<bool>,
{
    if max_rows == Some(0) || max_bytes == Some(0) {
        return Ok(ColdParquetStreamStats::default());
    }
    if let Some(ref allowed) = rbac.allowed_source_type_ids {
        if allowed.is_empty() {
            return Ok(ColdParquetStreamStats::default());
        }
    }

    let _stream_permit = cold_parquet_stream_semaphore().acquire();
    let mem_mib = crate::sizing::effective_container_memory_mib();
    let cold_reader_cfg = DuckDbConfig {
        memory_limit: cold_parquet_reader_memory_limit_for_mem_mib(mem_mib).to_string(),
        temp_directory: None,
        max_temp_directory_size: default_max_temp_directory_size(),
        threads: 2,
        preserve_insertion_order: false,
    };
    let cold_reader_dir = cache_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let pooled = cold_parquet_duckdb_pool()
        .acquire_federated_parquet(cold_reader_cfg, vec![cold_reader_dir])
        .context("acquire pooled internal DuckDB cold Parquet reader")?;
    let read_res = stream_cold_parquet_records_on_conn(
        pooled.executor().connection(),
        cache_path,
        time_range_hint,
        rbac,
        max_rows,
        max_bytes,
        on_row,
    );
    match read_res {
        Ok(stats) => Ok(stats),
        Err(e) => {
            pooled.mark_dirty();
            Err(e)
        }
    }
}

/// Bounded cold Parquet reader returning `(rows, truncated)` with explicit row and byte/memory
/// ceilings (`DEFAULT_COLD_PARQUET_MAX_ROWS` / `DEFAULT_COLD_PARQUET_MAX_BYTES`) so callers can
/// surface truncation truthfully instead of silently capping or OOMing (`A2.6`).
pub fn read_cold_parquet_records_bounded(
    cache_path: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
    max_rows: Option<usize>,
    max_bytes: Option<usize>,
) -> Result<(Vec<ColdParquetRow>, bool)> {
    let cap_hint = max_rows
        .unwrap_or_else(configured_cold_parquet_max_rows)
        .min(16_384);
    let mut out = Vec::with_capacity(cap_hint);
    let stats = stream_cold_parquet_records(
        cache_path,
        time_range_hint,
        rbac,
        max_rows,
        max_bytes,
        |row| {
            out.push(row);
            Ok(true)
        },
    )?;
    Ok((out, stats.truncated))
}

/// Read RBAC- and time-filtered canonical rows from a SHA-256-verified local cached Parquet file
/// using an internal DuckDB reader (NEVER exposed to untrusted user SQL), bounded by
/// [`configured_cold_parquet_max_rows`] and [`configured_cold_parquet_max_bytes`].
pub fn read_cold_parquet_records(
    cache_path: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
) -> Result<Vec<ColdParquetRow>> {
    read_cold_parquet_records_limited(cache_path, time_range_hint, rbac, None)
}

/// Like [`read_cold_parquet_records`], with an optional `max_rows` limit pushed directly into the
/// DuckDB `read_parquet(...)` SQL (`LIMIT N+1`) and bounded by memory guard
/// [`configured_cold_parquet_max_bytes`] so sampling paths such as `field_inventory` stop cleanly
/// without unbounded heap growth (`A2.6`).
pub fn read_cold_parquet_records_limited(
    cache_path: &Path,
    time_range_hint: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
    max_rows: Option<usize>,
) -> Result<Vec<ColdParquetRow>> {
    let (rows, _truncated) =
        read_cold_parquet_records_bounded(cache_path, time_range_hint, rbac, max_rows, None)?;
    Ok(rows)
}

fn collect_eval_expr_fields(expr: &EvalExpr, out: &mut BTreeSet<String>) {
    match expr {
        EvalExpr::Field(f) => {
            out.insert(f.clone());
        }
        EvalExpr::Unary { expr, .. } => collect_eval_expr_fields(expr, out),
        EvalExpr::Binary { left, right, .. } => {
            collect_eval_expr_fields(left, out);
            collect_eval_expr_fields(right, out);
        }
        EvalExpr::FuncCall { args, .. } => {
            for a in args {
                collect_eval_expr_fields(a, out);
            }
        }
        EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {}
    }
}

fn collect_federated_input_requirements(
    plan: &OptimizedNplPlan,
) -> (BTreeSet<String>, BTreeSet<String>, bool) {
    let mut cols: BTreeSet<String> = plan.required_columns.iter().cloned().collect();
    for c in &plan.pre_join_columns {
        cols.insert(c.clone());
    }
    let mut post_where_arrays: BTreeSet<String> = BTreeSet::new();
    let mut post_where_all_text = false;

    for stage in &plan.stages {
        match stage {
            PipeStage::Stats { aggs, by } => {
                for b in by {
                    cols.insert(b.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut cols, &mut post_where_arrays);
                    if let AggFunc::CountEval(expr) | AggFunc::Filtered { filter: expr, .. } =
                        &a.func
                    {
                        collect_filter_requirements(
                            expr,
                            &mut cols,
                            &mut post_where_arrays,
                            &mut post_where_all_text,
                        );
                    }
                }
            }
            PipeStage::Timechart { aggs, by, .. } => {
                cols.insert("event_time_ms".to_string());
                for b in by {
                    cols.insert(b.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut cols, &mut post_where_arrays);
                    if let AggFunc::CountEval(expr) | AggFunc::Filtered { filter: expr, .. } =
                        &a.func
                    {
                        collect_filter_requirements(
                            expr,
                            &mut cols,
                            &mut post_where_arrays,
                            &mut post_where_all_text,
                        );
                    }
                }
            }
            PipeStage::Eventstats { aggs, by } => {
                for b in by {
                    cols.insert(b.clone());
                }
                for a in aggs {
                    a.collect_required_fields(&mut cols, &mut post_where_arrays);
                    if let AggFunc::CountEval(expr) | AggFunc::Filtered { filter: expr, .. } =
                        &a.func
                    {
                        collect_filter_requirements(
                            expr,
                            &mut cols,
                            &mut post_where_arrays,
                            &mut post_where_all_text,
                        );
                    }
                }
            }
            PipeStage::Where(expr) => {
                collect_filter_requirements(
                    expr,
                    &mut cols,
                    &mut post_where_arrays,
                    &mut post_where_all_text,
                );
            }
            PipeStage::Eval { expr, .. } => {
                collect_eval_expr_fields(expr, &mut cols);
            }
            PipeStage::Sort(keys) => {
                for k in keys {
                    cols.insert(k.field.clone());
                }
            }
            PipeStage::Table(fields) => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Rename(pairs) => {
                for (old, _) in pairs {
                    cols.insert(old.clone());
                }
            }
            PipeStage::DropColumns(_) => {}
            PipeStage::FillNull { fields, .. } => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Bin { field, .. } => {
                cols.insert(field.clone());
            }
            PipeStage::Rex { field, .. } => {
                cols.insert(field.clone());
            }
            PipeStage::Dedup { fields, .. } => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
                for f in fields {
                    cols.insert(f.clone());
                }
            }
            PipeStage::Join { on_keys, .. } => {
                for (left_k, _) in on_keys {
                    cols.insert(left_k.clone());
                }
            }
            PipeStage::AsofJoin {
                eq_key, time_key, ..
            } => {
                cols.insert(eq_key.0.clone());
                cols.insert(time_key.0.clone());
            }
            PipeStage::Prevalence { field, conditions } => {
                crate::query::npl::add_prevalence_required_columns(
                    field.as_deref(),
                    conditions,
                    &mut cols,
                    &mut post_where_arrays,
                );
            }
            PipeStage::Head(_) => {}
        }
    }

    (cols, post_where_arrays, post_where_all_text)
}

fn flatten_json_scalars(prefix: &str, val: &Value, out: &mut BTreeMap<String, Value>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_scalars(&path, v, out);
            }
        }
        Value::Array(items) => {
            if !prefix.is_empty()
                && !items.is_empty()
                && items.iter().all(|v| !v.is_object() && !v.is_array())
            {
                out.insert(prefix.to_string(), Value::Array(items.clone()));
            }
        }
        Value::Null => {}
        other => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), other.clone());
            }
        }
    }
}

fn extract_cold_row_field(
    row: &ColdParquetRow,
    doc: &Value,
    field: &str,
) -> Value {
    match field {
        "_id" => Value::String(row.id.clone()),
        "event_time_ms" | "_event_time_ms" => json!(row.event_time_ms),
        "ingest_time_ms" | "_ingest_time_ms" => json!(row.ingest_time_ms),
        "class_uid" | "_class_uid" => json!(row.class_uid),
        "source_type" | "_source_type" => Value::String(row.source_type.clone()),
        "source_type_id" | "_source_type_id" => json!(row.source_type_id),
        "ocsf_version" | "_ocsf_version" => Value::String(row.ocsf_version.as_str().to_string()),
        "tenant_id" => Value::String(row.tenant_id.clone()),
        "metadata.uid" => json_get_path(doc, "metadata.uid")
            .cloned()
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
            .unwrap_or_else(|| Value::String(row.id.clone())),
        other => {
            let vals = extract_json_values(doc, other);
            if vals.len() == 1 {
                match vals[0] {
                    Value::Null => Value::String(String::new()),
                    Value::Array(items) => {
                        if items.len() == 1 {
                            items[0].clone()
                        } else {
                            Value::Array(items.clone())
                        }
                    }
                    v => v.clone(),
                }
            } else if vals.len() > 1 {
                let non_null: Vec<Value> = vals
                    .into_iter()
                    .filter(|v| !v.is_null())
                    .cloned()
                    .collect();
                match non_null.len() {
                    0 => Value::String(String::new()),
                    1 => non_null.into_iter().next().unwrap(),
                    _ => Value::Array(non_null),
                }
            } else {
                let compat = CompatAdapter::extract_values_from_json(
                    doc,
                    other,
                    row.ocsf_version,
                    row.class_uid,
                    Some(&row.source_type),
                );
                match compat.len() {
                    0 => Value::String(String::new()),
                    1 => Value::String(compat.into_iter().next().unwrap()),
                    _ => Value::Array(compat.into_iter().map(Value::String).collect()),
                }
            }
        }
    }
}

fn build_cold_eval_doc(row: &ColdParquetRow, payload: &Value) -> Value {
    let mut map = match payload {
        Value::Object(m) => m.clone(),
        _ => serde_json::Map::new(),
    };
    map.entry("_id".to_string())
        .or_insert_with(|| Value::String(row.id.clone()));
    map.entry("event_time_ms".to_string())
        .or_insert_with(|| json!(row.event_time_ms));
    map.entry("ingest_time_ms".to_string())
        .or_insert_with(|| json!(row.ingest_time_ms));
    map.entry("class_uid".to_string())
        .or_insert_with(|| json!(row.class_uid));
    map.entry("source_type".to_string())
        .or_insert_with(|| Value::String(row.source_type.clone()));
    map.entry("source_type_id".to_string())
        .or_insert_with(|| json!(row.source_type_id));
    map.entry("ocsf_version".to_string())
        .or_insert_with(|| Value::String(row.ocsf_version.as_str().to_string()));
    map.entry("tenant_id".to_string())
        .or_insert_with(|| Value::String(row.tenant_id.clone()));
    Value::Object(map)
}

/// Infer unified Arrow schema across `rows` and stream them directly into a DuckDB table in
/// bounded `COLD_PARQUET_CHUNK_ROWS` batches while MOVING `Value::String` payloads out of each
/// `BTreeMap` (zero whole-object cloning in RAM!), returning the inferred `(Schema, column_types)`.
fn stream_owned_rows_into_duckdb_table(
    exec: &DuckDbExecutor,
    table_name: &str,
    mut rows: Vec<BTreeMap<String, Value>>,
    columns: &[String],
) -> Result<(Arc<Schema>, HashMap<String, DataType>)> {
    let effective_cols: Vec<String> = if columns.is_empty() {
        vec!["event_time_ms".to_string()]
    } else {
        columns.to_vec()
    };

    #[derive(Clone, Copy)]
    enum StreamColKind {
        SystemInt64,
        OptInt64,
        OptUInt64,
        OptFloat64,
        OptBool,
        Utf8,
    }

    let mut col_kinds: Vec<(String, StreamColKind)> = Vec::with_capacity(effective_cols.len());
    let mut fields: Vec<Field> = Vec::with_capacity(effective_cols.len());
    let mut col_types: HashMap<String, DataType> = HashMap::with_capacity(effective_cols.len());

    for col in &effective_cols {
        if matches!(
            col.as_str(),
            "event_time_ms"
                | "_event_time_ms"
                | "ingest_time_ms"
                | "_ingest_time_ms"
                | "class_uid"
                | "_class_uid"
                | "source_type_id"
                | "_source_type_id"
        ) {
            col_kinds.push((col.clone(), StreamColKind::SystemInt64));
            fields.push(Field::new(col, DataType::Int64, false));
            col_types.insert(col.clone(), DataType::Int64);
            continue;
        }
        let kind = match classify_json_col_kind(rows.iter().map(|r| r.get(col))) {
            InferredColKind::Int64 => StreamColKind::OptInt64,
            InferredColKind::UInt64 => StreamColKind::OptUInt64,
            InferredColKind::Float64 => StreamColKind::OptFloat64,
            InferredColKind::Bool => StreamColKind::OptBool,
            InferredColKind::Utf8 => StreamColKind::Utf8,
        };
        let (dt, nullable) = match kind {
            StreamColKind::SystemInt64 => (DataType::Int64, false),
            StreamColKind::OptInt64 => (DataType::Int64, true),
            StreamColKind::OptUInt64 => (DataType::UInt64, true),
            StreamColKind::OptFloat64 => (DataType::Float64, true),
            StreamColKind::OptBool => (DataType::Boolean, true),
            StreamColKind::Utf8 => (DataType::Utf8, false),
        };
        col_kinds.push((col.clone(), kind));
        fields.push(Field::new(col, dt.clone(), nullable));
        col_types.insert(col.clone(), dt);
    }

    let schema = Arc::new(Schema::new(fields));
    let mut stream = exec.begin_table_stream(table_name, &schema)?;

    // Drain `rows` in bounded `COLD_PARQUET_CHUNK_ROWS` slices so each Arrow `RecordBatch` is
    // appended to DuckDB and immediately dropped without double-buffering the whole dataset!
    let mut iter = rows.drain(..);
    loop {
        let mut chunk: Vec<BTreeMap<String, Value>> = Vec::with_capacity(COLD_PARQUET_CHUNK_ROWS);
        for _ in 0..COLD_PARQUET_CHUNK_ROWS {
            match iter.next() {
                Some(r) => chunk.push(r),
                None => break,
            }
        }
        if chunk.is_empty() {
            break;
        }
        let n = chunk.len();
        let mut cols_out: Vec<(String, ColumnBuffer)> = Vec::with_capacity(col_kinds.len());
        for (col, kind) in &col_kinds {
            let buf = match kind {
                StreamColKind::SystemInt64 => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        let v = row
                            .remove(col)
                            .and_then(|v| {
                                v.as_i64()
                                    .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                            })
                            .unwrap_or(0);
                        vals.push(v);
                    }
                    ColumnBuffer::Int64(vals)
                }
                StreamColKind::OptInt64 => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        vals.push(row.remove(col).and_then(|v| v.as_i64()));
                    }
                    ColumnBuffer::OptInt64(vals)
                }
                StreamColKind::OptUInt64 => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        vals.push(row.remove(col).and_then(|v| v.as_u64()));
                    }
                    ColumnBuffer::OptUInt64(vals)
                }
                StreamColKind::OptFloat64 => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        vals.push(
                            row.remove(col)
                                .and_then(|v| v.as_f64())
                                .filter(|f| f.is_finite()),
                        );
                    }
                    ColumnBuffer::OptFloat64(vals)
                }
                StreamColKind::OptBool => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        vals.push(row.remove(col).and_then(|v| v.as_bool()));
                    }
                    ColumnBuffer::OptBool(vals)
                }
                StreamColKind::Utf8 => {
                    let mut vals = Vec::with_capacity(n);
                    for row in &mut chunk {
                        let s = match row.remove(col) {
                            Some(Value::String(s)) => s,
                            Some(Value::Null) | None => String::new(),
                            Some(Value::Array(arr)) => {
                                serde_json::to_string(&arr).unwrap_or_default()
                            }
                            Some(other) => json_value_to_canonical_string(&other),
                        };
                        vals.push(s);
                    }
                    ColumnBuffer::Utf8(vals)
                }
            };
            cols_out.push((col.clone(), buf));
        }
        drop(chunk);
        let batch = build_arrow_batch(cols_out)?;
        stream.append_batch(batch)?;
    }
    drop(iter);
    drop(rows);
    stream.finish()?;
    Ok((schema, col_types))
}

fn estimate_json_value_bytes(v: &Value) -> usize {
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => 8,
        Value::String(s) => s.len(),
        Value::Array(items) => 24usize.saturating_add(
            items
                .iter()
                .map(|elem| 16usize.saturating_add(estimate_json_value_bytes(elem)))
                .fold(0usize, usize::saturating_add),
        ),
        Value::Object(map) => 32usize.saturating_add(
            map.iter()
                .map(|(k, val)| {
                    24usize
                        .saturating_add(k.len())
                        .saturating_add(estimate_json_value_bytes(val))
                })
                .fold(0usize, usize::saturating_add),
        ),
    }
}

#[inline]
fn estimate_row_map_bytes(row: &BTreeMap<String, Value>) -> usize {
    let mut sum = 64usize;
    for (k, v) in row {
        sum = sum
            .saturating_add(k.len())
            .saturating_add(16)
            .saturating_add(estimate_json_value_bytes(v));
    }
    sum
}

/// Transparently execute an [`OptimizedNplPlan`] across BOTH hot NVMe `SegmentReader`s AND cold
/// Parquet [`ColdSegmentRef`] objects with strict fail-closed RBAC pruning BEFORE reading cold
/// objects.
///
/// - When zero cold segments survive RBAC/time/class pruning (including default NVMe-only mode),
///   delegates directly to `engine.execute_plan(plan, hot_segments, rbac)` with **zero overhead**!
/// - When one or more cold Parquet segments overlap, streams BOTH matching hot rows and
///   SHA-256-verified cold Parquet rows into a locked-down (`enable_external_access = false`)
///   Gear-2 DuckDB executor so all aggregations, `stats`, `dc()`, `timechart`, `sort`, `head`,
///   `where`, `eval`, and `table` stages return 100% exact unified results!
pub fn execute_federated_plan(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_with_config(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        &DuckDbConfig::default(),
    )
}

/// Like [`execute_federated_plan`] with an explicit [`DuckDbConfig`] for the unified Gear-2 executor,
/// backed by a bounded [`NvmeLruCache`] (with RAII pin guards protecting every `read_parquet` call).
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_config(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_with_config_and_pool(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        duckdb_config,
        cold_parquet_duckdb_pool(),
    )
}

/// Like [`execute_federated_plan_with_config`] using a caller-selected [`DuckDbConnectionPool`]
/// so Priority 0 cold-tier queries stay isolated from the shared `cold_parquet_duckdb_pool()`.
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_config_and_pool(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_pool: &DuckDbConnectionPool,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_with_config_and_pool_cancel(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
        duckdb_config,
        duckdb_pool,
        None,
    )
}

/// Like [`execute_federated_plan_with_config_and_pool`] with cooperative cancellation,
/// DuckDB `InterruptHandle` wiring, and `StreamArrowVTab` unblocking (Carbon #482 #5).
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_config_and_pool_cancel(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_pool: &DuckDbConnectionPool,
    cancel: Option<&FederatedCancel>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    if let Some(c) = cancel {
        c.check()?;
    }
    reject_native_seg_in_parquet_path(cold_segments)?;
    let (surviving_cold, cold_stats) =
        prune_cold_segments_for_plan(cold_segments, plan, rbac);
    if surviving_cold.is_empty() {
        let (res, scan_stats) = engine.execute_plan_with_cancel(
            plan,
            hot_segments,
            rbac,
            None,
            cancel.map(FederatedCancel::query_cancel_ctx),
        )?;
        return Ok((res, scan_stats, cold_stats));
    }
    let cache = shared_cold_lru_cache(cold_cache_dir)?;
    execute_federated_plan_with_cache_and_pool_cancel(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        &cache,
        rbac,
        duckdb_config,
        duckdb_pool,
        cancel,
    )
}

fn describe_parquet_columns(conn: &Connection, path: &Path) -> Result<HashMap<String, DataType>> {
    let sql = format!(
        "DESCRIBE SELECT * FROM read_parquet({})",
        sql_string_lit(&path.to_string_lossy())
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut cols = HashMap::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let ty: String = row.get(1)?;
        let up = ty.to_ascii_uppercase();
        let dt = if up.contains("BOOL") {
            DataType::Boolean
        } else if up.contains("DOUBLE") || up.contains("FLOAT") || up.contains("DECIMAL") {
            DataType::Float64
        } else if up.contains("UBIGINT")
            || up.contains("UINTEGER")
            || up.contains("USMALLINT")
            || up.contains("UTINYINT")
        {
            DataType::UInt64
        } else if up.contains("BIGINT")
            || up.contains("INTEGER")
            || up.contains("SMALLINT")
            || up.contains("TINYINT")
            || up.contains("HUGEINT")
        {
            DataType::Int64
        } else {
            DataType::Utf8
        };
        cols.insert(name, dt);
    }
    Ok(cols)
}

fn unify_federated_dtype(a: &DataType, b: &DataType) -> DataType {
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View, _)
        | (_, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View) => DataType::Utf8,
        (DataType::Float64 | DataType::Float32, other)
        | (other, DataType::Float64 | DataType::Float32)
            if is_numeric_dtype(other) =>
        {
            DataType::Float64
        }
        (x, y) if is_integer_dtype(x) && is_integer_dtype(y) => DataType::Float64,
        _ => DataType::Utf8,
    }
}

fn canonical_system_parquet_col(logical: &str) -> Option<&'static str> {
    match logical {
        "_id" => Some("_id"),
        "event_time_ms" | "_event_time_ms" => Some("event_time_ms"),
        "ingest_time_ms" | "_ingest_time_ms" => Some("ingest_time_ms"),
        "class_uid" | "_class_uid" => Some("class_uid"),
        "ocsf_version" | "_ocsf_version" => Some("ocsf_version"),
        "tenant_id" => Some("tenant_id"),
        "source_type_id" | "_source_type_id" => Some("source_type_id"),
        "source_type" | "_source_type" => Some("source_type"),
        _ => None,
    }
}

fn is_non_null_system_int_col(logical: &str) -> bool {
    matches!(
        logical,
        "event_time_ms"
            | "_event_time_ms"
            | "ingest_time_ms"
            | "_ingest_time_ms"
            | "class_uid"
            | "_class_uid"
            | "source_type_id"
            | "_source_type_id"
    )
}

fn cold_single_source_type(cref: &ColdSegmentRef) -> Option<&str> {
    if cref.source_type_ids.len() == 1 && cref.source_type_names.len() == 1 {
        let id = cref.source_type_ids[0];
        if id == 0 {
            return None;
        }
        let name = cref.source_type_names.get(&id)?.as_str();
        (!name.is_empty()).then_some(name)
    } else {
        None
    }
}

fn is_cold_nested_array_object_path(field: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "file.hashes.",
        "process.file.hashes.",
        "actor.process.file.hashes.",
        "observables.",
        "enrichments.",
        "attacks.",
        "evidences.",
        "resources.",
        "findings.",
        "vulnerabilities.",
        "answers.",
        "certificates.",
        "software_components.",
    ];
    PREFIXES.iter().any(|p| field.starts_with(p))
}

fn eval_cold_filter_node_json(
    node: &CiFilterNode,
    doc: &Value,
    version: OcsfVersion,
    class_uid: u32,
    source_type: Option<&str>,
) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::Compare { field, op } => {
            if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                let elems = extract_json_values(doc, arr_path);
                let mut leaf_vals: Vec<String> = Vec::new();
                for elem in elems {
                    match elem {
                        Value::Array(items) => {
                            for item in items {
                                if sub_path.is_empty() {
                                    leaf_vals.push(json_value_to_canonical_string(item));
                                } else {
                                    for v in extract_json_values(item, sub_path) {
                                        leaf_vals.push(json_value_to_canonical_string(v));
                                    }
                                }
                            }
                        }
                        other => {
                            if sub_path.is_empty() {
                                leaf_vals.push(json_value_to_canonical_string(other));
                            } else {
                                for v in extract_json_values(other, sub_path) {
                                    leaf_vals.push(json_value_to_canonical_string(v));
                                }
                            }
                        }
                    }
                }
                if leaf_vals.is_empty() {
                    return op.eval_str("");
                }
                return if op.is_negated_neq() {
                    leaf_vals.iter().all(|v| op.eval_str(v))
                } else {
                    leaf_vals.iter().any(|v| op.eval_str(v))
                };
            }
            let vals = CompatAdapter::extract_values_from_json(
                doc,
                field,
                version,
                class_uid,
                source_type,
            );
            if vals.is_empty() {
                op.eval_str("")
            } else if op.is_negated_neq() {
                vals.iter().all(|v| op.eval_str(v))
            } else {
                vals.iter().any(|v| op.eval_str(v))
            }
        }
        CiFilterNode::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            let Some(Value::Array(elems)) = json_get_path(doc, array_path) else {
                return false;
            };
            elems.iter().any(|elem| {
                predicates.iter().all(|(sub, op)| {
                    if sub.is_empty() {
                        op.eval_str(&json_value_to_canonical_string(elem))
                    } else {
                        let vals = extract_json_values(elem, sub);
                        if vals.is_empty() {
                            op.eval_str("")
                        } else if op.is_negated_neq() {
                            vals.iter()
                                .all(|v| op.eval_str(&json_value_to_canonical_string(v)))
                        } else {
                            vals.iter()
                                .any(|v| op.eval_str(&json_value_to_canonical_string(v)))
                        }
                    }
                })
            })
        }
        CiFilterNode::Keyword { needle_lower, ac } => {
            if needle_lower.is_empty() {
                return true;
            }
            fn any_leaf(v: &Value, needle_lower: &str, ac: &Option<aho_corasick::AhoCorasick>) -> bool {
                match v {
                    Value::Null => false,
                    Value::String(s) => match ac {
                        Some(a) if s.is_ascii() => a.is_match(s),
                        _ => s.to_lowercase().contains(needle_lower),
                    },
                    Value::Bool(b) => {
                        let s = if *b { "true" } else { "false" };
                        match ac {
                            Some(a) => a.is_match(s),
                            None => s.contains(needle_lower),
                        }
                    }
                    Value::Number(n) => {
                        let s = n.to_string();
                        match ac {
                            Some(a) => a.is_match(&s),
                            None => s.contains(needle_lower),
                        }
                    }
                    Value::Array(items) => items.iter().any(|e| any_leaf(e, needle_lower, ac)),
                    Value::Object(map) => map.values().any(|e| any_leaf(e, needle_lower, ac)),
                }
            }
            any_leaf(doc, needle_lower.as_str(), ac)
        }
        CiFilterNode::And(children) => children
            .iter()
            .all(|c| eval_cold_filter_node_json(c, doc, version, class_uid, source_type)),
        CiFilterNode::Or(children) => children
            .iter()
            .any(|c| eval_cold_filter_node_json(c, doc, version, class_uid, source_type)),
        CiFilterNode::Not(inner) => {
            !eval_cold_filter_node_json(inner, doc, version, class_uid, source_type)
        }
    }
}

fn cold_field_requires_json_fallback(field: &str, cref: &ColdSegmentRef) -> bool {
    if canonical_system_parquet_col(field).is_some() || field == "metadata.uid" {
        return false;
    }
    if is_cold_nested_array_object_path(field) {
        return true;
    }
    let resolved = CompatAdapter::resolve_field(
        field,
        cref.ocsf_version,
        cref.class_uid,
        cold_single_source_type(cref),
    );
    resolved
        .candidates
        .iter()
        .any(|c| !matches!(c.transform, ValueTransform::Identity))
}

fn cold_filter_requires_json_fallback(expr: &FilterExpr, cold_refs: &[&ColdSegmentRef]) -> bool {
    match expr {
        FilterExpr::True => false,
        FilterExpr::Keyword(_) => true,
        FilterExpr::Compare { field, .. } => {
            if split_array_bracket_path(field).is_some() {
                false
            } else {
                cold_refs
                    .iter()
                    .any(|c| cold_field_requires_json_fallback(field, c))
            }
        }
        FilterExpr::InSet { field, values } => {
            if values.len() > 512 {
                // Large IOC sets evaluate in O(1) via Rust HashSet on JSON reconstruction instead
                // of generating multi-megabyte SQL `IN (...)` lists for DuckDB (Opus 5.5 M4).
                tracing::info!(
                    field = %field,
                    values_len = values.len(),
                    cold_segments = cold_refs.len(),
                    "Large InSet filter routing cold Parquet segments to Rust O(1) HashSet fallback"
                );
                true
            } else if split_array_bracket_path(field).is_some() {
                false
            } else {
                cold_refs
                    .iter()
                    .any(|c| cold_field_requires_json_fallback(field, c))
            }
        }
        FilterExpr::ArrayElemMatch { .. } => false,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs
            .iter()
            .any(|c| cold_filter_requires_json_fallback(c, cold_refs)),
        FilterExpr::Not(inner) => cold_filter_requires_json_fallback(inner, cold_refs),
    }
}

fn resolve_cold_parquet_column_candidates(
    field: &str,
    cref: &ColdSegmentRef,
    pq_cols: &HashMap<String, DataType>,
) -> Vec<(String, DataType)> {
    if let Some(sys) = canonical_system_parquet_col(field) {
        if let Some(dt) = pq_cols.get(sys) {
            return vec![(sys.to_string(), dt.clone())];
        }
    }
    let resolved = CompatAdapter::resolve_field(
        field,
        cref.ocsf_version,
        cref.class_uid,
        cold_single_source_type(cref),
    );
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cand in resolved.candidates {
        if let Some(dt) = pq_cols.get(&cand.physical_path) {
            if seen.insert(cand.physical_path.clone()) {
                out.push((cand.physical_path, dt.clone()));
            }
        }
    }
    out
}

fn cold_json_fallback_varchar_sql(
    field: &str,
    cref: &ColdSegmentRef,
    pq_cols: &HashMap<String, DataType>,
) -> String {
    if !pq_cols.contains_key("_ocsf_json") {
        return "''".to_string();
    }
    let resolved = CompatAdapter::resolve_field(
        field,
        cref.ocsf_version,
        cref.class_uid,
        cold_single_source_type(cref),
    );
    let mut exprs: Vec<String> = Vec::with_capacity(resolved.candidates.len());
    for cand in &resolved.candidates {
        exprs.push(format!(
            "NULLIF({}, '')",
            json_sub_extract_expr("\"_ocsf_json\"", &cand.physical_path)
        ));
    }
    if exprs.is_empty() {
        "''".to_string()
    } else {
        exprs.push("''".to_string());
        format!("COALESCE({})", exprs.join(", "))
    }
}

fn cold_parquet_select_expr(
    col: &str,
    target_dt: &DataType,
    target_nullable: bool,
    cref: &ColdSegmentRef,
    pq_cols: &HashMap<String, DataType>,
) -> String {
    let cast_from_varchar = |v_expr: String| -> String {
        match target_dt {
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => v_expr,
            DataType::Int64 if !target_nullable => {
                format!("COALESCE(TRY_CAST(NULLIF({v_expr}, '') AS BIGINT), 0)")
            }
            DataType::Int64 => format!("TRY_CAST(NULLIF({v_expr}, '') AS BIGINT)"),
            DataType::UInt64 => format!("TRY_CAST(NULLIF({v_expr}, '') AS UBIGINT)"),
            DataType::Float64 => format!("TRY_CAST(NULLIF({v_expr}, '') AS DOUBLE)"),
            DataType::Boolean => format!("TRY_CAST(NULLIF({v_expr}, '') AS BOOLEAN)"),
            _ => v_expr,
        }
    };

    if col == "metadata.uid" {
        let base_str = if pq_cols.contains_key("metadata.uid") {
            "COALESCE(NULLIF(CAST(\"metadata.uid\" AS VARCHAR), ''), \"_id\")".to_string()
        } else if pq_cols.contains_key("_ocsf_json") {
            format!(
                "COALESCE(NULLIF({}, ''), \"_id\")",
                json_sub_extract_expr("\"_ocsf_json\"", "metadata.uid")
            )
        } else {
            "\"_id\"".to_string()
        };
        return cast_from_varchar(base_str);
    }

    let cands = resolve_cold_parquet_column_candidates(col, cref, pq_cols);
    if cands.len() == 1 {
        let (phys, phys_dt) = &cands[0];
        let q = quote_ident(phys);
        return match (target_dt, phys_dt) {
            (
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View,
                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View,
            ) => format!("COALESCE({q}, '')"),
            (DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View, _) => {
                format!("COALESCE(CAST({q} AS VARCHAR), '')")
            }
            (DataType::Int64, DataType::Int64) if !target_nullable => format!("COALESCE({q}, 0)"),
            (DataType::Int64, DataType::Int64) => q,
            (DataType::Int64, _) if !target_nullable => {
                format!("COALESCE(TRY_CAST({q} AS BIGINT), 0)")
            }
            (DataType::Int64, _) => format!("TRY_CAST({q} AS BIGINT)"),
            (DataType::UInt64, DataType::UInt64) => q,
            (DataType::UInt64, _) => format!("TRY_CAST({q} AS UBIGINT)"),
            (DataType::Float64, DataType::Float64) => q,
            (DataType::Float64, DataType::Boolean) => {
                format!("(CASE WHEN {q} IS NULL THEN NULL WHEN {q} THEN 1.0 ELSE 0.0 END)")
            }
            (DataType::Float64, _) => format!("TRY_CAST({q} AS DOUBLE)"),
            (DataType::Boolean, DataType::Boolean) => q,
            (DataType::Boolean, _) => format!("TRY_CAST({q} AS BOOLEAN)"),
            _ => format!("COALESCE(CAST({q} AS VARCHAR), '')"),
        };
    }

    if cands.len() > 1 {
        let mut parts: Vec<String> = cands
            .iter()
            .map(|(p, _)| format!("NULLIF(CAST({} AS VARCHAR), '')", quote_ident(p)))
            .collect();
        parts.push("''".to_string());
        return cast_from_varchar(format!("COALESCE({})", parts.join(", ")));
    }

    // Column is not promoted in this Parquet file: extract lazily from `_ocsf_json` inside DuckDB
    // ONLY if `_ocsf_json` exists, otherwise yield canonical missing value.
    if pq_cols.contains_key("_ocsf_json") {
        return cast_from_varchar(cold_json_fallback_varchar_sql(col, cref, pq_cols));
    }

    match target_dt {
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => "''".to_string(),
        DataType::Int64 if !target_nullable => "CAST(0 AS BIGINT)".to_string(),
        DataType::Int64 => "CAST(NULL AS BIGINT)".to_string(),
        DataType::UInt64 => "CAST(NULL AS UBIGINT)".to_string(),
        DataType::Float64 => "CAST(NULL AS DOUBLE)".to_string(),
        DataType::Boolean => "CAST(NULL AS BOOLEAN)".to_string(),
        _ => "''".to_string(),
    }
}

/// Exact semantic-equality classification of a filter literal against a physical `Int64` column
/// (P1-20: mirrors `filter_eval::semantic_eq` / `numeric_eq`, including leading-zero integers like
/// `"03002"`, decimal integers like `"3002.0"`, and `>= 2^53` IEEE-754 floats).
enum Int64EqMatch {
    /// Matches iff the physical `Int64` cell is `NULL` (`""`).
    NullOnly,
    /// Matches iff the physical `Int64` cell equals this exact integer.
    ExactInt(i64),
    /// Matches iff `CAST(col AS DOUBLE) = rf` (for integer-valued floats `|rf| >= 2^53` where
    /// multiple `i64` values round to the same IEEE-754 `f64`).
    FloatDouble(f64),
    /// Provably matches no `Int64` cell (nor `NULL`).
    Never,
}

fn classify_int64_semantic_eq(norm_val: &str) -> Int64EqMatch {
    if norm_val.is_empty() {
        return Int64EqMatch::NullOnly;
    }
    match parse_numeric_lit(norm_val) {
        Some(NumericLit::Int(ri)) => match i64::try_from(ri) {
            Ok(n) => Int64EqMatch::ExactInt(n),
            Err(_) => Int64EqMatch::Never,
        },
        Some(NumericLit::Float(rf)) => {
            if rf.fract() != 0.0 {
                Int64EqMatch::Never
            } else if rf.abs() < 9_007_199_254_740_992.0 {
                Int64EqMatch::ExactInt(rf as i64)
            } else {
                Int64EqMatch::FloatDouble(rf)
            }
        }
        None => Int64EqMatch::Never,
    }
}

fn compile_cold_parquet_compare_sql(
    field: &str,
    op: &CmpOp,
    value: &str,
    cref: &ColdSegmentRef,
    pq_cols: &HashMap<String, DataType>,
    negated: bool,
) -> String {
    if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
        let norm_val = normalize_filter_value_for_field(sub_path, op, value);
        if !pq_cols.contains_key("_ocsf_json") {
            return cmp_op_to_duckdb_sql_for_field(sub_path, "''", op, &norm_val);
        }
        let jpath = build_json_path(arr_path);
        let arr_expr = format!(
            "COALESCE(CASE WHEN json_type(json_extract(\"_ocsf_json\", {jpath})) = 'ARRAY' \
             THEN CAST(json_extract(\"_ocsf_json\", {jpath}) AS VARCHAR) ELSE '[]' END, '[]')"
        );
        let elem_expr = json_sub_extract_expr("elem", sub_path);
        let elem_pred = cmp_op_to_duckdb_sql_for_field(sub_path, &elem_expr, op, &norm_val);
        let empty_pred = cmp_op_to_duckdb_sql_for_field(sub_path, "''", op, &norm_val);
        return format!(
            "(CASE WHEN json_array_length({arr_expr}) = 0 THEN ({empty_pred}) \
             ELSE list_bool_or(list_transform(CAST(from_json({arr_expr}, '[\"JSON\"]') AS JSON[]), lambda elem: ({elem_pred}))) END)"
        );
    }

    let norm_val = normalize_filter_value_for_field(field, op, value);
    if field == "metadata.uid" {
        let expr = cold_parquet_select_expr(field, &DataType::Utf8, false, cref, pq_cols);
        return cmp_op_to_duckdb_sql_for_field(field, &expr, op, &norm_val);
    }

    let cands = resolve_cold_parquet_column_candidates(field, cref, pq_cols);
    if cands.len() == 1 {
        let (phys, phys_dt) = &cands[0];
        let q = quote_ident(phys);
        match phys_dt {
            DataType::Int64 => match op {
                CmpOp::Eq => match classify_int64_semantic_eq(&norm_val) {
                    Int64EqMatch::NullOnly => return format!("({q} IS NULL)"),
                    Int64EqMatch::ExactInt(n) => {
                        return if !negated {
                            format!("({q} = {n})")
                        } else {
                            format!("COALESCE(({q} = {n}), FALSE)")
                        };
                    }
                    Int64EqMatch::FloatDouble(rf) => {
                        return if !negated {
                            format!("(CAST({q} AS DOUBLE) = {rf:?})")
                        } else {
                            format!("COALESCE((CAST({q} AS DOUBLE) = {rf:?}), FALSE)")
                        };
                    }
                    Int64EqMatch::Never => return "FALSE".to_string(),
                },
                CmpOp::Neq => match classify_int64_semantic_eq(&norm_val) {
                    Int64EqMatch::NullOnly => return format!("({q} IS NOT NULL)"),
                    Int64EqMatch::ExactInt(n) => return format!("({q} IS NULL OR {q} <> {n})"),
                    Int64EqMatch::FloatDouble(rf) => {
                        return format!("({q} IS NULL OR CAST({q} AS DOUBLE) <> {rf:?})");
                    }
                    Int64EqMatch::Never => return "TRUE".to_string(),
                },
                CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
                    let sym = match op {
                        CmpOp::Gt => ">",
                        CmpOp::Gte => ">=",
                        CmpOp::Lt => "<",
                        CmpOp::Lte => "<=",
                        _ => unreachable!(),
                    };
                    match parse_numeric_lit(&norm_val) {
                        Some(NumericLit::Int(ri)) => {
                            if let Ok(n) = i64::try_from(ri) {
                                return if !negated {
                                    format!("({q} {sym} {n})")
                                } else {
                                    format!("COALESCE(({q} {sym} {n}), FALSE)")
                                };
                            }
                            return format!(
                                "COALESCE((CAST({q} AS HUGEINT) {sym} CAST({ri} AS HUGEINT)), FALSE)"
                            );
                        }
                        Some(NumericLit::Float(rf)) => {
                            return if !negated {
                                format!("(CAST({q} AS DOUBLE) {sym} {rf:?})")
                            } else {
                                format!("COALESCE((CAST({q} AS DOUBLE) {sym} {rf:?}), FALSE)")
                            };
                        }
                        None => {
                            let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                            return cmp_op_to_duckdb_sql(&v, op, &norm_val);
                        }
                    }
                }
                _ => {
                    let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                    return cmp_op_to_duckdb_sql(&v, op, &norm_val);
                }
            },
            DataType::Float64 => match op {
                CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
                    let sym = match op {
                        CmpOp::Gt => ">",
                        CmpOp::Gte => ">=",
                        CmpOp::Lt => "<",
                        CmpOp::Lte => "<=",
                        _ => unreachable!(),
                    };
                    match parse_numeric_lit(&norm_val) {
                        Some(NumericLit::Int(ri)) => {
                            let rf = ri as f64;
                            return if !negated {
                                format!("({q} {sym} {rf:?})")
                            } else {
                                format!("COALESCE(({q} {sym} {rf:?}), FALSE)")
                            };
                        }
                        Some(NumericLit::Float(rf)) => {
                            return if !negated {
                                format!("({q} {sym} {rf:?})")
                            } else {
                                format!("COALESCE(({q} {sym} {rf:?}), FALSE)")
                            };
                        }
                        None => {
                            let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                            return cmp_op_to_duckdb_sql(&v, op, &norm_val);
                        }
                    }
                }
                _ => {
                    let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                    return cmp_op_to_duckdb_sql(&v, op, &norm_val);
                }
            },
            DataType::Boolean => match op {
                CmpOp::Eq => {
                    if norm_val.is_empty() {
                        return format!("({q} IS NULL)");
                    }
                    if norm_val.eq_ignore_ascii_case("true") {
                        return if !negated {
                            format!("({q} = TRUE)")
                        } else {
                            format!("COALESCE(({q} = TRUE), FALSE)")
                        };
                    }
                    if norm_val.eq_ignore_ascii_case("false") {
                        return if !negated {
                            format!("({q} = FALSE)")
                        } else {
                            format!("COALESCE(({q} = FALSE), FALSE)")
                        };
                    }
                    return "FALSE".to_string();
                }
                CmpOp::Neq => {
                    if norm_val.is_empty() {
                        return format!("({q} IS NOT NULL)");
                    }
                    if norm_val.eq_ignore_ascii_case("true") {
                        return format!("({q} IS NULL OR {q} <> TRUE)");
                    }
                    if norm_val.eq_ignore_ascii_case("false") {
                        return format!("({q} IS NULL OR {q} <> FALSE)");
                    }
                    return "TRUE".to_string();
                }
                _ => {
                    let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                    return cmp_op_to_duckdb_sql_for_field(field, &v, op, &norm_val);
                }
            },
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => {
                let v = format!("COALESCE({q}, '')");
                return cmp_op_to_duckdb_sql_for_field(field, &v, op, &norm_val);
            }
            _ => {
                let v = format!("COALESCE(CAST({q} AS VARCHAR), '')");
                return cmp_op_to_duckdb_sql_for_field(field, &v, op, &norm_val);
            }
        }
    }

    let v_expr = cold_parquet_select_expr(field, &DataType::Utf8, false, cref, pq_cols);
    cmp_op_to_duckdb_sql_for_field(field, &v_expr, op, &norm_val)
}

fn compile_cold_parquet_filter_sql(
    expr: &FilterExpr,
    cref: &ColdSegmentRef,
    pq_cols: &HashMap<String, DataType>,
    negated: bool,
) -> Result<String> {
    Ok(match expr {
        FilterExpr::True => "TRUE".to_string(),
        FilterExpr::Compare { field, op, value } => {
            compile_cold_parquet_compare_sql(field, op, value, cref, pq_cols, negated)
        }
        FilterExpr::InSet { field, values } => {
            if values.is_empty() {
                "FALSE".to_string()
            } else if values.len() > 512 {
                bail!("Large InSet filter executes on Rust HashSet reconstruction path");
            } else if values.len() == 1 {
                compile_cold_parquet_compare_sql(
                    field,
                    &CmpOp::Eq,
                    &values[0],
                    cref,
                    pq_cols,
                    negated,
                )
            } else {
                let mut parts = Vec::with_capacity(values.len());
                for v in values.iter() {
                    parts.push(compile_cold_parquet_compare_sql(
                        field,
                        &CmpOp::Eq,
                        v,
                        cref,
                        pq_cols,
                        negated,
                    ));
                }
                format!("({})", parts.join(" OR "))
            }
        }
        FilterExpr::ArrayElemMatch {
            array_path,
            predicates,
        } => {
            if !pq_cols.contains_key("_ocsf_json") {
                return Ok("FALSE".to_string());
            }
            let jpath = build_json_path(array_path);
            let arr_expr = format!(
                "COALESCE(CASE WHEN json_type(json_extract(\"_ocsf_json\", {jpath})) = 'ARRAY' \
                 THEN CAST(json_extract(\"_ocsf_json\", {jpath}) AS VARCHAR) ELSE '[]' END, '[]')"
            );
            if predicates.is_empty() {
                format!("(json_array_length({arr_expr}) > 0)")
            } else {
                let mut parts = Vec::with_capacity(predicates.len());
                for (sub, op, val) in predicates {
                    let norm_val = normalize_filter_value_for_field(sub, op, val);
                    let elem_expr = json_sub_extract_expr("elem", sub);
                    parts.push(cmp_op_to_duckdb_sql_for_field(sub, &elem_expr, op, &norm_val));
                }
                let combined = parts.join(" AND ");
                format!(
                    "COALESCE(list_bool_or(list_transform(CAST(from_json({arr_expr}, '[\"JSON\"]') AS JSON[]), lambda elem: ({combined}))), FALSE)"
                )
            }
        }
        FilterExpr::Keyword(_) => {
            bail!("Keyword scan filter must execute on JSON reconstruction path")
        }
        FilterExpr::And(cs) => {
            if cs.is_empty() {
                "TRUE".to_string()
            } else {
                let mut parts = Vec::with_capacity(cs.len());
                for c in cs {
                    parts.push(compile_cold_parquet_filter_sql(c, cref, pq_cols, negated)?);
                }
                format!("({})", parts.join(" AND "))
            }
        }
        FilterExpr::Or(cs) => {
            if cs.is_empty() {
                "FALSE".to_string()
            } else {
                let mut flat = Vec::with_capacity(cs.len());
                flatten_or_branches(cs, &mut flat);

                let mut eq_groups: BTreeMap<&str, (Vec<String>, HashSet<String>)> = BTreeMap::new();
                let mut others: Vec<&FilterExpr> = Vec::new();
                for branch in flat {
                    if let FilterExpr::Compare {
                        field,
                        op: CmpOp::Eq,
                        value,
                    } = branch
                    {
                        if split_array_bracket_path(field).is_none()
                            && !(is_ip_field(field) && parse_ip_cidr(value).is_some())
                        {
                            let norm = CompatAdapter::normalize_enum_value(field, value);
                            let norm_lower = norm.to_lowercase();
                            let entry = eq_groups
                                .entry(field.as_str())
                                .or_insert_with(|| (Vec::new(), HashSet::new()));
                            if entry.1.insert(norm_lower.clone()) {
                                entry.0.push(norm_lower);
                            }
                            continue;
                        }
                    }
                    others.push(branch);
                }

                let mut parts: Vec<String> = Vec::with_capacity(eq_groups.len() + others.len());
                for (field, (vals, _)) in eq_groups {
                    // R3-a4-1 + P1-20: only use fast `IN (...)` shortcuts when 100% semantically
                    // equivalent to `filter_eval::semantic_eq` (including leading-zero / decimal
                    // integers on `Int64`, NULL handling under `NOT (...)`, and numeric literals
                    // on text/float columns).
                    let any_numeric = vals.iter().any(|v| parse_numeric_lit(v).is_some());
                    if vals.len() >= 2 {
                        let cands = resolve_cold_parquet_column_candidates(field, cref, pq_cols);
                        let all_non_empty = vals.iter().all(|v| !v.is_empty());
                        let int_col = cands.len() == 1 && matches!(cands[0].1, DataType::Int64);
                        if cands.len() == 1 && all_non_empty && (!any_numeric || int_col) {
                            let (phys, phys_dt) = &cands[0];
                            let q = quote_ident(phys);
                            match phys_dt {
                                DataType::Int64 => {
                                    let mut exact_ints: BTreeSet<i64> = BTreeSet::new();
                                    let mut has_float_double = false;
                                    for v in &vals {
                                        match classify_int64_semantic_eq(v) {
                                            Int64EqMatch::ExactInt(n) => {
                                                exact_ints.insert(n);
                                            }
                                            Int64EqMatch::FloatDouble(_) => {
                                                has_float_double = true;
                                                break;
                                            }
                                            Int64EqMatch::Never => {}
                                            Int64EqMatch::NullOnly => {
                                                unreachable!("all_non_empty checked above")
                                            }
                                        }
                                    }
                                    if !has_float_double {
                                        if exact_ints.is_empty() {
                                            parts.push("FALSE".to_string());
                                        } else {
                                            let joined = exact_ints
                                                .iter()
                                                .map(|n| n.to_string())
                                                .collect::<Vec<_>>()
                                                .join(", ");
                                            if !negated {
                                                parts.push(format!("({q} IN ({joined}))"));
                                            } else {
                                                parts.push(format!(
                                                    "COALESCE(({q} IN ({joined})), FALSE)"
                                                ));
                                            }
                                        }
                                        continue;
                                    }
                                }
                                DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
                                    if !any_numeric =>
                                {
                                    let lits: Vec<String> =
                                        vals.iter().map(|v| sql_string_lit(v)).collect();
                                    parts.push(format!(
                                        "(nano_lower(COALESCE({q}, '')) IN ({}))",
                                        lits.join(", ")
                                    ));
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        if !any_numeric {
                            let v_expr = cold_parquet_select_expr(
                                field,
                                &DataType::Utf8,
                                false,
                                cref,
                                pq_cols,
                            );
                            let lits: Vec<String> =
                                vals.iter().map(|v| sql_string_lit(v)).collect();
                            parts.push(format!("(nano_lower({v_expr}) IN ({}))", lits.join(", ")));
                        } else {
                            let mut disj = Vec::with_capacity(vals.len());
                            for v in &vals {
                                disj.push(compile_cold_parquet_compare_sql(
                                    field,
                                    &CmpOp::Eq,
                                    v,
                                    cref,
                                    pq_cols,
                                    negated,
                                ));
                            }
                            parts.push(format!("({})", disj.join(" OR ")));
                        }
                    } else if let Some(v) = vals.first() {
                        parts.push(compile_cold_parquet_compare_sql(
                            field,
                            &CmpOp::Eq,
                            v,
                            cref,
                            pq_cols,
                            negated,
                        ));
                    }
                }
                for other in others {
                    parts.push(compile_cold_parquet_filter_sql(
                        other, cref, pq_cols, negated,
                    )?);
                }
                if parts.is_empty() {
                    "FALSE".to_string()
                } else if parts.len() == 1 {
                    parts.pop().unwrap()
                } else {
                    format!("({})", parts.join(" OR "))
                }
            }
        }
        FilterExpr::Not(inner) => {
            format!(
                "(NOT ({}))",
                compile_cold_parquet_filter_sql(inner, cref, pq_cols, true)?
            )
        }
    })
}

fn build_cold_rbac_time_preds(time_range_hint: (Option<i64>, Option<i64>), rbac: &RbacScope) -> Vec<String> {
    let mut preds = Vec::new();
    if let Some(ref tid) = rbac.tenant_id {
        preds.push(format!("\"tenant_id\" = {}", sql_string_lit(tid)));
    }
    if let Some(ref allowed) = rbac.allowed_source_type_ids {
        if allowed.is_empty() {
            preds.push("FALSE".to_string());
        } else {
            let list: Vec<String> = allowed.iter().map(|id| id.to_string()).collect();
            preds.push(format!("\"source_type_id\" IN ({})", list.join(", ")));
        }
    }
    if !rbac.denied_source_type_ids.is_empty() {
        let list: Vec<String> = rbac
            .denied_source_type_ids
            .iter()
            .map(|id| id.to_string())
            .collect();
        preds.push(format!("\"source_type_id\" NOT IN ({})", list.join(", ")));
    }
    if let Some(lo) = time_range_hint.0 {
        preds.push(format!("\"event_time_ms\" >= {lo}"));
    }
    if let Some(hi) = time_range_hint.1 {
        preds.push(format!("\"event_time_ms\" <= {hi}"));
    }
    preds
}

fn cast_relation_col_to_target(col: &str, src_dt: &DataType, target_dt: &DataType, target_nullable: bool) -> String {
    let q = quote_ident(col);
    if src_dt == target_dt {
        if matches!(target_dt, DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View) {
            return format!("COALESCE({q}, '') AS {q}");
        }
        return q;
    }
    match target_dt {
        DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => {
            format!("COALESCE(CAST({q} AS VARCHAR), '') AS {q}")
        }
        DataType::Int64 if !target_nullable => format!("COALESCE(TRY_CAST({q} AS BIGINT), 0) AS {q}"),
        DataType::Int64 => format!("TRY_CAST({q} AS BIGINT) AS {q}"),
        DataType::UInt64 => format!("TRY_CAST({q} AS UBIGINT) AS {q}"),
        DataType::Float64 => {
            if matches!(src_dt, DataType::Boolean) {
                format!("(CASE WHEN {q} IS NULL THEN NULL WHEN {q} THEN 1.0 ELSE 0.0 END) AS {q}")
            } else {
                format!("TRY_CAST({q} AS DOUBLE) AS {q}")
            }
        }
        DataType::Boolean => format!("TRY_CAST({q} AS BOOLEAN) AS {q}"),
        _ => format!("COALESCE(CAST({q} AS VARCHAR), '') AS {q}"),
    }
}

/// Like [`execute_federated_plan_with_config`] backed directly by a caller-owned bounded
/// [`NvmeLruCache`] with per-segment RAII [`PinnedSegmentFile`] guards held across every DuckDB
/// `read_parquet` call so concurrent LRU evictions can NEVER unlink an active `.parquet` file!
///
/// - **True Columnar Cold Parquet Fast Path**: executes directly in DuckDB over the typed Parquet
///   columns (`read_parquet(...)` column projection + `WHERE` / row-group min-max pushdown), NEVER
///   reading `_ocsf_json` unless an unpromoted column or full raw `SELECT *` reconstruction is
///   explicitly requested!
/// - **Zero `1,000,000` Hot-Row Pre-Aggregation Cap**: streams matching hot NVMe stripes directly
///   through `ocsf_stream_arrow` (`VTab`) into DuckDB `UNION ALL`'d with the cold Parquet branches,
///   bounded by `engine.duckdb_gate()`!
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_cache(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_with_cache_and_pool(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        cold_parquet_duckdb_pool(),
    )
}

/// Like [`execute_federated_plan_with_cache`] using a caller-selected [`DuckDbConnectionPool`]
/// so Priority 0 cold-tier queries never contend with or churn `cold_parquet_duckdb_pool()`.
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_cache_and_pool(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_pool: &DuckDbConnectionPool,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_with_cache_and_pool_cancel(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_pool,
        None,
    )
}

/// Like [`execute_federated_plan_with_cache_and_pool`] with cooperative cancellation and
/// DuckDB `InterruptHandle` wiring (Carbon #482 #5).
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_plan_with_cache_and_pool_cancel(
    engine: &QueryEngine,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_pool: &DuckDbConnectionPool,
    cancel: Option<&FederatedCancel>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_inner(
        Some(engine),
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        Some(engine.duckdb_gate()),
        duckdb_pool,
        engine.result_limit(),
        cancel,
    )
}

/// Execute a cold-only Parquet [`OptimizedNplPlan`] directly using a pooled [`DuckDbConnectionPool`]
/// WITHOUT allocating a throwaway [`QueryEngine::default()`] instance.
///
/// Pass `duckdb_gate = None` only when the caller already holds a concurrency permit on the same
/// lane (preventing self-deadlock when `max_concurrent == 1`).
#[allow(clippy::too_many_arguments)]
pub fn execute_cold_parquet_plan_with_cache(
    plan: &OptimizedNplPlan,
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_cold_parquet_plan_with_cache_cancel(
        plan,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_gate,
        duckdb_pool,
        result_limit,
        None,
    )
}

/// Like [`execute_cold_parquet_plan_with_cache`] with cooperative cancellation and DuckDB
/// `InterruptHandle` wiring (Carbon #482 #5).
#[allow(clippy::too_many_arguments)]
pub fn execute_cold_parquet_plan_with_cache_cancel(
    plan: &OptimizedNplPlan,
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
    cancel: Option<&FederatedCancel>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_cold_parquet_plan_with_cache_cancel_and_byte_cap(
        plan,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_gate,
        duckdb_pool,
        result_limit,
        cancel,
        None,
    )
}

/// Like [`execute_cold_parquet_plan_with_cache_cancel`] with an optional per-call result byte cap
/// override (defaults to [`configured_gear2_max_result_bytes`] when `None`).
#[allow(clippy::too_many_arguments)]
pub fn execute_cold_parquet_plan_with_cache_cancel_and_byte_cap(
    plan: &OptimizedNplPlan,
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
    cancel: Option<&FederatedCancel>,
    byte_cap_override: Option<usize>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_inner_with_byte_cap(
        None,
        plan,
        &[],
        cold_segments,
        Some(cold_store),
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_gate,
        duckdb_pool,
        result_limit,
        cancel,
        byte_cap_override,
    )
}

/// NEW-P1-08: Discover authorized promoted column names and Arrow types from a cold Parquet
/// file's footer metadata with **ZERO row payload bytes read**, **ZERO DuckDB executor checkout**,
/// and **100% independence from `gear2_max_result_bytes()`**.
///
/// Returns `Ok(Some(cols))` when every tenant and source type recorded on `cref` is authorized by
/// `rbac` (allowing safe zero-row Parquet metadata inspection), or `Ok(None)` when `cref` mixes
/// authorized and unauthorized tenants/sources (caller must rely on per-row RBAC-filtered Arrow
/// schema discovery instead so unauthorized column names are never leaked).
pub fn describe_cold_parquet_schema_with_cache(
    cref: &ColdSegmentRef,
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    cancel: Option<&FederatedCancel>,
) -> Result<Option<HashMap<String, DataType>>> {
    if let Some(c) = cancel {
        c.check()?;
    }
    reject_native_seg_in_parquet_path(std::slice::from_ref(cref))?;
    // Only expose file-level Parquet metadata directly when ALL tenants and ALL source types
    // present in this segment are authorized by `rbac` (zero cross-tenant/source schema leak!).
    let all_tenants_allowed = !cref.tenant_ids.is_empty()
        && cref.tenant_ids.iter().all(|t| rbac.allows_tenant(t));
    let all_sources_allowed = !cref.source_type_ids.is_empty()
        && cref.source_type_ids.iter().all(|&id| rbac.allows(id));
    if !all_tenants_allowed || !all_sources_allowed {
        return Ok(None);
    }
    let cancel_flag = cancel.map(|c| c.cancel_flag().as_ref());
    let pinned = ensure_cold_parquet_cached_pinned_gated(
        cref,
        cold_store.as_ref(),
        cold_cache.as_ref(),
        rbac.tenant_id.as_deref(),
        cancel_flag,
    )?;
    let file = std::fs::File::open(pinned.path()).with_context(|| {
        format!(
            "open pinned cold Parquet {} for metadata schema discovery",
            pinned.path().display()
        )
    })?;
    let builder = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
        .with_context(|| {
            format!(
                "read Parquet footer metadata for cold segment {}",
                cref.segment_id
            )
        })?;
    let arrow_schema = builder.schema();
    let mut cols = HashMap::with_capacity(arrow_schema.fields().len());
    for f in arrow_schema.fields() {
        let dt = match f.data_type() {
            DataType::Boolean => DataType::Boolean,
            DataType::Float16 | DataType::Float32 | DataType::Float64 => DataType::Float64,
            DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64 => {
                DataType::UInt64
            }
            DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64 => {
                DataType::Int64
            }
            _ => DataType::Utf8,
        };
        cols.insert(f.name().clone(), dt);
    }
    Ok(Some(cols))
}

/// Stream Arrow [`RecordBatch`]es directly from a cold-only Parquet [`OptimizedNplPlan`] into
/// `on_batch` via `stmt.stream_arrow([])` with **ZERO** throwaway `Vec<BTreeMap<String, Value>>`
/// materialization and **ZERO** `result_byte_cap` silent truncation of cold slices (Carbon #482 #4).
///
/// Returns `(scan_stats, cold_stats, stopped_early)`.
#[allow(clippy::too_many_arguments)]
pub fn stream_cold_parquet_plan_arrow_only_with_cache<F>(
    plan: &OptimizedNplPlan,
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    cancel: Option<&FederatedCancel>,
    mut on_batch: F,
) -> Result<(ScanStats, ColdQueryStats, bool)>
where
    F: FnMut(RecordBatch) -> Result<bool>,
{
    if let Some(c) = cancel {
        c.check()?;
    }
    reject_native_seg_in_parquet_path(cold_segments)?;
    let (surviving_cold, mut cold_stats) =
        prune_cold_segments_for_plan(cold_segments, plan, rbac);
    if surviving_cold.is_empty() {
        return Ok((ScanStats::default(), cold_stats, false));
    }

    let pin_set: Vec<CatalogSegmentRecord> = surviving_cold
        .iter()
        .filter_map(|cref| cold_ref_to_catalog_segment(cref).ok())
        .collect();
    cold_cache.check_pin_set_fits(pin_set.iter())?;
    let needs_remote_fetch = surviving_cold.iter().any(|cref| {
        cold_ref_to_catalog_segment(cref)
            .map(|seg| !cold_cache.contains(&seg.sha256, seg.format))
            .unwrap_or(true)
    });
    let cancel_flag = cancel.map(|c| c.cancel_flag().as_ref());
    let timeout = cancel
        .map(|c| c.remaining_timeout(default_duckdb_acquire_timeout()))
        .unwrap_or_else(default_duckdb_acquire_timeout);
    let fetch_permit = if needs_remote_fetch {
        Some(cold_fetch_gate().acquire_timeout_for(
            rbac.tenant_id.as_deref(),
            timeout,
            cancel_flag,
        )?)
    } else {
        None
    };
    let mut pinned_cold: Vec<(&ColdSegmentRef, PinnedSegmentFile)> =
        Vec::with_capacity(surviving_cold.len());
    for cref in &surviving_cold {
        if let Some(c) = cancel {
            c.check()?;
        }
        let pinned = ensure_cold_parquet_cached_pinned(cref, cold_store.as_ref(), cold_cache.as_ref())?;
        cold_stats.cold_segments_read += 1;
        if pinned.cache_hit() {
            cold_stats.cold_cache_hits += 1;
        } else {
            cold_stats.cold_remote_fetches += 1;
        }
        pinned_cold.push((*cref, pinned));
    }
    drop(fetch_permit);

    if let Some(c) = cancel {
        c.check()?;
    }
    let gate_timeout = cancel
        .map(|c| c.remaining_timeout(default_duckdb_acquire_timeout()))
        .unwrap_or_else(default_duckdb_acquire_timeout);
    let _permit = match duckdb_gate {
        Some(g) => Some(g.acquire_timeout_for(
            rbac.tenant_id.as_deref(),
            gate_timeout,
            cancel_flag,
        )?),
        None => None,
    };

    let allowed_cold_dirs: Vec<PathBuf> = pinned_cold
        .iter()
        .filter_map(|(_, pinned)| pinned.path().parent().map(Path::to_path_buf))
        .collect();
    let pooled_exec =
        duckdb_pool.acquire_federated_parquet(duckdb_config.clone(), allowed_cold_dirs)?;
    let _interrupt_guard = match cancel {
        Some(c) => Some(
            c.register_interrupt_handle(
                pooled_exec.executor().interrupt_handle(),
                pooled_exec.dirty_flag(),
            )?,
        ),
        None => None,
    };
    let exec = pooled_exec.executor();

    let (mut needed_cols, post_where_arrays_set, post_where_all_text) =
        collect_federated_input_requirements(plan);
    if !plan.select_all_fields && needed_cols.is_empty() {
        needed_cols.insert("event_time_ms".to_string());
    }
    let post_where_arrays: Vec<String> = post_where_arrays_set.into_iter().collect();
    let compiled = CiCompiledFilter::compile(&plan.scan_filter)?;

    let needs_json_reconstruction = plan.select_all_fields
        || plan.scan_all_text
        || post_where_all_text
        || cold_filter_requires_json_fallback(&plan.scan_filter, &surviving_cold)
        || needed_cols
            .iter()
            .any(|c| surviving_cold.iter().any(|cref| cold_field_requires_json_fallback(c, cref)));

    let mut scan_stats = ScanStats::default();
    let mut post_plan = plan.clone();
    post_plan.scan_filter = FilterExpr::True;

    let stopped_early = if !needs_json_reconstruction {
        let logical_cols: Vec<String> = needed_cols.into_iter().collect();
        let mut pq_schemas: Vec<HashMap<String, DataType>> = Vec::with_capacity(pinned_cold.len());
        for (_, pinned) in &pinned_cold {
            pq_schemas.push(describe_parquet_columns(exec.connection(), pinned.path())?);
        }

        let mut unified_specs: Vec<HotColSpec> = Vec::with_capacity(logical_cols.len());
        for c in &logical_cols {
            let mut spec = HotColSpec {
                name: c.clone(),
                dtype: if is_non_null_system_int_col(c) {
                    DataType::Int64
                } else {
                    DataType::Utf8
                },
                nullable: false,
                is_array_leaf: false,
            };
            if !is_non_null_system_int_col(&spec.name) {
                let mut cold_dt_opt: Option<DataType> = None;
                for ((cref, _), pq_cols) in pinned_cold.iter().zip(&pq_schemas) {
                    let cands = resolve_cold_parquet_column_candidates(&spec.name, cref, pq_cols);
                    if cands.len() == 1 {
                        let dt = &cands[0].1;
                        cold_dt_opt = Some(match cold_dt_opt {
                            None => dt.clone(),
                            Some(prev) => unify_federated_dtype(&prev, dt),
                        });
                    } else if cands.len() > 1 {
                        cold_dt_opt = Some(DataType::Utf8);
                    }
                }
                if let Some(cold_dt) = cold_dt_opt {
                    spec.dtype = cold_dt.clone();
                    spec.nullable = !matches!(cold_dt, DataType::Utf8);
                }
            }
            unified_specs.push(spec);
        }

        let mut schema_fields: Vec<Field> = unified_specs
            .iter()
            .map(|s| Field::new(&s.name, s.dtype.clone(), s.nullable))
            .collect();
        for arr in &post_where_arrays {
            schema_fields.push(Field::new(array_json_col_name(arr), DataType::Utf8, false));
        }
        let unified_schema = Schema::new(schema_fields);
        let array_leaf_cols: HashSet<String> = HashSet::new();

        let base_rbac_time_preds = build_cold_rbac_time_preds(plan.time_range_hint, rbac);
        let mut union_branches: Vec<String> = Vec::with_capacity(pinned_cold.len());
        for ((cref, pinned), pq_cols) in pinned_cold.iter().zip(&pq_schemas) {
            cold_stats.cold_rows_scanned = cold_stats
                .cold_rows_scanned
                .saturating_add(cref.row_count as usize);

            let mut select_items: Vec<String> =
                Vec::with_capacity(unified_specs.len() + post_where_arrays.len());
            for spec in &unified_specs {
                let expr = cold_parquet_select_expr(
                    &spec.name,
                    &spec.dtype,
                    spec.nullable,
                    cref,
                    pq_cols,
                );
                select_items.push(format!("{expr} AS {}", quote_ident(&spec.name)));
            }
            for arr in &post_where_arrays {
                let helper = array_json_col_name(arr);
                let arr_expr = if pq_cols.contains_key("_ocsf_json") {
                    let jpath = build_json_path(arr);
                    format!(
                        "COALESCE(CASE WHEN json_type(json_extract(\"_ocsf_json\", {jpath})) = 'ARRAY' \
                         THEN CAST(json_extract(\"_ocsf_json\", {jpath}) AS VARCHAR) ELSE '[]' END, '[]')"
                    )
                } else {
                    "'[]'".to_string()
                };
                select_items.push(format!("{arr_expr} AS {}", quote_ident(&helper)));
            }

            let mut where_preds = base_rbac_time_preds.clone();
            let scan_pred =
                compile_cold_parquet_filter_sql(&plan.scan_filter, cref, pq_cols, false)?;
            if scan_pred != "TRUE" {
                where_preds.push(scan_pred);
            }
            let where_sql = if where_preds.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", where_preds.join(" AND "))
            };
            union_branches.push(format!(
                "SELECT {} FROM read_parquet({}){where_sql}",
                select_items.join(", "),
                sql_string_lit(&pinned.path().to_string_lossy()),
            ));
        }

        let base_rel = format!("({})", union_branches.join(" UNION ALL "));
        let exec_res = exec.execute_plan_over_custom_relation_arrow_only(
            &base_rel,
            &post_plan,
            &unified_schema,
            &array_leaf_cols,
            &mut on_batch,
        );
        drop(pinned_cold);
        match exec_res {
            Ok((stopped, emitted)) => {
                cold_stats.cold_rows_matched =
                    cold_stats.cold_rows_matched.saturating_add(emitted);
                stopped
            }
            Err(e) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        }
    } else {
        let cold_row_cap = configured_cold_parquet_max_rows();
        let cold_byte_cap = configured_cold_parquet_max_bytes();
        let mut cold_rows: Vec<BTreeMap<String, Value>> = Vec::new();
        let mut cold_rows_bytes: usize = 0;
        let mut cold_cols_set: BTreeSet<String> = BTreeSet::new();
        let mut cold_truncated = false;
        let mut cancelled_in_stream = false;

        for (cref, pinned) in &pinned_cold {
            if cold_truncated {
                break;
            }
            if let Some(c) = cancel {
                c.check()?;
            }
            let remaining_rows = cold_row_cap.saturating_sub(cold_rows.len());
            if remaining_rows == 0 {
                cold_truncated = true;
                break;
            }
            // P2-10: Reuse the already-checked-out `exec` connection (bounded by `duckdb_config.memory_limit`)
            // instead of opening a third concurrent DuckDB executor from `cold_parquet_duckdb_pool()`.
            let stream_stats = stream_cold_parquet_records_on_conn(
                exec.connection(),
                pinned.path(),
                plan.time_range_hint,
                rbac,
                Some(cold_row_cap),
                Some(cold_byte_cap),
                |crow| {
                    if cold_stats.cold_rows_scanned & 1023 == 0
                        && cancel.is_some_and(FederatedCancel::is_aborted)
                    {
                        cancelled_in_stream = true;
                        return Ok(false);
                    }
                    cold_stats.cold_rows_scanned =
                        cold_stats.cold_rows_scanned.saturating_add(1);
                    let payload: Value = serde_json::from_str(&crow.ocsf_json)
                        .unwrap_or_else(|_| Value::Object(Default::default()));
                    let eval_doc = build_cold_eval_doc(&crow, &payload);
                    if !eval_cold_filter_node_json(
                        &compiled.root,
                        &eval_doc,
                        crow.ocsf_version,
                        crow.class_uid,
                        Some(&crow.source_type),
                    ) {
                        return Ok(true);
                    }
                    if cold_rows.len() >= cold_row_cap {
                        cold_truncated = true;
                        return Ok(false);
                    }

                    let mut out_row: BTreeMap<String, Value> = BTreeMap::new();
                    if plan.select_all_fields {
                        let mut raw_flat: BTreeMap<String, Value> = BTreeMap::new();
                        flatten_json_scalars("", &payload, &mut raw_flat);
                        if CompatAdapter::is_v2(crow.ocsf_version) {
                            for (k, v) in raw_flat {
                                let canonical = CompatAdapter::canonical_column_name(&k);
                                if canonical.as_ref() == k.as_str() {
                                    out_row.insert(k, v);
                                } else {
                                    out_row.entry(canonical.into_owned()).or_insert(v);
                                }
                            }
                        } else {
                            out_row = raw_flat;
                        }
                        out_row.insert("_id".to_string(), Value::String(crow.id));
                        out_row.insert("event_time_ms".to_string(), json!(crow.event_time_ms));
                        out_row.insert("ingest_time_ms".to_string(), json!(crow.ingest_time_ms));
                        out_row.insert("class_uid".to_string(), json!(crow.class_uid));
                        out_row.insert("source_type".to_string(), Value::String(crow.source_type));
                        out_row.insert("source_type_id".to_string(), json!(crow.source_type_id));
                        out_row.insert(
                            "ocsf_version".to_string(),
                            Value::String(crow.ocsf_version.as_str().to_string()),
                        );
                        for k in out_row.keys() {
                            cold_cols_set.insert(k.clone());
                        }
                    } else {
                        for col in &needed_cols {
                            let val = extract_cold_row_field(&crow, &eval_doc, col);
                            out_row.insert(col.clone(), val);
                        }
                    }

                    for arr in &post_where_arrays {
                        let helper = array_json_col_name(arr);
                        let encoded = match json_get_path(&payload, arr) {
                            Some(Value::Array(items)) => {
                                serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
                            }
                            _ => "[]".to_string(),
                        };
                        out_row.insert(helper, Value::String(encoded));
                    }
                    if post_where_all_text {
                        let mut leaves = Vec::new();
                        collect_json_leaf_strings(&payload, &mut leaves);
                        out_row.insert(
                            ALL_TEXT_LEAVES_COL.to_string(),
                            Value::String(
                                serde_json::to_string(&leaves).unwrap_or_else(|_| "[]".into()),
                            ),
                        );
                    }
                    let row_est = estimate_row_map_bytes(&out_row);
                    if !cold_rows.is_empty()
                        && cold_rows_bytes.saturating_add(row_est) > cold_byte_cap
                    {
                        cold_truncated = true;
                        return Ok(false);
                    }
                    cold_rows_bytes = cold_rows_bytes.saturating_add(row_est);
                    cold_stats.cold_rows_matched += 1;
                    cold_rows.push(out_row);
                    let _ = cref;
                    Ok(true)
                },
            )?;
            if cancelled_in_stream {
                if let Some(c) = cancel {
                    c.check()?;
                }
                bail!("query cancelled");
            }
            if stream_stats.truncated {
                cold_truncated = true;
            }
        }
        drop(pinned_cold);
        if cold_truncated {
            cold_stats.truncated = true;
        }

        let mut logical_cols_set: BTreeSet<String> = needed_cols;
        logical_cols_set.extend(cold_cols_set);
        if plan.select_all_fields {
            check_cross_tenant_select_all_width(
                true,
                rbac.tenant_id.is_none(),
                logical_cols_set.len(),
            )
            .map_err(|e| anyhow!(e))?;
        }
        if logical_cols_set.is_empty() {
            logical_cols_set.insert("event_time_ms".to_string());
        }
        let logical_cols: Vec<String> = dedupe_cols_case_insensitive(logical_cols_set);
        let mut cold_all_cols = logical_cols.clone();
        for arr in &post_where_arrays {
            cold_all_cols.push(array_json_col_name(arr));
        }
        if post_where_all_text {
            cold_all_cols.push(ALL_TEXT_LEAVES_COL.to_string());
        }
        let (cold_schema, cold_types) = match stream_owned_rows_into_duckdb_table(
            exec,
            "_cold_json_rows",
            cold_rows,
            &cold_all_cols,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        };

        let mut cold_select_items: Vec<String> = Vec::with_capacity(cold_schema.fields().len());
        for f in cold_schema.fields() {
            let src_dt = cold_types.get(f.name()).unwrap_or(&DataType::Utf8);
            cold_select_items.push(cast_relation_col_to_target(
                f.name(),
                src_dt,
                f.data_type(),
                f.is_nullable(),
            ));
        }
        let base_rel = format!(
            "(SELECT {} FROM \"_cold_json_rows\")",
            cold_select_items.join(", ")
        );
        let array_leaf_cols: HashSet<String> = HashSet::new();
        let exec_res = exec.execute_plan_over_custom_relation_arrow_only(
            &base_rel,
            &post_plan,
            &cold_schema,
            &array_leaf_cols,
            &mut on_batch,
        );
        let _ = exec.drop_table_if_exists("_cold_json_rows");
        match exec_res {
            Ok((stopped, _)) => stopped,
            Err(e) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        }
    };

    scan_stats.segments_considered = cold_stats.cold_segments_considered;
    scan_stats.segments_pruned_metadata = cold_stats
        .cold_segments_pruned_rbac
        .saturating_add(cold_stats.cold_segments_pruned_time_or_class);
    scan_stats.rows_evaluated = cold_stats.cold_rows_scanned;
    scan_stats.rows_matched = cold_stats.cold_rows_matched;

    drop(_interrupt_guard);
    if scan_stats.rows_evaluated >= DUCKDB_DROP_AFTER_SCAN_ROWS {
        pooled_exec.mark_dirty();
    }
    Ok((scan_stats, cold_stats, stopped_early))
}

/// Time-ordered Top-K shape eligible for cold-file early cutoff (Design 3B): exactly
/// `Sort(±event_time_ms) | Head(k)` (optionally followed by a `Table` that keeps `event_time_ms`),
/// no aggregation, join or prevalence. Returns `(k, descending)`.
fn time_ordered_top_k(plan: &OptimizedNplPlan) -> Option<(usize, bool)> {
    if plan.has_join {
        return None;
    }
    let (keys, k, rest) = match plan.stages.as_slice() {
        [PipeStage::Sort(keys), PipeStage::Head(k), rest @ ..] => (keys, *k, rest),
        _ => return None,
    };
    let Some(key) = keys.first() else {
        return None;
    };
    if key.field != "event_time_ms" || k == 0 {
        return None;
    }
    match rest {
        [] => {}
        [PipeStage::Table(cols)] if cols.iter().any(|c| c == "event_time_ms") => {}
        _ => return None,
    }
    Some((k, key.descending))
}

/// Order surviving cold refs best-first for a time-ordered Top-K (newest `max` first when
/// descending, oldest `min` first when ascending).
fn cold_refs_in_top_k_order(cold: &[&ColdSegmentRef], descending: bool) -> Vec<ColdSegmentRef> {
    let mut out: Vec<ColdSegmentRef> = cold.iter().map(|c| (*c).clone()).collect();
    if descending {
        out.sort_by(|a, b| b.max_event_time_ms.cmp(&a.max_event_time_ms));
    } else {
        out.sort_by(|a, b| a.min_event_time_ms.cmp(&b.min_event_time_ms));
    }
    out
}

/// `true` when a full Top-K (`rows`, already ordered) can no longer be improved by `next`.
fn top_k_cannot_improve(rows: &[BTreeMap<String, Value>], k: usize, descending: bool, next: &ColdSegmentRef) -> bool {
    let Some(worst) = top_k_worst_time(rows, k) else {
        return false;
    };
    // Strict: a file that could only TIE the worst kept row is still skipped (tie order is
    // unspecified), but one that could beat it is always read.
    if descending {
        next.max_event_time_ms < worst
    } else {
        next.min_event_time_ms > worst
    }
}

/// Event time of the `k`-th best row of an already-ordered Top-K, when `rows` holds `k` rows.
fn top_k_worst_time(rows: &[BTreeMap<String, Value>], k: usize) -> Option<i64> {
    if k == 0 || rows.len() < k {
        return None;
    }
    rows.get(k - 1)
        .and_then(|r| r.get("event_time_ms"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

/// Stop decision for one Design 3B widening wave (P1-5). Stop when every cold file was read,
/// when a capped scan made the result partial (a cold row/byte ceiling, or a byte-capped result
/// that holds fewer than `k` rows: widening only re-reads more data into the same cap), or when
/// the next best-first cold file cannot beat the worst kept row. A result cut only by the
/// row limit (it holds `k` = `result_limit` rows) still goes through the cutoff check.
fn top_k_wave_should_stop(
    res: &QueryResult,
    cold_truncated: bool,
    k: usize,
    descending: bool,
    next: Option<&ColdSegmentRef>,
) -> bool {
    let Some(next) = next else {
        return true;
    };
    if cold_truncated || (res.truncated && res.rows.len() < k) {
        return true;
    }
    top_k_cannot_improve(&res.rows, k, descending, next)
}

/// Work counters summed over every Design 3B wave (hot Wave 0 plus each cold widening round).
#[derive(Default)]
struct TopKWaveAccumulator {
    rows_evaluated: usize,
    cold_rows_scanned: usize,
    cold_remote_fetches: usize,
}

impl TopKWaveAccumulator {
    fn add(&mut self, scan: &ScanStats, cold: Option<&ColdQueryStats>) {
        self.rows_evaluated = self.rows_evaluated.saturating_add(scan.rows_evaluated);
        if let Some(cs) = cold {
            self.cold_rows_scanned = self.cold_rows_scanned.saturating_add(cs.cold_rows_scanned);
            self.cold_remote_fetches = self.cold_remote_fetches.saturating_add(cs.cold_remote_fetches);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_federated_plan_inner(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
    cancel: Option<&FederatedCancel>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    execute_federated_plan_inner_with_byte_cap(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_gate,
        duckdb_pool,
        result_limit,
        cancel,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_federated_plan_inner_with_byte_cap(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
    cancel: Option<&FederatedCancel>,
    byte_cap_override: Option<usize>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    if let Some(c) = cancel {
        c.check()?;
    }
    // Design 3B: cold Parquet early cutoff for time-ordered Top-K. Widen over cold files in
    // best-first time order (1, 2, 4, ... files) and stop as soon as K rows are kept and the next
    // file's time bounds cannot beat the worst kept row: later cold objects are never fetched
    // from object storage nor scanned.
    reject_native_seg_in_parquet_path(cold_segments)?;
    if let Some((k, descending)) = time_ordered_top_k(plan) {
        let t0 = Instant::now();
        let (surviving, prune_stats) =
            prune_cold_segments_for_plan(cold_segments, plan, rbac);
        if !surviving.is_empty() {
            // P1-5: the output never holds more than `result_limit` rows, so a `head K` past the
            // limit is decided on the first `result_limit` rows. Using the raw K made the cutoff
            // unreachable (`rows.len() < K` forever) and re-ran every doubling wave to the end.
            let effective_k = k.min(result_limit.max(1));
            let ordered = cold_refs_in_top_k_order(&surviving, descending);
            let mut acc = TopKWaveAccumulator::default();

            // Wave 0 (P1-5): evaluate the hot Top-K once up front. When the hot tier alone already
            // holds `effective_k` rows that the best cold file cannot beat, no cold object is
            // fetched at all. Otherwise hot segments that cannot reach the hot Top-K are dropped
            // from every later wave instead of being re-scanned each round.
            let mut wave_hot: Vec<Arc<SegmentReader>> = hot_segments.to_vec();
            let mut hot_rows_held = 0usize;
            if let (Some(eng), false) = (engine, hot_segments.is_empty()) {
                let (mut hot_res, mut hot_scan) = eng.execute_plan_with_cancel(
                    plan,
                    hot_segments,
                    rbac,
                    None,
                    cancel.map(FederatedCancel::query_cancel_ctx),
                )?;
                acc.add(&hot_scan, None);
                hot_rows_held = hot_res.rows.len().min(effective_k);
                if top_k_cannot_improve(&hot_res.rows, effective_k, descending, &ordered[0]) {
                    let mut cs = prune_stats;
                    cs.cold_segments_pruned_time_or_class += ordered.len();
                    hot_scan.segments_considered =
                        hot_scan.segments_considered.saturating_add(cs.cold_segments_considered);
                    hot_scan.segments_pruned_metadata = hot_scan
                        .segments_pruned_metadata
                        .saturating_add(cs.cold_segments_pruned_rbac)
                        .saturating_add(cs.cold_segments_pruned_time_or_class);
                    hot_res.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    tracing::debug!(
                        k = effective_k,
                        cold_files_skipped = ordered.len(),
                        "Cold Parquet Top-K early cutoff: hot tier already holds the Top-K"
                    );
                    return Ok((hot_res, hot_scan, cs));
                }
                if let Some(worst) = top_k_worst_time(&hot_res.rows, effective_k) {
                    // Every hot row in the final Top-K is in the hot Top-K, so a hot segment whose
                    // time bounds cannot reach the hot Top-K's worst row contributes nothing.
                    wave_hot.retain(|seg| {
                        let m = seg.meta();
                        if descending { m.max_event_time_ms >= worst } else { m.min_event_time_ms <= worst }
                    });
                }
            }

            // First wave: the shortest best-first prefix that could hold K rows if every row
            // matched (a Top-K larger than the cold data reads everything in one round). Rows the
            // hot tier already holds count toward K, so only the shortfall is sized from cold.
            let cold_rows_wanted = effective_k.saturating_sub(hot_rows_held).max(1) as u64;
            let mut take = {
                let mut rows = 0u64;
                let mut n = 0usize;
                for c in &ordered {
                    n += 1;
                    rows = rows.saturating_add(c.row_count);
                    if rows >= cold_rows_wanted {
                        break;
                    }
                }
                n.max(1)
            };
            loop {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let (mut res, mut scan, cs) = execute_federated_plan_core(
                    engine,
                    plan,
                    &wave_hot,
                    &ordered[..take],
                    cold_store,
                    cold_cache,
                    rbac,
                    duckdb_config,
                    duckdb_gate,
                    duckdb_pool,
                    result_limit,
                    cancel,
                    byte_cap_override,
                )?;
                acc.add(&scan, Some(&cs));
                let next = ordered.get(take);
                if top_k_wave_should_stop(&res, cs.truncated, effective_k, descending, next) {
                    // Each round re-reads the (now NVMe-cached) prefix: report the final round's
                    // read set, and the work (remote fetches, rows scanned, time) of all rounds.
                    let mut total = cs;
                    total.cold_remote_fetches = acc.cold_remote_fetches;
                    total.cold_cache_hits =
                        total.cold_segments_read.saturating_sub(acc.cold_remote_fetches);
                    total.cold_rows_scanned = acc.cold_rows_scanned;
                    total.cold_segments_considered = prune_stats.cold_segments_considered;
                    total.cold_segments_pruned_rbac = prune_stats.cold_segments_pruned_rbac;
                    total.cold_segments_pruned_time_or_class =
                        prune_stats.cold_segments_pruned_time_or_class + (ordered.len() - take);
                    // NEW-P1-07: If widening stopped early due to truncation BEFORE proving
                    // `top_k_cannot_improve` against `ordered[take..]`, record the highest
                    // `max_event_time_ms` among unscanned overlapping cold files so federated
                    // hot+cold top-K merge NEVER certifies an incomplete ranking as untruncated!
                    if let Some(n) = next {
                        if !top_k_cannot_improve(&res.rows, effective_k, descending, n) {
                            total.truncated = true;
                            total.unscanned_cold_max_event_time_ms = Some(
                                ordered[take..]
                                    .iter()
                                    .map(|c| c.max_event_time_ms)
                                    .max()
                                    .unwrap_or(n.max_event_time_ms),
                            );
                        }
                    }
                    scan.rows_evaluated = acc.rows_evaluated;
                    res.rows_scanned = acc.rows_evaluated;
                    res.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    if take < ordered.len() {
                        tracing::debug!(
                            k = effective_k,
                            cold_files_read = take,
                            cold_files_skipped = ordered.len() - take,
                            truncated = res.truncated,
                            "Cold Parquet Top-K early cutoff"
                        );
                    }
                    return Ok((res, scan, total));
                }
                take = (take * 2).min(ordered.len());
            }
        }
    }
    execute_federated_plan_core(
        engine,
        plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        duckdb_config,
        duckdb_gate,
        duckdb_pool,
        result_limit,
        cancel,
        byte_cap_override,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_federated_plan_core(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    duckdb_config: &DuckDbConfig,
    duckdb_gate: Option<&Arc<DuckDbConcurrencyGate>>,
    duckdb_pool: &DuckDbConnectionPool,
    result_limit: usize,
    cancel: Option<&FederatedCancel>,
    byte_cap_override: Option<usize>,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    let t0 = Instant::now();
    if let Some(c) = cancel {
        c.check()?;
    }
    reject_native_seg_in_parquet_path(cold_segments)?;
    let (surviving_cold, mut cold_stats) =
        prune_cold_segments_for_plan(cold_segments, plan, rbac);

    // Fast path: 0 surviving cold segments -> execute hot NVMe path untouched!
    if surviving_cold.is_empty() {
        if let Some(eng) = engine {
            let (res, scan_stats) = eng.execute_plan_with_cancel(
                plan,
                hot_segments,
                rbac,
                None,
                cancel.map(FederatedCancel::query_cancel_ctx),
            )?;
            return Ok((res, scan_stats, cold_stats));
        }
        return Ok((
            QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                arrow_batches: Vec::new(),
                gear: ExecutionGear::Gear2DuckDb,
                executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
                rows_scanned: 0,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                generated_sql: None,
                truncated: false,
            },
            ScanStats::default(),
            cold_stats,
        ));
    }

    let store = cold_store.ok_or_else(|| {
        anyhow!(
            "query overlaps {} cold Parquet segment(s), but no cold ObjectStore is configured",
            surviving_cold.len()
        )
    })?;

    // Split at first `| prevalence` stage so DuckDB runs everything prior and Rust applies the
    // live `ArcSwap<PrevalenceSnapshot>` tail cleanly.
    let split_prev_idx = plan
        .stages
        .iter()
        .position(|s| matches!(s, PipeStage::Prevalence { .. }));
    let duck_plan_owned: Option<OptimizedNplPlan> = split_prev_idx.map(|idx| {
        let mut p = plan.clone();
        p.stages = plan.stages[..idx].to_vec();
        p
    });
    let duck_plan: &OptimizedNplPlan = duck_plan_owned.as_ref().unwrap_or(plan);

    // Pin all surviving cold Parquet files into the bounded NVMe LRU cache; guards remain alive
    // until AFTER DuckDB finishes reading every `read_parquet(...)` branch!
    //
    // FABLE wave 2: pin BEFORE taking the DuckDB permit. A remote fetch from a slow, hung or
    // unreachable cold endpoint can take its whole timeout and retry budget; holding the shared
    // DuckDB lane meanwhile stalled every other query (hot ones and cache hits too) behind the
    // outage. Remote fetches are bounded by their own gate instead (same size as the DuckDB
    // gate, so in-memory downloads stay bounded), and a query whose objects are all cached
    // takes no fetch permit at all.
    //
    // Pins count against the NVMe cache budget (see `NvmeLruCache`), so a query whose own cold
    // objects can never fit at once fails here with a typed `ColdCachePinnedFull` instead of
    // waiting on itself for the whole pin wait timeout.
    let pin_set: Vec<CatalogSegmentRecord> = surviving_cold
        .iter()
        .filter_map(|cref| cold_ref_to_catalog_segment(cref).ok())
        .collect();
    cold_cache.check_pin_set_fits(pin_set.iter())?;
    let needs_remote_fetch = surviving_cold.iter().any(|cref| {
        cold_ref_to_catalog_segment(cref)
            .map(|seg| !cold_cache.contains(&seg.sha256, seg.format))
            .unwrap_or(true)
    });
    let cancel_flag = cancel.map(|c| c.cancel_flag().as_ref());
    let fetch_timeout = cancel
        .map(|c| c.remaining_timeout(default_duckdb_acquire_timeout()))
        .unwrap_or_else(default_duckdb_acquire_timeout);
    let fetch_permit = if needs_remote_fetch {
        Some(cold_fetch_gate().acquire_timeout_for(
            rbac.tenant_id.as_deref(),
            fetch_timeout,
            cancel_flag,
        )?)
    } else {
        None
    };
    let mut pinned_cold: Vec<(&ColdSegmentRef, PinnedSegmentFile)> =
        Vec::with_capacity(surviving_cold.len());
    for cref in &surviving_cold {
        if let Some(c) = cancel {
            c.check()?;
        }
        let pinned = ensure_cold_parquet_cached_pinned(cref, store.as_ref(), cold_cache.as_ref())?;
        cold_stats.cold_segments_read += 1;
        if pinned.cache_hit() {
            cold_stats.cold_cache_hits += 1;
        } else {
            cold_stats.cold_remote_fetches += 1;
        }
        pinned_cold.push((*cref, pinned));
    }
    drop(fetch_permit);

    if let Some(c) = cancel {
        c.check()?;
    }
    // Acquire bounded DuckDB execution permit ONCE for the entire federated execution, charging
    // `rbac.tenant_id` and honoring cancellation (Carbon #482 #5).
    let gate_timeout = cancel
        .map(|c| c.remaining_timeout(default_duckdb_acquire_timeout()))
        .unwrap_or_else(default_duckdb_acquire_timeout);
    let _permit = match duckdb_gate {
        Some(g) => Some(g.acquire_timeout_for(
            rbac.tenant_id.as_deref(),
            gate_timeout,
            cancel_flag,
        )?),
        None => None,
    };

    let allowed_cold_dirs: Vec<PathBuf> = pinned_cold
        .iter()
        .filter_map(|(_, pinned)| pinned.path().parent().map(Path::to_path_buf))
        .collect();
    let mut pooled_exec =
        duckdb_pool.acquire_federated_parquet(duckdb_config.clone(), allowed_cold_dirs)?;
    pooled_exec.executor_mut().set_result_limit(result_limit);
    pooled_exec.executor_mut().set_result_byte_cap(
        byte_cap_override.unwrap_or_else(configured_gear2_max_result_bytes),
    );
    let _ = pooled_exec.executor().take_result_bytes_capped();
    let _interrupt_guard = match cancel {
        Some(c) => Some(
            c.register_interrupt_handle(
                pooled_exec.executor().interrupt_handle(),
                pooled_exec.dirty_flag(),
            )?,
        ),
        None => None,
    };
    let exec = pooled_exec.executor();
    if let Some(eng) = engine {
        if let Err(e) = eng.sync_auxiliary_tables(exec) {
            pooled_exec.mark_dirty();
            return Err(e);
        }
    }
    let right_table_cols = engine
        .map(|eng| eng.collect_registered_right_columns_for_plan(duck_plan))
        .unwrap_or_default();

    let (mut needed_cols, post_where_arrays_set, post_where_all_text) =
        collect_federated_input_requirements(duck_plan);
    if duck_plan.has_join {
        for rcol in &right_table_cols {
            if !duck_plan.pre_join_columns.contains(rcol) {
                needed_cols.remove(rcol);
            }
        }
    }
    if !duck_plan.select_all_fields && needed_cols.is_empty() {
        needed_cols.insert("event_time_ms".to_string());
    }
    let post_where_arrays: Vec<String> = post_where_arrays_set.into_iter().collect();

    let compiled = CiCompiledFilter::compile(&duck_plan.scan_filter)?;

    // Determine whether we can run the True Columnar Cold Parquet Fast Path directly in DuckDB
    // (ZERO `_ocsf_json` decode in Rust, ZERO `serde_json::from_str`, full Parquet column pruning
    // + row-group min-max pushdown!).
    let needs_json_reconstruction = duck_plan.select_all_fields
        || duck_plan.scan_all_text
        || post_where_all_text
        || cold_filter_requires_json_fallback(&duck_plan.scan_filter, &surviving_cold)
        || needed_cols
            .iter()
            .any(|c| surviving_cold.iter().any(|cref| cold_field_requires_json_fallback(c, cref)));

    let mut scan_stats = ScanStats::default();
    let mut post_plan = duck_plan.clone();
    post_plan.scan_filter = FilterExpr::True;

    let mut res = if !needs_json_reconstruction {
        // =========================================================================
        // TRUE COLUMNAR COLD PARQUET + STREAMING HOT ARROW FEDERATION FAST PATH
        // =========================================================================
        let logical_cols: Vec<String> = needed_cols.into_iter().collect();
        let mut pq_schemas: Vec<HashMap<String, DataType>> = Vec::with_capacity(pinned_cold.len());
        for (_, pinned) in &pinned_cold {
            pq_schemas.push(describe_parquet_columns(exec.connection(), pinned.path())?);
        }

        // Unify column specs across surviving hot segments AND all pinned cold Parquet files.
        let mut hot_specs = if hot_segments.is_empty() {
            logical_cols
                .iter()
                .map(|c| HotColSpec {
                    name: c.clone(),
                    dtype: if is_non_null_system_int_col(c) {
                        DataType::Int64
                    } else {
                        DataType::Utf8
                    },
                    nullable: false,
                    is_array_leaf: false,
                })
                .collect::<Vec<_>>()
        } else {
            infer_hot_col_specs_for_federated(&logical_cols, duck_plan, &compiled, hot_segments, rbac)
        };

        // Reconcile cold Parquet promoted column types with hot specs so `UNION ALL` preserves
        // exact numeric types whenever hot and cold agree (or promotes cleanly on mixed schemas).
        let mut unified_specs: Vec<HotColSpec> = Vec::with_capacity(hot_specs.len());
        for mut spec in hot_specs.drain(..) {
            if is_non_null_system_int_col(&spec.name) {
                spec.dtype = DataType::Int64;
                spec.nullable = false;
                unified_specs.push(spec);
                continue;
            }
            if spec.is_array_leaf {
                spec.dtype = DataType::Utf8;
                spec.nullable = false;
                unified_specs.push(spec);
                continue;
            }

            let mut cold_dt_opt: Option<DataType> = None;
            for ((cref, _), pq_cols) in pinned_cold.iter().zip(&pq_schemas) {
                let cands = resolve_cold_parquet_column_candidates(&spec.name, cref, pq_cols);
                if cands.len() == 1 {
                    let dt = &cands[0].1;
                    cold_dt_opt = Some(match cold_dt_opt {
                        None => dt.clone(),
                        Some(prev) => unify_federated_dtype(&prev, dt),
                    });
                } else if cands.len() > 1 {
                    cold_dt_opt = Some(DataType::Utf8);
                }
            }

            if let Some(cold_dt) = cold_dt_opt {
                if hot_segments.is_empty() {
                    spec.dtype = cold_dt.clone();
                    spec.nullable = !matches!(cold_dt, DataType::Utf8);
                } else {
                    let merged = unify_federated_dtype(&spec.dtype, &cold_dt);
                    spec.nullable = spec.nullable || !matches!(merged, DataType::Utf8);
                    spec.dtype = merged;
                }
            }
            unified_specs.push(spec);
        }

        // Spawn off-`QUERY_CPU_POOL` streaming hot Arrow producer (ZERO 1M pre-aggregation cap!).
        let mut hot_stream = spawn_hot_arrow_stream_with_cancel(
            duck_plan,
            &compiled,
            hot_segments,
            None,
            rbac,
            unified_specs.clone(),
            post_where_arrays.clone(),
            false,
            &mut scan_stats,
            None,
            cancel.map(FederatedCancel::query_cancel_ctx),
        )?;
        let unified_schema = Arc::clone(&hot_stream.schema);
        let array_leaf_cols = hot_stream.array_leaf_cols.clone();

        let mut union_branches: Vec<String> = Vec::with_capacity(pinned_cold.len() + 1);
        let _hot_reg_guard = if hot_stream.has_tasks {
            let (dummy_tx, dummy_rx) = std::sync::mpsc::sync_channel(1);
            drop(dummy_tx);
            let real_rx = std::mem::replace(&mut hot_stream.rx, dummy_rx);
            let reg = StreamRegistrationGuard::register_with_cancel(
                Arc::clone(&unified_schema),
                real_rx,
                cancel.map(|c| Arc::clone(c.cancel_flag())),
            );
            let (tok_hi, tok_lo) = reg.split_u64();
            union_branches.push(format!(
                "SELECT * FROM {STREAM_ARROW_VTAB_NAME}(CAST({tok_hi} AS UBIGINT), CAST({tok_lo} AS UBIGINT))"
            ));
            Some(reg)
        } else {
            None
        };

        let base_rbac_time_preds = build_cold_rbac_time_preds(duck_plan.time_range_hint, rbac);
        for ((cref, pinned), pq_cols) in pinned_cold.iter().zip(&pq_schemas) {
            cold_stats.cold_rows_scanned = cold_stats
                .cold_rows_scanned
                .saturating_add(cref.row_count as usize);

            let mut select_items: Vec<String> =
                Vec::with_capacity(unified_specs.len() + post_where_arrays.len());
            for spec in &unified_specs {
                let expr = cold_parquet_select_expr(
                    &spec.name,
                    &spec.dtype,
                    spec.nullable,
                    cref,
                    pq_cols,
                );
                select_items.push(format!("{expr} AS {}", quote_ident(&spec.name)));
            }
            for arr in &post_where_arrays {
                let helper = array_json_col_name(arr);
                let arr_expr = if pq_cols.contains_key("_ocsf_json") {
                    let jpath = build_json_path(arr);
                    format!(
                        "COALESCE(CASE WHEN json_type(json_extract(\"_ocsf_json\", {jpath})) = 'ARRAY' \
                         THEN CAST(json_extract(\"_ocsf_json\", {jpath}) AS VARCHAR) ELSE '[]' END, '[]')"
                    )
                } else {
                    "'[]'".to_string()
                };
                select_items.push(format!("{arr_expr} AS {}", quote_ident(&helper)));
            }

            let mut where_preds = base_rbac_time_preds.clone();
            let scan_pred =
                compile_cold_parquet_filter_sql(&duck_plan.scan_filter, cref, pq_cols, false)?;
            if scan_pred != "TRUE" {
                where_preds.push(scan_pred);
            }
            let where_sql = if where_preds.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", where_preds.join(" AND "))
            };
            union_branches.push(format!(
                "SELECT {} FROM read_parquet({}){where_sql}",
                select_items.join(", "),
                sql_string_lit(&pinned.path().to_string_lossy()),
            ));
        }

        let base_rel = format!("({})", union_branches.join(" UNION ALL "));
        let exec_res = exec.execute_plan_over_custom_relation(
            &base_rel,
            &post_plan,
            &unified_schema,
            &array_leaf_cols,
            scan_stats.rows_evaluated.saturating_add(cold_stats.cold_rows_scanned),
            t0,
        );
        drop(_hot_reg_guard);
        let stream_res = hot_stream.finish_and_collect_stats(&mut scan_stats);
        drop(pinned_cold);
        match (exec_res, stream_res) {
            (Ok(r), Ok(())) => r,
            (Err(e), _) | (Ok(_), Err(e)) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        }
    } else {
        // =========================================================================
        // FULL RAW JSON RECONSTRUCTION PATH (`SELECT *`, `Keyword`, ISO-3166 virtuals)
        // Streams cold Parquet rows via `stream_cold_parquet_records` (ZERO intermediate
        // `Vec<ColdParquetRow>`), enforces explicit row + byte ceilings (`A2.6`), and streams
        // matching rows in bounded `8,192`-row Arrow chunks directly into DuckDB without
        // double-cloning strings in RAM!
        // =========================================================================
        let cold_row_cap = configured_cold_parquet_max_rows();
        let cold_byte_cap = configured_cold_parquet_max_bytes();
        let mut cold_rows: Vec<BTreeMap<String, Value>> = Vec::new();
        let mut cold_rows_bytes: usize = 0;
        let mut cold_cols_set: BTreeSet<String> = BTreeSet::new();
        let mut cold_truncated = false;
        let mut cancelled_in_stream = false;

        for (cref, pinned) in &pinned_cold {
            if cold_truncated {
                break;
            }
            if let Some(c) = cancel {
                c.check()?;
            }
            let remaining_rows = cold_row_cap.saturating_sub(cold_rows.len());
            if remaining_rows == 0 {
                cold_truncated = true;
                break;
            }
            // P2-10: Reuse the already-checked-out `exec` connection (bounded by `duckdb_config.memory_limit`)
            // instead of opening an extra concurrent DuckDB executor from `cold_parquet_duckdb_pool()`.
            let stream_stats = stream_cold_parquet_records_on_conn(
                exec.connection(),
                pinned.path(),
                duck_plan.time_range_hint,
                rbac,
                Some(cold_row_cap),
                Some(cold_byte_cap),
                |crow| {
                    if cold_stats.cold_rows_scanned & 1023 == 0
                        && cancel.is_some_and(FederatedCancel::is_aborted)
                    {
                        cancelled_in_stream = true;
                        return Ok(false);
                    }
                    cold_stats.cold_rows_scanned =
                        cold_stats.cold_rows_scanned.saturating_add(1);
                    let payload: Value = serde_json::from_str(&crow.ocsf_json)
                        .unwrap_or_else(|_| Value::Object(Default::default()));
                    let eval_doc = build_cold_eval_doc(&crow, &payload);
                    // Pass full OCSF version/class/source_type compat + multi-element JSON array
                    // traversal (`file.hashes.value`, `observables.value`, `enrichments.value`) into
                    // cold-tier filter evaluation!
                    if !eval_cold_filter_node_json(
                        &compiled.root,
                        &eval_doc,
                        crow.ocsf_version,
                        crow.class_uid,
                        Some(&crow.source_type),
                    ) {
                        return Ok(true);
                    }
                    if cold_rows.len() >= cold_row_cap {
                        cold_truncated = true;
                        return Ok(false);
                    }

                    let mut out_row: BTreeMap<String, Value> = BTreeMap::new();
                    if duck_plan.select_all_fields {
                        let mut raw_flat: BTreeMap<String, Value> = BTreeMap::new();
                        flatten_json_scalars("", &payload, &mut raw_flat);
                        if CompatAdapter::is_v2(crow.ocsf_version) {
                            for (k, v) in raw_flat {
                                let canonical = CompatAdapter::canonical_column_name(&k);
                                if canonical.as_ref() == k.as_str() {
                                    out_row.insert(k, v);
                                } else {
                                    out_row.entry(canonical.into_owned()).or_insert(v);
                                }
                            }
                        } else {
                            out_row = raw_flat;
                        }
                        out_row.insert("_id".to_string(), Value::String(crow.id));
                        out_row.insert("event_time_ms".to_string(), json!(crow.event_time_ms));
                        out_row.insert("ingest_time_ms".to_string(), json!(crow.ingest_time_ms));
                        out_row.insert("class_uid".to_string(), json!(crow.class_uid));
                        out_row.insert("source_type".to_string(), Value::String(crow.source_type));
                        out_row.insert("source_type_id".to_string(), json!(crow.source_type_id));
                        out_row.insert(
                            "ocsf_version".to_string(),
                            Value::String(crow.ocsf_version.as_str().to_string()),
                        );
                        for k in out_row.keys() {
                            cold_cols_set.insert(k.clone());
                        }
                    } else {
                        for col in &needed_cols {
                            let val = extract_cold_row_field(&crow, &eval_doc, col);
                            out_row.insert(col.clone(), val);
                        }
                    }

                    for arr in &post_where_arrays {
                        let helper = array_json_col_name(arr);
                        let encoded = match json_get_path(&payload, arr) {
                            Some(Value::Array(items)) => {
                                serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
                            }
                            _ => "[]".to_string(),
                        };
                        out_row.insert(helper, Value::String(encoded));
                    }
                    if post_where_all_text {
                        let mut leaves = Vec::new();
                        collect_json_leaf_strings(&payload, &mut leaves);
                        out_row.insert(
                            ALL_TEXT_LEAVES_COL.to_string(),
                            Value::String(
                                serde_json::to_string(&leaves).unwrap_or_else(|_| "[]".into()),
                            ),
                        );
                    }
                    let row_est = estimate_row_map_bytes(&out_row);
                    if !cold_rows.is_empty()
                        && cold_rows_bytes.saturating_add(row_est) > cold_byte_cap
                    {
                        cold_truncated = true;
                        return Ok(false);
                    }
                    cold_rows_bytes = cold_rows_bytes.saturating_add(row_est);
                    cold_stats.cold_rows_matched += 1;
                    cold_rows.push(out_row);
                    let _ = cref;
                    Ok(true)
                },
            )?;
            if cancelled_in_stream {
                if let Some(c) = cancel {
                    c.check()?;
                }
                bail!("query cancelled");
            }
            if stream_stats.truncated {
                cold_truncated = true;
            }
        }
        drop(pinned_cold);
        if cold_truncated {
            cold_stats.truncated = true;
        }

        let mut logical_cols_set: BTreeSet<String> = needed_cols;
        logical_cols_set.extend(cold_cols_set);
        if duck_plan.select_all_fields {
            let exclude = if duck_plan.has_join {
                Some(&right_table_cols)
            } else {
                None
            };
            let hot_all = discover_hot_select_all_cols(
                &logical_cols_set,
                duck_plan,
                &compiled,
                hot_segments,
                rbac,
                exclude,
            );
            logical_cols_set.extend(hot_all);
            // R2 A-5: a cross-tenant select-all unions every tenant's columns (1,023 seen),
            // which ran DuckDB out of memory at 50k rows. Refuse it loudly rather than OOM or
            // silently drop fields.
            check_cross_tenant_select_all_width(
                true,
                rbac.tenant_id.is_none(),
                logical_cols_set.len(),
            )
            .map_err(|e| anyhow!(e))?;
        }
        if logical_cols_set.is_empty() {
            logical_cols_set.insert("event_time_ms".to_string());
        }
        // f032: payload keys differing only by case (`foo`/`Foo`) would be duplicate DuckDB
        // columns and fail the whole select-all query; keep one canonical spelling per key.
        let logical_cols: Vec<String> = dedupe_cols_case_insensitive(logical_cols_set);

        let mut cold_all_cols = logical_cols.clone();
        for arr in &post_where_arrays {
            cold_all_cols.push(array_json_col_name(arr));
        }
        if post_where_all_text {
            cold_all_cols.push(ALL_TEXT_LEAVES_COL.to_string());
        }
        let has_cold_rows = !cold_rows.is_empty();
        // Stream owned `cold_rows` into DuckDB in bounded `COLD_PARQUET_CHUNK_ROWS` chunks and
        // drop `cold_rows` immediately BEFORE spawning the hot stream (no whole-dataset clone!).
        let (_cold_schema, cold_types) = match stream_owned_rows_into_duckdb_table(
            exec,
            "_cold_json_rows",
            cold_rows,
            &cold_all_cols,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        };

        let hot_specs = if hot_segments.is_empty() {
            logical_cols
                .iter()
                .map(|c| {
                    let dt = cold_types.get(c).cloned().unwrap_or(DataType::Utf8);
                    HotColSpec {
                        name: c.clone(),
                        nullable: !is_non_null_system_int_col(c) && !matches!(dt, DataType::Utf8),
                        dtype: dt,
                        is_array_leaf: false,
                    }
                })
                .collect::<Vec<_>>()
        } else {
            let mut specs = infer_hot_col_specs_for_federated(
                &logical_cols,
                duck_plan,
                &compiled,
                hot_segments,
                rbac,
            );
            if has_cold_rows {
                for spec in &mut specs {
                    if let Some(cdt) = cold_types.get(&spec.name) {
                        if !is_non_null_system_int_col(&spec.name) && !spec.is_array_leaf {
                            let merged = unify_federated_dtype(&spec.dtype, cdt);
                            spec.nullable = spec.nullable || !matches!(merged, DataType::Utf8);
                            spec.dtype = merged;
                        }
                    }
                }
            }
            specs
        };

        let mut hot_stream = spawn_hot_arrow_stream_with_cancel(
            duck_plan,
            &compiled,
            hot_segments,
            None,
            rbac,
            hot_specs.clone(),
            post_where_arrays.clone(),
            post_where_all_text,
            &mut scan_stats,
            None,
            cancel.map(FederatedCancel::query_cancel_ctx),
        )?;
        let unified_schema = Arc::clone(&hot_stream.schema);
        let array_leaf_cols = hot_stream.array_leaf_cols.clone();

        let mut cold_select_items: Vec<String> = Vec::with_capacity(unified_schema.fields().len());
        for f in unified_schema.fields() {
            let src_dt = cold_types.get(f.name()).unwrap_or(&DataType::Utf8);
            cold_select_items.push(cast_relation_col_to_target(
                f.name(),
                src_dt,
                f.data_type(),
                f.is_nullable(),
            ));
        }
        let cold_select_sql = format!(
            "SELECT {} FROM \"_cold_json_rows\"",
            cold_select_items.join(", ")
        );

        let mut union_branches = Vec::with_capacity(2);
        let _hot_reg_guard = if hot_stream.has_tasks {
            let (dummy_tx, dummy_rx) = std::sync::mpsc::sync_channel(1);
            drop(dummy_tx);
            let real_rx = std::mem::replace(&mut hot_stream.rx, dummy_rx);
            let reg = StreamRegistrationGuard::register_with_cancel(
                Arc::clone(&unified_schema),
                real_rx,
                cancel.map(|c| Arc::clone(c.cancel_flag())),
            );
            let (tok_hi, tok_lo) = reg.split_u64();
            union_branches.push(format!(
                "SELECT * FROM {STREAM_ARROW_VTAB_NAME}(CAST({tok_hi} AS UBIGINT), CAST({tok_lo} AS UBIGINT))"
            ));
            Some(reg)
        } else {
            None
        };
        union_branches.push(cold_select_sql);

        let base_rel = format!("({})", union_branches.join(" UNION ALL "));
        let exec_res = exec.execute_plan_over_custom_relation(
            &base_rel,
            &post_plan,
            &unified_schema,
            &array_leaf_cols,
            scan_stats
                .rows_evaluated
                .saturating_add(cold_stats.cold_rows_scanned),
            t0,
        );
        drop(_hot_reg_guard);
        let stream_res = hot_stream.finish_and_collect_stats(&mut scan_stats);
        let _ = exec.drop_table_if_exists("_cold_json_rows");
        match (exec_res, stream_res) {
            (Ok(r), Ok(())) => r,
            (Err(e), _) | (Ok(_), Err(e)) => {
                pooled_exec.mark_dirty();
                return Err(e);
            }
        }
    };

    if let Some(prev_idx) = split_prev_idx {
        let tenant = rbac.tenant_id.as_deref().unwrap_or("default");
        let prev_snap = engine.and_then(QueryEngine::prevalence_snapshot);
        apply_post_duckdb_prevalence_tail_pub(
            &mut res,
            &plan.stages[prev_idx..],
            tenant,
            prev_snap.as_deref(),
            result_limit,
        )?;
    }

    scan_stats.segments_considered = scan_stats
        .segments_considered
        .saturating_add(cold_stats.cold_segments_considered);
    scan_stats.segments_pruned_metadata = scan_stats
        .segments_pruned_metadata
        .saturating_add(cold_stats.cold_segments_pruned_rbac)
        .saturating_add(cold_stats.cold_segments_pruned_time_or_class);
    scan_stats.rows_evaluated = scan_stats
        .rows_evaluated
        .saturating_add(cold_stats.cold_rows_scanned);
    scan_stats.rows_matched = scan_stats
        .rows_matched
        .saturating_add(cold_stats.cold_rows_matched);

    if cold_stats.truncated {
        res.truncated = true;
    }
    res.rows_scanned = scan_stats.rows_evaluated;
    res.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    // Disarm interrupt hook BEFORE dropping `pooled_exec`, and drop bloated executors after
    // large federated scans (>= 500k rows) so DuckDB C++ arenas are freed & trimmed (Carbon #480 #2).
    drop(_interrupt_guard);
    if scan_stats.rows_evaluated >= DUCKDB_DROP_AFTER_SCAN_ROWS {
        pooled_exec.mark_dirty();
    }
    Ok((res, scan_stats, cold_stats))
}

/// Parse, optimize, and transparently execute an nPL query across BOTH hot NVMe segments and
/// cold Parquet objects backed by an explicit bounded [`NvmeLruCache`] with RAII pin guards.
pub fn execute_federated_npl_with_cache(
    engine: &QueryEngine,
    npl_query: &str,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    let plan = parse_and_optimize(npl_query)?;
    execute_federated_plan_with_cache(
        engine,
        &plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        &DuckDbConfig::default(),
    )
}

/// Parse, optimize, and transparently execute an nPL query across BOTH hot NVMe segments and
/// cold Parquet objects.
pub fn execute_federated_npl(
    engine: &QueryEngine,
    npl_query: &str,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache_dir: &Path,
    rbac: &RbacScope,
) -> Result<(QueryResult, ScanStats, ColdQueryStats)> {
    let plan = parse_and_optimize(npl_query)?;
    execute_federated_plan(
        engine,
        &plan,
        hot_segments,
        cold_segments,
        cold_store,
        cold_cache_dir,
        rbac,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn r3_8_duckdb_honors_inline_case_sensitive_flag_and_semantic_eq() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let one = |sql: &str| -> bool {
            let b = exec.query_arrow_batches_limited(sql, 1).unwrap();
            arrow_cell_to_json(b[0].column(0).as_ref(), 0) == Value::Bool(true)
        };
        assert!(one("SELECT regexp_matches('PowerShell.exe', 'powershell', 'i')"));
        assert!(!one("SELECT regexp_matches('powershell.exe', '(?-i)PowerShell', 'i')"));
        let eq = |lhs: &str, lit: &str| one(&format!("SELECT {}", duckdb_semantic_eq_sql(lhs, lit)));
        assert!(eq("'5.0'", "5") && eq("'007'", "7") && eq("'Alice'", "alice"));
        assert!(!eq("'abc'", "5") && !eq("''", "0"));
        assert!(eq("'9007199254740993'", "9007199254740993") && !eq("'9007199254740992'", "9007199254740993"));
    }

    #[test]
    fn r2_a4_result_byte_budget_stops_and_flags_truncation() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let sql = "SELECT i, repeat('x', 200) AS pad FROM range(200000) t(i)";
        exec.set_result_byte_cap(0);
        let all: usize = exec
            .query_arrow_batches_limited(sql, 1_000_000)
            .unwrap()
            .iter()
            .map(|b| b.num_rows())
            .sum();
        assert_eq!(all, 200_000);
        assert!(!exec.take_result_bytes_capped());
        exec.set_result_byte_cap(1024 * 1024);
        let capped: usize = exec
            .query_arrow_batches_limited(sql, 1_000_000)
            .unwrap()
            .iter()
            .map(|b| b.num_rows())
            .sum();
        assert!(capped < all && capped > 0, "capped={capped}");
        assert!(exec.take_result_bytes_capped(), "the byte stop must be reported");
        assert!(!exec.take_result_bytes_capped(), "the flag is read once");
    }

    use super::*;
    use crate::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
    use crate::query::npl::parse_and_optimize;
    use crate::storage::{hex_encode, sha256};
    use tempfile::tempdir;

    #[test]
    fn test_duckdb_arrow_stats_timechart_and_spill_config() {
        let tmp = tempdir().unwrap();
        let exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "128MB".into(),
            temp_directory: Some(tmp.path().to_path_buf()),
            threads: 2,
            preserve_insertion_order: false,
            ..DuckDbConfig::default()
        })
        .unwrap();

        // Stream 10k high-NDV rows in 5 zero-copy Arrow batches
        let mut batches = Vec::new();
        for b in 0..5 {
            let mut ips = Vec::with_capacity(2000);
            let mut hosts = Vec::with_capacity(2000);
            let mut times = Vec::with_capacity(2000);
            for i in 0..2000 {
                let row_id = b * 2000 + i;
                let bucket = row_id % 200;
                ips.push(format!("10.0.{}.{}", bucket / 20, bucket));
                hosts.push(format!("host-{}", row_id % 50));
                times.push(1_700_000_000_000i64 + (row_id as i64 % 3) * 3_600_000);
            }
            batches.push(
                build_arrow_batch(vec![
                    ("dst_endpoint.ip".into(), ColumnBuffer::Utf8(ips)),
                    ("device.hostname".into(), ColumnBuffer::Utf8(hosts)),
                    ("event_time_ms".into(), ColumnBuffer::Int64(times)),
                ])
                .unwrap(),
            );
        }
        let schema = batches[0].schema();

        let plan = parse_and_optimize(
            r#"* | stats count, dc(device.hostname) as hosts by dst_endpoint.ip | sort -count | head 5"#,
        )
        .unwrap();
        let res = exec
            .execute_plan_over_batches(&plan, &schema, batches.clone(), 10_000)
            .unwrap();
        assert_eq!(res.rows.len(), 5);
        assert_eq!(res.rows[0]["count"], json!(50));

        // Timechart test
        let tc_plan = parse_and_optimize(r#"* | timechart span=1h count"#).unwrap();
        let tc_res = exec
            .execute_plan_over_batches(&tc_plan, &schema, batches, 10_000)
            .unwrap();
        assert_eq!(tc_res.rows.len(), 3);
        let total: i64 = tc_res.rows.iter().map(|r| r["count"].as_i64().unwrap()).sum();
        assert_eq!(total, 10_000);
    }

    #[test]
    fn test_duckdb_asof_join_resolve_identity() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();

        let leases = vec![
            IdentityLease {
                ip: "10.0.1.5".into(),
                host_name: "laptop-alice".into(),
                user_name: "alice".into(),
                lease_start_ms: 1_000,
            },
            IdentityLease {
                ip: "10.0.1.5".into(),
                host_name: "laptop-bob".into(),
                user_name: "bob".into(),
                lease_start_ms: 5_000,
            },
            IdentityLease {
                ip: "10.0.1.9".into(),
                host_name: "srv-db01".into(),
                user_name: "postgres".into(),
                lease_start_ms: 2_000,
            },
        ];
        exec.register_identity_leases("identity", &leases).unwrap();

        let events = build_arrow_batch(vec![
            (
                "src_endpoint.ip".into(),
                ColumnBuffer::Utf8(vec![
                    "10.0.1.5".into(),
                    "10.0.1.5".into(),
                    "10.0.1.5".into(),
                    "10.0.1.9".into(),
                ]),
            ),
            (
                "event_time_ms".into(),
                ColumnBuffer::Int64(vec![1_500, 6_000, 500, 3_000]),
            ),
        ])
        .unwrap();
        let schema = events.schema();

        let plan = parse_and_optimize(
            r#"* | asof_join identity on src_endpoint.ip = ip, event_time_ms >= lease_start_ms | sort event_time_ms"#,
        )
        .unwrap();
        let res = exec
            .execute_plan_over_batches(&plan, &schema, [events], 4)
            .unwrap();
        assert_eq!(res.rows.len(), 4);
        // t=500 -> before any lease -> ""
        assert_eq!(res.rows[0]["host_name"], json!(""));
        // t=1500 -> alice
        assert_eq!(res.rows[1]["host_name"], json!("laptop-alice"));
        // t=3000 (10.0.1.9) -> srv-db01
        assert_eq!(res.rows[2]["host_name"], json!("srv-db01"));
        // t=6000 -> bob (lease switched at 5000!)
        assert_eq!(res.rows[3]["host_name"], json!("laptop-bob"));
    }

    #[test]
    fn test_zero_semantic_drift_rust_vs_duckdb_tricky_predicates() {
        let docs = vec![
            json!({
                "process": { "name": "powershell.exe", "cmd_line": "powershell -ExecutionPolicy Bypass -enc AAAA" },
                "actor": { "user": { "name": "alice" } },
                "message": "ÉCOLE_TEST",
                "big_id": 9_007_199_254_740_993i64,
                "traffic": { "bytes_out": 2048 },
                "enrichments": [
                    { "name": "geo", "value": "RU" },
                    { "name": "ioc", "provider": "misp", "value": "cobalt" }
                ]
            }),
            json!({
                "process": { "name": "cmd.exe" },
                "device": { "hostname": null },
                "big_id": 9_007_199_254_740_992i64,
                "enrichments": [
                    { "name": "geo", "value": "US" }
                ]
            }),
            json!({
                "process": { "name": "", "cmd_line": "whoami /all" },
                "actor": { "user": { "name": "SYSTEM" } },
                "traffic": { "bytes_out": 50 },
                "enrichments": []
            }),
            json!({
                "class_uid": 1007
            }),
        ];

        let predicates = vec![
            FilterExpr::Compare { field: "actor.user.name".into(), op: CmpOp::Neq, value: "SYSTEM".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "actor.user.name".into(), op: CmpOp::Eq, value: "SYSTEM".into() })),
            FilterExpr::Compare { field: "device.hostname".into(), op: CmpOp::Eq, value: "".into() },
            FilterExpr::Compare { field: "process.name".into(), op: CmpOp::Neq, value: "".into() },
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::RegexIgnoreCase, value: r"executionpolicy\s+bypass".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::ContainsIgnoreCase, value: "bypass".into() })),
            FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Gt, value: "100".into() },
            FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Lt, value: "100".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Lt, value: "100".into() })),
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![
                    ("name".into(), CmpOp::Eq, "geo".into()),
                    ("provider".into(), CmpOp::Eq, "misp".into()),
                ],
            },
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![
                    ("name".into(), CmpOp::Eq, "ioc".into()),
                    ("provider".into(), CmpOp::Eq, "misp".into()),
                ],
            },
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![
                    ("name".into(), CmpOp::Eq, "geo".into()),
                    ("provider".into(), CmpOp::Eq, "".into()),
                ],
            },
            FilterExpr::Not(Box::new(FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![
                    ("name".into(), CmpOp::Eq, "ioc".into()),
                    ("provider".into(), CmpOp::Eq, "misp".into()),
                ],
            })),
            FilterExpr::Keyword("cobalt".into()),
            FilterExpr::Keyword("école".into()),
            FilterExpr::Compare { field: "message".into(), op: CmpOp::ContainsIgnoreCase, value: "école".into() },
            FilterExpr::Compare { field: "big_id".into(), op: CmpOp::Gt, value: "9007199254740992".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "big_id".into(), op: CmpOp::Gt, value: "9007199254740992".into() })),
            FilterExpr::Not(Box::new(FilterExpr::Keyword("whoami".into()))),
            FilterExpr::Compare { field: "enrichments[].provider".into(), op: CmpOp::Neq, value: "misp".into() },
        ];

        for (i, pred) in predicates.iter().enumerate() {
            let compiled = CiCompiledFilter::compile(pred).unwrap();
            let rust_hits: Vec<u32> = docs
                .iter()
                .enumerate()
                .filter_map(|(idx, d)| compiled.eval_json(d).then_some(idx as u32))
                .collect();
            let duck_hits = eval_filter_in_duckdb(pred, &docs).unwrap();
            assert_eq!(
                rust_hits, duck_hits,
                "predicate #{i} drifted between Rust and DuckDB: {pred:?}"
            );
        }
    }

    #[test]
    fn test_200_tricky_predicates_three_way_zero_drift() {
        use crate::query::filter_eval::InMemoryStripeView;

        let docs = vec![
            json!({
                "process": { "name": "powershell.exe", "cmd_line": "powershell -ExecutionPolicy Bypass -enc SQBFAFgA" },
                "actor": { "user": { "name": "alice" } },
                "device": { "hostname": "WKSTN-01" },
                "dst_endpoint": { "ip": "198.51.100.77" },
                "traffic": { "bytes_out": 4096 },
                "status_id": 1,
                "enrichments": [
                    { "name": "geo", "value": "RU" },
                    { "name": "ioc", "provider": "misp", "value": "cobalt" }
                ]
            }),
            json!({
                "process": { "name": "cmd.exe", "cmd_line": "cmd /c whoami" },
                "actor": { "user": { "name": "SYSTEM" } },
                "device": { "hostname": null },
                "dst_endpoint": { "ip": "10.0.0.5" },
                "traffic": { "bytes_out": 0 },
                "status_id": 2,
                "enrichments": [
                    { "name": "geo", "value": "US" }
                ]
            }),
            json!({
                "process": { "name": "", "cmd_line": "" },
                "actor": { "user": { "name": "" } },
                "device": { "hostname": "SRV-02" },
                "traffic": { "bytes_out": 100 },
                "enrichments": []
            }),
            json!({
                "class_uid": 1007,
                "dst_endpoint": { "ip": "10.0.0.5" },
                "enrichments": [
                    { "name": "ioc", "provider": "vt", "value": "benign" },
                    { "name": "geo", "provider": "maxmind", "value": "DE" }
                ]
            }),
            json!({
                "process": { "name": "pwsh", "cmd_line": "pwsh -NoP -W Hidden" },
                "actor": { "user": { "name": "bob" } },
                "traffic": { "bytes_out": 99999 },
                "status_id": 2
            }),
        ];

        // Build matching InMemoryStripeView (Gear-1 representation)
        let mut stripe = InMemoryStripeView::default();
        let scalar_names = [
            "process.name",
            "process.cmd_line",
            "actor.user.name",
            "device.hostname",
            "dst_endpoint.ip",
            "traffic.bytes_out",
            "status_id",
            "missing.field",
        ];
        for f in scalar_names {
            let col: Vec<String> = docs
                .iter()
                .map(|d| {
                    json_get_path(d, f)
                        .map(json_value_to_canonical_string)
                        .unwrap_or_default()
                })
                .collect();
            stripe.scalars.insert(f.to_string(), col);
        }
        let mut arr_rows = Vec::new();
        for d in &docs {
            let mut elems_out = Vec::new();
            if let Some(Value::Array(arr)) = json_get_path(d, "enrichments") {
                for e in arr {
                    let mut m = BTreeMap::new();
                    if let Some(obj) = e.as_object() {
                        for (k, v) in obj {
                            m.insert(k.clone(), json_value_to_canonical_string(v));
                        }
                    }
                    elems_out.push(m);
                }
            }
            arr_rows.push(elems_out);
        }
        stripe.arrays.insert("enrichments".to_string(), arr_rows);
        for d in &docs {
            let mut leaves = Vec::new();
            collect_json_leaf_strings(d, &mut leaves);
            stripe.all_text_rows.push(leaves);
        }

        // Generate 200 diverse tricky predicates (NOT, !=, missing, empty, regex, numeric, ArrayElemMatch, compound)
        let mut preds: Vec<FilterExpr> = Vec::with_capacity(200);
        let fields = [
            "process.name",
            "process.cmd_line",
            "actor.user.name",
            "device.hostname",
            "dst_endpoint.ip",
            "missing.field",
        ];
        let vals = ["", "SYSTEM", "alice", "powershell.exe", "10.0.0.5", "nonexistent"];
        for f in fields {
            for v in vals {
                preds.push(FilterExpr::Compare { field: f.into(), op: CmpOp::Eq, value: v.into() });
                preds.push(FilterExpr::Compare { field: f.into(), op: CmpOp::Neq, value: v.into() });
                preds.push(FilterExpr::Not(Box::new(FilterExpr::Compare {
                    field: f.into(),
                    op: CmpOp::Eq,
                    value: v.into(),
                })));
                preds.push(FilterExpr::Not(Box::new(FilterExpr::Compare {
                    field: f.into(),
                    op: CmpOp::Neq,
                    value: v.into(),
                })));
            }
        }
        // Numeric bounds on present & missing fields
        for op in [CmpOp::Gt, CmpOp::Gte, CmpOp::Lt, CmpOp::Lte] {
            for thresh in ["0", "100", "4096", "99999"] {
                let c = FilterExpr::Compare {
                    field: "traffic.bytes_out".into(),
                    op: op.clone(),
                    value: thresh.into(),
                };
                preds.push(c.clone());
                preds.push(FilterExpr::Not(Box::new(c)));
            }
        }
        // Substring, Regex, ArrayElemMatch, Keyword, and compound boolean trees
        let extra = vec![
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::Contains, value: "Bypass".into() },
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::Contains, value: "bypass".into() },
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::ContainsIgnoreCase, value: "bypass".into() },
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::Regex, value: r"-(NoP|enc)".into() },
            FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::RegexIgnoreCase, value: r"executionpolicy\s+bypass".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "process.cmd_line".into(), op: CmpOp::RegexIgnoreCase, value: r"whoami|hidden".into() })),
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("name".into(), CmpOp::Eq, "geo".into()), ("provider".into(), CmpOp::Eq, "misp".into())],
            },
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("name".into(), CmpOp::Eq, "ioc".into()), ("provider".into(), CmpOp::Eq, "misp".into())],
            },
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("name".into(), CmpOp::Eq, "geo".into()), ("provider".into(), CmpOp::Eq, "".into())],
            },
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("name".into(), CmpOp::Eq, "geo".into()), ("provider".into(), CmpOp::Neq, "misp".into())],
            },
            FilterExpr::Not(Box::new(FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("name".into(), CmpOp::Eq, "ioc".into()), ("provider".into(), CmpOp::Neq, "".into())],
            })),
            FilterExpr::Compare { field: "enrichments[].provider".into(), op: CmpOp::Eq, value: "".into() },
            FilterExpr::Compare { field: "enrichments[].provider".into(), op: CmpOp::Neq, value: "misp".into() },
            FilterExpr::Keyword("cobalt".into()),
            FilterExpr::Keyword("WKSTN".into()),
            FilterExpr::Not(Box::new(FilterExpr::Keyword("whoami".into()))),
            FilterExpr::And(vec![
                FilterExpr::Compare { field: "actor.user.name".into(), op: CmpOp::Neq, value: "SYSTEM".into() },
                FilterExpr::Or(vec![
                    FilterExpr::Compare { field: "device.hostname".into(), op: CmpOp::Eq, value: "".into() },
                    FilterExpr::Compare { field: "traffic.bytes_out".into(), op: CmpOp::Gt, value: "1000".into() },
                ]),
            ]),
            FilterExpr::Not(Box::new(FilterExpr::Or(vec![
                FilterExpr::Compare { field: "status_id".into(), op: CmpOp::Eq, value: "2".into() },
                FilterExpr::Compare { field: "missing.field".into(), op: CmpOp::Neq, value: "".into() },
            ]))),
            FilterExpr::Compare { field: "device.hostname".into(), op: CmpOp::Regex, value: r"^(WKSTN|SRV)-\d+$".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "device.hostname".into(), op: CmpOp::Regex, value: r"^WKSTN".into() })),
            FilterExpr::Compare { field: "missing.field".into(), op: CmpOp::Gt, value: "0".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "missing.field".into(), op: CmpOp::Lt, value: "0".into() })),
            FilterExpr::ArrayElemMatch {
                array_path: "enrichments".into(),
                predicates: vec![("value".into(), CmpOp::RegexIgnoreCase, r"^(ru|de|cobalt)$".into())],
            },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "enrichments[].name".into(), op: CmpOp::Eq, value: "ioc".into() })),
        ];
        preds.extend(extra);
        preds.truncate(200);
        assert_eq!(preds.len(), 200);

        let all_gear2_hits = eval_filters_batch_in_duckdb(&preds, &docs).unwrap();
        for (i, pred) in preds.iter().enumerate() {
            let compiled = CiCompiledFilter::compile(pred).unwrap();
            let tier0_hits: Vec<u32> = docs
                .iter()
                .enumerate()
                .filter_map(|(idx, d)| compiled.eval_json(d).then_some(idx as u32))
                .collect();
            let gear1_hits = compiled.eval_stripe(&stripe, docs.len(), None);
            assert_eq!(tier0_hits, gear1_hits, "Tier-0 vs Gear-1 drift on #{i}: {pred:?}");
            assert_eq!(tier0_hits, all_gear2_hits[i], "Tier-0 vs Gear-2 drift on #{i}: {pred:?}");
        }
    }

    #[test]
    fn test_duckdb_eventstats_window_and_join() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let events = build_arrow_batch(vec![
            ("device.hostname".into(), ColumnBuffer::Utf8(vec!["h1".into(), "h1".into(), "h2".into()])),
            ("traffic.bytes_out".into(), ColumnBuffer::Utf8(vec!["100".into(), "300".into(), "50".into()])),
        ])
        .unwrap();
        let schema = events.schema();
        let plan = parse_and_optimize(
            r#"* | eventstats sum(traffic.bytes_out) as host_total by device.hostname | sort device.hostname"#,
        )
        .unwrap();
        let res = exec.execute_plan_over_batches(&plan, &schema, [events], 3).unwrap();
        assert_eq!(res.rows.len(), 3);
        assert_eq!(res.rows[0]["host_total"], json!(400.0));
        assert_eq!(res.rows[1]["host_total"], json!(400.0));
        assert_eq!(res.rows[2]["host_total"], json!(50.0));
    }

    #[test]
    fn test_duckdb_top_rare_dedup_and_virtual_iso3166() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let events = build_arrow_batch(vec![
            (
                "dst_endpoint.ip".into(),
                ColumnBuffer::Utf8(vec![
                    "1.1.1.1".into(),
                    "1.1.1.1".into(),
                    "1.1.1.1".into(),
                    "8.8.8.8".into(),
                    "9.9.9.9".into(),
                ]),
            ),
            (
                "device.hostname".into(),
                ColumnBuffer::Utf8(vec![
                    "h1".into(),
                    "h2".into(),
                    "h3".into(),
                    "h4".into(),
                    "h5".into(),
                ]),
            ),
        ])
        .unwrap();
        let schema = events.schema();

        let top_res = exec
            .execute_plan_over_batches(
                &parse_and_optimize(r#"* | top 2 dst_endpoint.ip"#).unwrap(),
                &schema,
                [events.clone()],
                5,
            )
            .unwrap();
        assert_eq!(top_res.executed_gear, EXECUTED_GEAR_GEAR2_DUCKDB);
        assert_eq!(top_res.rows.len(), 2);
        assert_eq!(top_res.rows[0]["dst_endpoint.ip"], json!("1.1.1.1"));
        assert_eq!(top_res.rows[0]["count"], json!(3));
        assert_eq!(top_res.rows[0]["percent"], json!(60.0));
        assert_eq!(top_res.rows[1]["dst_endpoint.ip"], json!("8.8.8.8"));

        let rare_res = exec
            .execute_plan_over_batches(
                &parse_and_optimize(r#"* | rare 2 dst_endpoint.ip"#).unwrap(),
                &schema,
                [events.clone()],
                5,
            )
            .unwrap();
        assert_eq!(rare_res.rows.len(), 2);
        assert_eq!(rare_res.rows[0]["dst_endpoint.ip"], json!("8.8.8.8"));
        assert_eq!(rare_res.rows[0]["count"], json!(1));
        assert_eq!(rare_res.rows[1]["dst_endpoint.ip"], json!("9.9.9.9"));

        let dedup_res = exec
            .execute_plan_over_batches(
                &parse_and_optimize(r#"* | dedup dst_endpoint.ip | sort dst_endpoint.ip"#).unwrap(),
                &schema,
                [events],
                5,
            )
            .unwrap();
        assert_eq!(dedup_res.rows.len(), 3);
        assert_eq!(dedup_res.rows[0]["dst_endpoint.ip"], json!("1.1.1.1"));
        assert_eq!(dedup_res.rows[1]["dst_endpoint.ip"], json!("8.8.8.8"));
        assert_eq!(dedup_res.rows[2]["dst_endpoint.ip"], json!("9.9.9.9"));

        // Standalone JSON vs DuckDB parity for ISO-3166 virtual fields!
        let docs = vec![
            json!({
                "src_endpoint": { "location": { "country": "US" }, "autonomous_system": { "domain": "google.com" } },
                "dst_endpoint": { "location": { "country": "DE" } }
            }),
            json!({
                "src_endpoint": { "location": { "country": "JP" } },
                "dst_endpoint": { "location": { "country": "GB" } }
            }),
            json!({ "src_endpoint": { "ip": "10.0.0.1" } }),
        ];
        for expr in [
            FilterExpr::Compare { field: "src_endpoint.location.country_name".into(), op: CmpOp::Eq, value: "United States".into() },
            FilterExpr::Compare { field: "dst_endpoint.location.continent_code".into(), op: CmpOp::Eq, value: "EU".into() },
            FilterExpr::Compare { field: "src_endpoint.autonomous_system.as_domain".into(), op: CmpOp::Eq, value: "google.com".into() },
            FilterExpr::Not(Box::new(FilterExpr::Compare { field: "src_endpoint.location.country_name".into(), op: CmpOp::Eq, value: "United States".into() })),
        ] {
            let compiled = CiCompiledFilter::compile(&expr).unwrap();
            let rust_hits: Vec<u32> = docs
                .iter()
                .enumerate()
                .filter_map(|(i, d)| compiled.eval_json(d).then_some(i as u32))
                .collect();
            let duck_hits = eval_filter_in_duckdb(&expr, &docs).unwrap();
            assert_eq!(rust_hits, duck_hits, "virtual ISO-3166 drift on {expr:?}");
        }
    }

    #[test]
    fn test_round5_duckdb_external_access_lockdown_allowlist_nullif_and_bool_cast() {
        let tmp = tempdir().unwrap();
        let csv_path = tmp.path().join("secret.csv");
        std::fs::write(&csv_path, "a,secret\nx,TOP_SECRET\n").unwrap();
        let spill_dir = tmp.path().join("spill");

        let exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "64MB".into(),
            temp_directory: Some(spill_dir),
            threads: 2,
            preserve_insertion_order: false,
            ..DuckDbConfig::default()
        })
        .unwrap();

        // 1. P0 #4a: `SET enable_external_access = false` MUST block direct external file reads!
        let direct_read_sql = format!(
            "SELECT * FROM read_csv_auto({})",
            sql_string_lit(&csv_path.to_string_lossy())
        );
        assert!(
            exec.query_arrow_batches(&direct_read_sql).is_err(),
            "enable_external_access=false MUST reject read_csv_auto on local file!"
        );

        // 2. P0 #4b: Fail-closed registered-table allowlist rejects unregistered join/asof_join!
        let ev_batch = build_arrow_batch(vec![
            ("a".into(), ColumnBuffer::Utf8(vec!["x".into(), "y".into()])),
            ("opt_str".into(), ColumnBuffer::Utf8(vec!["".into(), "".into()])),
            ("mix_str".into(), ColumnBuffer::Utf8(vec!["".into(), "beta".into()])),
            ("flag".into(), ColumnBuffer::OptBool(vec![Some(true), Some(false)])),
            ("event_time_ms".into(), ColumnBuffer::Int64(vec![1000, 2000])),
        ])
        .unwrap();
        let schema = ev_batch.schema();

        let bad_join_q = format!(r#"* | join {} on a = a"#, csv_path.to_string_lossy());
        let bad_plan = parse_and_optimize(&bad_join_q).unwrap();
        let join_err = exec
            .execute_plan_over_batches(&bad_plan, &schema, [ev_batch.clone()], 2)
            .expect_err("unregistered join table path MUST fail closed!");
        assert!(
            join_err.to_string().contains("not a registered"),
            "unexpected error: {join_err}"
        );

        let bad_asof_plan = parse_and_optimize(
            r#"* | asof_join /etc/hosts.csv on a = ip, event_time_ms >= lease_start_ms"#,
        )
        .unwrap();
        assert!(exec
            .execute_plan_over_batches(&bad_asof_plan, &schema, [ev_batch.clone()], 2)
            .is_err());

        // 3. P1 #1: `dc(str_col)` & `min/max(str_col)` MUST exclude missing `""`!
        let agg_plan = parse_and_optimize(
            r#"* | stats count(opt_str) as oc, dc(opt_str) as odc, min(opt_str) as omn, max(opt_str) as omx, count(mix_str) as mc, dc(mix_str) as mdc, min(mix_str) as mmn, max(mix_str) as mmx"#,
        )
        .unwrap();
        let agg_res = exec
            .execute_plan_over_batches(&agg_plan, &schema, [ev_batch.clone()], 2)
            .unwrap();
        assert_eq!(agg_res.rows[0]["oc"], json!(0));
        assert_eq!(agg_res.rows[0]["odc"], json!(0));
        assert_eq!(agg_res.rows[0]["omn"], json!(""));
        assert_eq!(agg_res.rows[0]["omx"], json!(""));
        // Verify genuine Arrow NULL on MIN(NULLIF('', ''))
        let mn_col_idx = agg_res.columns.iter().position(|c| c == "omn").unwrap();
        assert!(agg_res.arrow_batches[0].column(mn_col_idx).is_null(0));
        assert_eq!(agg_res.rows[0]["mc"], json!(1));
        assert_eq!(agg_res.rows[0]["mdc"], json!(1));
        assert_eq!(agg_res.rows[0]["mmn"], json!("beta"));
        assert_eq!(agg_res.rows[0]["mmx"], json!("beta"));

        // 4. P1 #4: `sum(bool_col)`, `avg(bool_col)`, and arithmetic `eval` on BOOLEAN bind & evaluate cleanly!
        let bool_plan =
            parse_and_optimize(r#"* | stats sum(flag) as s, avg(flag) as a"#).unwrap();
        let bool_res = exec
            .execute_plan_over_batches(&bool_plan, &schema, [ev_batch.clone()], 2)
            .unwrap();
        assert_eq!(bool_res.rows[0]["s"], json!(1.0));
        assert_eq!(bool_res.rows[0]["a"], json!(0.5));

        let eval_bool_plan =
            parse_and_optimize(r#"* | eval score = flag + 2 | sort a | table a, score"#).unwrap();
        let eval_bool_res = exec
            .execute_plan_over_batches(&eval_bool_plan, &schema, [ev_batch], 2)
            .unwrap();
        assert_eq!(eval_bool_res.rows[0]["score"], json!(3.0));
        assert_eq!(eval_bool_res.rows[1]["score"], json!(2.0));
    }

    #[test]
    fn test_sort_head_topn_cte_fusion() {
        let cols = vec![
            "device.hostname".to_string(),
            "traffic.bytes_out".to_string(),
            "metadata.uid".to_string(),
        ];

        // 1. `Sort` + `Head(25)` MUST fuse into ONE CTE (`_s0`) with `ORDER BY ... LIMIT 25` so
        //    DuckDB runs streaming `PhysicalTopN(25)` instead of full-sorting all rows!
        let plan_sh = parse_and_optimize(
            r#"class_uid=4001 | sort -traffic.bytes_out, device.hostname, metadata.uid | head 25"#,
        )
        .unwrap();
        let sql_sh = compile_stages_to_duckdb_sql("_scan", &cols, &plan_sh.stages).unwrap();
        assert!(
            sql_sh.contains(
                r#"ORDER BY "traffic.bytes_out" DESC NULLS LAST, "device.hostname" ASC NULLS LAST, "metadata.uid" ASC NULLS LAST LIMIT 25"#
            ),
            "expected fused ORDER BY ... LIMIT 25 in single CTE, got:\n{sql_sh}"
        );
        assert!(
            !sql_sh.contains(r#""_s1""#),
            "Sort + Head must fuse into a single _s0 CTE, got:\n{sql_sh}"
        );

        // 2. `Sort` + `Table` + `Head(2)` MUST fuse `Sort + LIMIT 2` into `_s0` BEFORE projecting
        //    in `_s1` (even when sorting on a column excluded by `table`!).
        let plan_sth = parse_and_optimize(
            r#"class_uid=4001 | sort -traffic.bytes_out | table device.hostname | head 2"#,
        )
        .unwrap();
        let sql_sth = compile_stages_to_duckdb_sql("_scan", &cols, &plan_sth.stages).unwrap();
        assert!(
            sql_sth.contains(r#"ORDER BY "traffic.bytes_out" DESC NULLS LAST LIMIT 2"#),
            "expected fused TopN in _s0 before table projection, got:\n{sql_sth}"
        );
        assert!(
            !sql_sth.contains(r#""_s2""#),
            "Sort + Table + Head must compile to 2 CTEs (_s0 TopN + _s1 Table), got:\n{sql_sth}"
        );

        // 3. End-to-end execution parity check in DuckDB.
        let batch = build_arrow_batch(vec![
            (
                "device.hostname".into(),
                ColumnBuffer::Utf8(vec!["h1".into(), "h2".into(), "h3".into(), "h4".into()]),
            ),
            (
                "traffic.bytes_out".into(),
                ColumnBuffer::Int64(vec![100, 900, 400, 900]),
            ),
            (
                "metadata.uid".into(),
                ColumnBuffer::Utf8(vec!["u1".into(), "u2".into(), "u3".into(), "u4".into()]),
            ),
        ])
        .unwrap();
        let schema = batch.schema();
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();

        let res_sh = exec
            .execute_plan_over_batches(&plan_sh, &schema, [batch.clone()], 4)
            .unwrap();
        // Verify DuckDB's physical optimizer actually chooses `TOP_N` (not `ORDER_BY` + `LIMIT`)!
        let _ = exec.load_arrow_batches("_explain_chk", &schema, [batch.clone()]).unwrap();
        let explain_sql = format!(
            "EXPLAIN {}",
            compile_stages_to_duckdb_sql("_explain_chk", &cols, &plan_sh.stages).unwrap()
        );
        let explain_batches = exec.query_arrow_batches(&explain_sql).unwrap();
        let (_, explain_rows) = record_batches_to_rows(&explain_batches);
        let explain_str = format!("{explain_rows:?}");
        assert!(
            explain_str.contains("Top N") || explain_str.contains("TOP_N"),
            "DuckDB MUST compile fused Sort+Head to physical Top N, got:\n{explain_str}"
        );
        assert_eq!(res_sh.rows.len(), 4);
        assert_eq!(res_sh.rows[0]["device.hostname"], json!("h2"));
        assert_eq!(res_sh.rows[1]["device.hostname"], json!("h4"));
        assert_eq!(res_sh.rows[2]["device.hostname"], json!("h3"));
        assert_eq!(res_sh.rows[3]["device.hostname"], json!("h1"));

        let res_sth = exec
            .execute_plan_over_batches(&plan_sth, &schema, [batch], 4)
            .unwrap();
        assert_eq!(res_sth.columns, vec!["device.hostname"]);
        assert_eq!(res_sth.rows.len(), 2);
        let top_hosts: BTreeSet<&str> = res_sth
            .rows
            .iter()
            .map(|r| r["device.hostname"].as_str().unwrap())
            .collect();
        assert_eq!(top_hosts, BTreeSet::from(["h2", "h4"]));
    }

    #[test]
    fn test_eval_expr_full_parity_duckdb_codegen_and_execution() {
        let batch = build_arrow_batch(vec![
            (
                "http_request.url.hostname".into(),
                ColumnBuffer::Utf8(vec![
                    "example.com".into(),
                    "example.com".into(),
                    "example.com".into(),
                    "example.com".into(),
                ]),
            ),
            (
                "src_endpoint.hostname".into(),
                ColumnBuffer::Utf8(vec!["ws-1".into(), "".into(), "".into(), "".into()]),
            ),
            (
                "src_endpoint.ip".into(),
                ColumnBuffer::Utf8(vec![
                    "10.0.0.1".into(),
                    "10.0.0.2".into(),
                    "".into(),
                    "".into(),
                ]),
            ),
            (
                "device.hostname".into(),
                ColumnBuffer::Utf8(vec!["d-1".into(), "d-2".into(), "d-3".into(), "".into()]),
            ),
            (
                "event_time_ms".into(),
                ColumnBuffer::Int64(vec![1000, 2000, 3000, 4000]),
            ),
            (
                "bytes".into(),
                ColumnBuffer::Int64(vec![1500, 50, 200, -15]),
            ),
            (
                "ratio".into(),
                ColumnBuffer::Float64(vec![3.14159, 2.71828, 1.005, -0.456]),
            ),
            (
                "msg".into(),
                ColumnBuffer::Utf8(vec![
                    "foo-bar-foo".into(),
                    "hello".into(),
                    "foo".into(),
                    "".into(),
                ]),
            ),
            (
                "code".into(),
                ColumnBuffer::Utf8(vec!["200".into(), "404".into(), "500".into(), "bad".into()]),
            ),
        ])
        .unwrap();
        let schema = batch.schema();
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();

        // 1. Rarity nested `if(...)` + `stats dc(__h) as hosts, count as events, min(event_time_ms)`
        let rarity_plan = parse_and_optimize(
            r#"* | eval __h=if(src_endpoint.hostname!="", src_endpoint.hostname, if(src_endpoint.ip!="", src_endpoint.ip, if(device.hostname!="", device.hostname, "unknown"))) | stats dc(__h) as hosts, count as events, min(event_time_ms) as first_in_window by http_request.url.hostname"#,
        )
        .unwrap();
        let rarity_res = exec
            .execute_plan_over_batches(&rarity_plan, &schema, [batch.clone()], 4)
            .unwrap();
        assert_eq!(rarity_res.rows.len(), 1);
        assert_eq!(rarity_res.rows[0]["hosts"], json!(4));
        assert_eq!(rarity_res.rows[0]["events"], json!(4));
        assert_eq!(rarity_res.rows[0]["first_in_window"], json!(1000));

        // 2. `case()`, `isnull()`, `isnotnull()`, `coalesce()`, `replace()`, `round()`, `abs()`,
        //    `tostring()`, `tonumber()`, comparisons, `AND`, `OR`, `NOT`
        let fn_plan = parse_and_optimize(
            r#"* | eval tier=case(bytes >= 1000, "high", bytes > 0 AND NOT (bytes == 50), "mid", "low"), is_miss=isnull(src_endpoint.hostname), has_ip=isnotnull(src_endpoint.ip), picked=coalesce(src_endpoint.hostname, src_endpoint.ip, device.hostname, "unknown"), clean=replace(msg, "foo", "baz"), r2=round(ratio, 2), mag=abs(bytes), s_bytes=tostring(bytes), num_code=tonumber(code), is_edge=(bytes < 0 OR bytes >= 1500) | sort event_time_ms | table event_time_ms, tier, is_miss, has_ip, picked, clean, r2, mag, s_bytes, num_code, is_edge"#,
        )
        .unwrap();
        let fn_res = exec
            .execute_plan_over_batches(&fn_plan, &schema, [batch], 4)
            .unwrap();
        assert_eq!(fn_res.rows.len(), 4);

        // Row 0: bytes=1500, host="ws-1", ip="10.0.0.1", msg="foo-bar-foo", ratio=3.14159, code="200"
        assert_eq!(fn_res.rows[0]["tier"], json!("high"));
        assert_eq!(fn_res.rows[0]["is_miss"], json!(false));
        assert_eq!(fn_res.rows[0]["has_ip"], json!(true));
        assert_eq!(fn_res.rows[0]["picked"], json!("ws-1"));
        assert_eq!(fn_res.rows[0]["clean"], json!("baz-bar-baz"));
        assert_eq!(fn_res.rows[0]["r2"], json!(3.14));
        assert_eq!(fn_res.rows[0]["mag"], json!(1500.0));
        assert_eq!(fn_res.rows[0]["s_bytes"], json!("1500"));
        assert_eq!(fn_res.rows[0]["num_code"], json!(200.0));
        assert_eq!(fn_res.rows[0]["is_edge"], json!(true));

        // Row 1: bytes=50 (excluded from "mid" by NOT (bytes == 50)), host="", ip="10.0.0.2"
        assert_eq!(fn_res.rows[1]["tier"], json!("low"));
        assert_eq!(fn_res.rows[1]["is_miss"], json!(true));
        assert_eq!(fn_res.rows[1]["has_ip"], json!(true));
        assert_eq!(fn_res.rows[1]["picked"], json!("10.0.0.2"));
        assert_eq!(fn_res.rows[1]["is_edge"], json!(false));

        // Row 2: bytes=200, host="", ip="", device="d-3"
        assert_eq!(fn_res.rows[2]["tier"], json!("mid"));
        assert_eq!(fn_res.rows[2]["picked"], json!("d-3"));
        assert_eq!(fn_res.rows[2]["has_ip"], json!(false));

        // Row 3: bytes=-15, all empty, code="bad" -> COALESCE(TRY_CAST, 0.0) matches Rust & CH toFloat64OrZero!
        assert_eq!(fn_res.rows[3]["tier"], json!("low"));
        assert_eq!(fn_res.rows[3]["picked"], json!("unknown"));
        assert_eq!(fn_res.rows[3]["mag"], json!(15.0));
        assert_eq!(fn_res.rows[3]["num_code"], json!(0.0));
        assert_eq!(fn_res.rows[3]["is_edge"], json!(true));
    }

    #[test]
    fn test_duckdb_max_temp_directory_size_cap_applied() {
        let tmp = tempdir().unwrap();
        let spill_dir = tmp.path().join("duckdb_spill_cap");

        // 1. Default config sets `max_temp_directory_size` to `"4GB"` (or env override) when `temp_directory` is present.
        let default_cfg = DuckDbConfig {
            temp_directory: Some(spill_dir.clone()),
            ..DuckDbConfig::default()
        };
        assert!(!default_cfg.max_temp_directory_size.is_empty());
        let default_exec = DuckDbExecutor::open(default_cfg).unwrap();
        let default_applied: String = default_exec
            .connection()
            .query_row(
                "SELECT current_setting('max_temp_directory_size')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !default_applied.is_empty() && default_applied != "0 bytes",
            "expected non-zero default max_temp_directory_size, got {default_applied:?}"
        );

        // 2. Explicit custom spill cap (e.g. `"256MB"`) is applied cleanly on every connection with `temp_directory`.
        let capped_exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "32MB".into(),
            temp_directory: Some(spill_dir.clone()),
            max_temp_directory_size: "256MB".into(),
            threads: 2,
            preserve_insertion_order: false,
        })
        .unwrap();
        assert_eq!(capped_exec.config().max_temp_directory_size, "256MB");
        let applied_cap: String = capped_exec
            .connection()
            .query_row(
                "SELECT current_setting('max_temp_directory_size')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            applied_cap.contains("256") || applied_cap.contains("244.1 MiB") || applied_cap.contains("MiB"),
            "expected DuckDB max_temp_directory_size ~= 256MB, got {applied_cap:?}"
        );

        // 3. Invalid spill cap fails loudly during `DuckDbExecutor::open` rather than silently disabling the cap!
        let bad_res = DuckDbExecutor::open(DuckDbConfig {
            temp_directory: Some(spill_dir),
            max_temp_directory_size: "not_a_valid_size".into(),
            ..DuckDbConfig::default()
        });
        assert!(
            bad_res.is_err(),
            "invalid max_temp_directory_size must fail loudly"
        );
    }

    /// Design 3B fixture: 6 cold files of 3 rows each at `base + f*1h + {0,1,2}s`, stored in
    /// `store`, returned in shuffled catalog order.
    fn p1_5_top_k_cold_fixture(
        store: &Arc<crate::storage::object_store::InMemoryObjectStore>,
        scratch: &Path,
        base: i64,
    ) -> Vec<ColdSegmentRef> {
        use crate::storage::object_store::ColdTierProvider;
        let mut cold_refs = Vec::new();
        for f in 0..6i64 {
            let recs: Vec<OcsfRecord> = (0..3i64)
                .map(|r| p1_5_record(base + f * 3_600_000 + r * 1_000, &format!("c-{f}-{r}")))
                .collect();
            let pq = export_records_to_parquet_bytes(&recs, "default", &["device.hostname".into()], scratch)
                .unwrap();
            let key = format!("cold/p15_{f}.parquet");
            store.put(&key, &pq).unwrap();
            cold_refs.push(ColdSegmentRef {
                segment_id: format!("p15-{f}"),
                object_key: key.clone(),
                object_uri: format!("rustfs://local/{key}"),
                provider: ColdTierProvider::RustFs,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: base + f * 3_600_000,
                max_event_time_ms: base + f * 3_600_000 + 2_000,
                row_count: 3,
                raw_wire_bytes: 300,
                bytes: pq.len() as u64,
                source_type_ids: vec![11],
                source_type_names: BTreeMap::from([(11, "windows_sysmon".to_string())]),
                source_type_counts: BTreeMap::from([(11, 3)]),
                tenant_ids: vec!["default".to_string()],
                sha256: hex_encode(&sha256(&pq)),
                tiered_at_ms: base,
                trailer_sha256: None,
            });
        }
        cold_refs.swap(0, 5);
        cold_refs.swap(2, 4);
        cold_refs
    }

    fn p1_5_record(ts: i64, host: &str) -> OcsfRecord {
        let payload = json!({ "class_uid": 1007, "device": { "hostname": host } });
        OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 11,
            source_type: "windows_sysmon".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    fn p1_5_hot_segment(id: &str, times: &[i64]) -> Arc<SegmentReader> {
        use crate::storage::object_store::MemorySource;
        let recs = times.iter().enumerate().map(|(i, t)| p1_5_record(*t, &format!("{id}-{i}"))).collect();
        let (bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig { segment_id: id.into(), tenant_id: "default".into(), ..Default::default() },
        )
        .unwrap();
        Arc::new(SegmentReader::open_source(Arc::new(MemorySource::new(bytes))).unwrap())
    }

    fn p1_5_cached_files(cache_dir: &Path) -> usize {
        fn walk(dir: &Path) -> usize {
            std::fs::read_dir(dir)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| if e.path().is_dir() { walk(&e.path()) } else { 1 })
                        .sum()
                })
                .unwrap_or(0)
        }
        walk(cache_dir)
    }

    #[test]
    fn p1_5_top_k_above_result_limit_cuts_off_on_first_wave() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base = 1_760_000_000_000i64;
        let cold_refs = p1_5_top_k_cold_fixture(&store, &tmp.path().join("scratch"), base);
        let cache_dir = tmp.path().join("cold_cache");
        // `head 5` with a result limit of 2: the old cutoff compared against K = 5, never had 5
        // rows (the output is capped at 2), and doubled waves until it had read all 6 files.
        let engine = QueryEngine::default().with_result_limit(2);
        let (res, scan, cs) = execute_federated_npl(
            &engine,
            "class_uid=1007 | sort -event_time_ms | head 5",
            &[],
            &cold_refs,
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        let newest = base + 5 * 3_600_000;
        let times: Vec<i64> = res.rows.iter().map(|r| r["event_time_ms"].as_i64().unwrap()).collect();
        assert_eq!(times, vec![newest + 2_000, newest + 1_000]);
        assert!(res.truncated, "head 5 over a 2-row limit is truncated");
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (1, 1), "single pass over 1 file");
        assert_eq!(cs.cold_segments_pruned_time_or_class, 5);
        assert_eq!(cs.cold_rows_scanned, 3);
        assert_eq!(res.rows_scanned, scan.rows_evaluated);

        // A huge K (`Head(5_000_001)` vs the 1M default limit) is clamped to the limit: the
        // effective K exceeds the cold data, so it is one round over every file, never a loop.
        let engine = QueryEngine::default();
        let (res, _, cs) = execute_federated_npl(
            &engine,
            "class_uid=1007 | sort -event_time_ms | head 5000001",
            &[],
            &cold_refs,
            Some(&store_dyn),
            &tmp.path().join("cold_cache_2"),
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(res.rows.len(), 18);
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (6, 6));
        assert_eq!(cs.cold_rows_scanned, 18, "one round: each file scanned once");
    }

    #[test]
    fn p1_5_top_k_wave_stops_on_truncation_and_accumulates_stats() {
        use crate::storage::object_store::ColdTierProvider;
        let base = 1_760_000_000_000i64;
        let next = ColdSegmentRef {
            segment_id: "n".into(),
            object_key: "n".into(),
            object_uri: "rustfs://local/n".into(),
            provider: ColdTierProvider::RustFs,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: base,
            // Newer than every kept row: the time cutoff alone would keep widening.
            max_event_time_ms: base + 10_000_000,
            row_count: 3,
            raw_wire_bytes: 1,
            bytes: 1,
            source_type_ids: vec![11],
            source_type_names: BTreeMap::new(),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            sha256: String::new(),
            tiered_at_ms: base,
            trailer_sha256: None,
        };
        let row = |t: i64| BTreeMap::from([("event_time_ms".to_string(), json!(t))]);
        let mk = |rows: Vec<BTreeMap<String, Value>>, truncated: bool| QueryResult {
            columns: vec!["event_time_ms".into()],
            rows,
            arrow_batches: Vec::new(),
            gear: ExecutionGear::Gear2DuckDb,
            executed_gear: EXECUTED_GEAR_GEAR2_DUCKDB.to_string(),
            rows_scanned: 0,
            elapsed_ms: 0.0,
            generated_sql: None,
            truncated,
        };
        let short = mk(vec![row(base + 2)], false);
        // Not truncated, short, a better file follows: keep widening.
        assert!(!top_k_wave_should_stop(&short, false, 3, true, Some(&next)));
        // A cold row/byte ceiling was hit: more files only re-read into the same cap. Stop.
        assert!(top_k_wave_should_stop(&short, true, 3, true, Some(&next)));
        // The result was byte-capped below K rows: stop.
        assert!(top_k_wave_should_stop(&mk(vec![row(base + 2)], true), false, 3, true, Some(&next)));
        // Cut only by the row limit (holds K rows) while a better file follows: keep widening,
        // or the returned Top-K would not be the global one.
        let full = mk(vec![row(base + 3), row(base + 2), row(base + 1)], true);
        assert!(!top_k_wave_should_stop(&full, false, 3, true, Some(&next)));
        // Every file read: stop.
        assert!(top_k_wave_should_stop(&short, false, 3, true, None));

        let mut acc = TopKWaveAccumulator::default();
        let scan = ScanStats { rows_evaluated: 10, ..ScanStats::default() };
        let cs = ColdQueryStats { cold_rows_scanned: 7, cold_remote_fetches: 2, ..ColdQueryStats::default() };
        acc.add(&scan, None);
        acc.add(&scan, Some(&cs));
        acc.add(&scan, Some(&cs));
        assert_eq!((acc.rows_evaluated, acc.cold_rows_scanned, acc.cold_remote_fetches), (30, 14, 4));
    }

    #[test]
    fn p1_5_hot_wave_zero_short_circuits_cold_fetches() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base = 1_760_000_000_000i64;
        let cold_refs = p1_5_top_k_cold_fixture(&store, &tmp.path().join("scratch"), base);
        // Hot A is newer than every cold file; hot B is older than every cold file.
        let newest_cold = base + 5 * 3_600_000 + 2_000;
        let hot_a = p1_5_hot_segment("hot-a", &[newest_cold + 10, newest_cold + 20, newest_cold + 30]);
        let hot_b = p1_5_hot_segment("hot-b", &[base - 30, base - 20, base - 10]);
        let hot = vec![hot_a, hot_b];
        let engine = QueryEngine::default();
        let run = |q: &str, cache: &str| {
            let cache_dir = tmp.path().join(cache);
            let out = execute_federated_npl(
                &engine,
                q,
                &hot,
                &cold_refs,
                Some(&store_dyn),
                &cache_dir,
                &RbacScope::unrestricted(),
            )
            .unwrap();
            (out, p1_5_cached_files(&cache_dir))
        };
        let times = |res: &QueryResult| -> Vec<i64> {
            res.rows.iter().map(|r| r["event_time_ms"].as_i64().unwrap()).collect()
        };

        // Newest 3 are all hot: zero cold objects fetched or cached.
        let ((res, _, cs), cached) = run("class_uid=1007 | sort -event_time_ms | head 3", "c1");
        assert_eq!(times(&res), vec![newest_cold + 30, newest_cold + 20, newest_cold + 10]);
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (0, 0));
        assert_eq!(cs.cold_segments_pruned_time_or_class, 6);
        assert_eq!(cached, 0, "no cold Parquet object may be downloaded");

        // Oldest 3 are all hot (B): zero cold fetches the other way too.
        let ((res, _, cs), cached) = run("class_uid=1007 | sort event_time_ms | head 3", "c2");
        assert_eq!(times(&res), vec![base - 30, base - 20, base - 10]);
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches, cached), (0, 0, 0));

        // Newest 4: hot holds only 3, so exactly the newest cold file is read, and the result
        // merges hot + cold correctly.
        let ((res, _, cs), _) = run("class_uid=1007 | sort -event_time_ms | head 4", "c3");
        assert_eq!(
            times(&res),
            vec![newest_cold + 30, newest_cold + 20, newest_cold + 10, newest_cold]
        );
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (1, 1));
    }

    #[test]
    fn p1_5_hot_wave_zero_prunes_hot_segments_without_changing_results() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base = 1_760_000_000_000i64;
        let cold_refs = p1_5_top_k_cold_fixture(&store, &tmp.path().join("scratch"), base);
        let f5 = base + 5 * 3_600_000;
        // Hot A interleaves with the newest cold file, so cold must still be read; hot B is
        // older than everything and is dropped from the cold waves.
        let hot = vec![
            p1_5_hot_segment("hot-a", &[f5 + 500, f5 + 1_500, f5 + 2_500]),
            p1_5_hot_segment("hot-b", &[base - 30, base - 20, base - 10]),
        ];
        let engine = QueryEngine::default();
        let (res, _, cs) = execute_federated_npl(
            &engine,
            "class_uid=1007 | sort -event_time_ms | head 3",
            &hot,
            &cold_refs,
            Some(&store_dyn),
            &tmp.path().join("cold_cache"),
            &RbacScope::unrestricted(),
        )
        .unwrap();
        let times: Vec<i64> = res.rows.iter().map(|r| r["event_time_ms"].as_i64().unwrap()).collect();
        assert_eq!(times, vec![f5 + 2_500, f5 + 2_000, f5 + 1_500]);
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (1, 1));
    }

    #[test]
    fn design_3b_cold_top_k_early_cutoff_skips_later_cold_files() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("cold_cache");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base = 1_760_000_000_000i64;
        let mut cold_refs = Vec::new();
        // 6 cold files, 3 rows each, non-overlapping hour-apart time ranges.
        for f in 0..6i64 {
            let recs: Vec<OcsfRecord> = (0..3i64)
                .map(|r| {
                    let ts = base + f * 3_600_000 + r * 1_000;
                    let payload = json!({ "class_uid": 1007, "device": { "hostname": format!("h-{f}-{r}") } });
                    OcsfRecord {
                        id: *uuid::Uuid::new_v4().as_bytes(),
                        event_time_ms: ts,
                        ingest_time_ms: ts + 5,
                        class_uid: 1007,
                        ocsf_version: OcsfVersion::V1_9,
                        source_type_id: 11,
                        source_type: "windows_sysmon".to_string(),
                        wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                        payload,
                        matched_rule_ids: Vec::new(),
                    }
                })
                .collect();
            let pq = export_records_to_parquet_bytes(&recs, "default", &["device.hostname".into()], &scratch)
                .unwrap();
            let key = format!("cold/topk_{f}.parquet");
            store.put(&key, &pq).unwrap();
            cold_refs.push(ColdSegmentRef {
                segment_id: format!("topk-{f}"),
                object_key: key.clone(),
                object_uri: format!("rustfs://local/{key}"),
                provider: ColdTierProvider::RustFs,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: base + f * 3_600_000,
                max_event_time_ms: base + f * 3_600_000 + 2_000,
                row_count: 3,
                raw_wire_bytes: 300,
                bytes: pq.len() as u64,
                source_type_ids: vec![11],
                source_type_names: BTreeMap::from([(11, "windows_sysmon".to_string())]),
                source_type_counts: BTreeMap::from([(11, 3)]),
                tenant_ids: vec!["default".to_string()],
                sha256: hex_encode(&sha256(&pq)),
                tiered_at_ms: base,
                trailer_sha256: None,
            });
        }
        // Shuffle catalog order so the cutoff cannot rely on input order.
        cold_refs.swap(0, 5);
        cold_refs.swap(2, 4);
        let engine = QueryEngine::default();
        let run = |q: &str| {
            execute_federated_npl(&engine, q, &[], &cold_refs, Some(&store_dyn), &cache_dir, &RbacScope::unrestricted())
                .unwrap()
        };
        let times = |res: &QueryResult| -> Vec<i64> {
            res.rows.iter().map(|r| r["event_time_ms"].as_i64().unwrap()).collect()
        };

        // Newest 3 live entirely in the newest file: exactly 1 cold file fetched and scanned.
        let (res, _, cs) = run("class_uid=1007 | sort -event_time_ms | head 3");
        let newest = base + 5 * 3_600_000;
        assert_eq!(times(&res), vec![newest + 2_000, newest + 1_000, newest]);
        assert_eq!((cs.cold_segments_read, cs.cold_remote_fetches), (1, 1));
        for f in 0..5 {
            assert!(
                !cache_dir.exists()
                    || !std::fs::read_dir(&cache_dir)
                        .unwrap()
                        .flatten()
                        .any(|e| e.file_name().to_string_lossy().contains(&format!("topk_{f}"))),
                "older cold file {f} must not be downloaded"
            );
        }

        // Oldest 4 span 2 files: wave 1 (1 file) is short, wave 2 (2 files) completes the Top-K.
        let (res, _, cs) = run("class_uid=1007 | sort event_time_ms | head 4");
        assert_eq!(times(&res), vec![base, base + 1_000, base + 2_000, base + 3_600_000]);
        assert_eq!(cs.cold_remote_fetches, 2, "only the 2 oldest files downloaded");

        // Non-Top-K shapes still read every cold file (and stay exact).
        let (res, _, cs) = run("class_uid=1007 | stats count");
        assert_eq!(res.rows[0]["count"], json!(18));
        assert_eq!(cs.cold_segments_read, 6);
        assert!(time_ordered_top_k(&parse_and_optimize("x | sort -event_time_ms | head 5").unwrap()).is_some());
        assert!(time_ordered_top_k(&parse_and_optimize("x | sort -device.hostname | head 5").unwrap()).is_none());
        assert!(time_ordered_top_k(&parse_and_optimize("x | sort -event_time_ms | head 5 | stats count").unwrap()).is_none());
    }

    #[test]
    fn test_federated_cold_parquet_all_cloud_schemes_and_local_cache() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("cold_cache");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();

        let scheme_cases = [
            (
                ColdTierProvider::S3,
                "s3://aws-siem/cold/s3_seg.parquet",
                "cold/s3_seg.parquet",
                "host-s3",
                100i64,
            ),
            (
                ColdTierProvider::Gcs,
                "gs://gcp-siem/cold/gcs_seg.parquet",
                "cold/gcs_seg.parquet",
                "host-gcs",
                200i64,
            ),
            (
                ColdTierProvider::Azure,
                "az://acct.blob.core.windows.net/siem-cold/cold/az_seg.parquet",
                "cold/az_seg.parquet",
                "host-az",
                300i64,
            ),
            (
                ColdTierProvider::Azure,
                "https://acct.blob.core.windows.net/siem-cold/cold/az_https_seg.parquet",
                "cold/az_https_seg.parquet",
                "host-az-https",
                400i64,
            ),
            (
                ColdTierProvider::R2,
                "r2://cf-siem/cold/r2_seg.parquet",
                "cold/r2_seg.parquet",
                "host-r2",
                500i64,
            ),
            (
                ColdTierProvider::RustFs,
                "rustfs://local-rustfs/cold/rustfs_seg.parquet",
                "cold/rustfs_seg.parquet",
                "host-rustfs",
                600i64,
            ),
        ];

        let mut cold_refs = Vec::new();
        for (idx, (provider, uri, expected_key, host, bytes_val)) in
            scheme_cases.iter().enumerate()
        {
            let ts = 1_760_000_000_000i64 + (idx as i64) * 1_000;
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": host },
                "traffic": { "bytes": bytes_val }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            let rec = OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 11,
                source_type: "windows_sysmon".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            };
            let pq_bytes = export_records_to_parquet_bytes(
                &[rec],
                "default",
                &["device.hostname".into(), "traffic.bytes".into()],
                &scratch,
            )
            .unwrap();
            let sha = hex_encode(&sha256(&pq_bytes));
            store.put(expected_key, &pq_bytes).unwrap();

            // Deliberately leave `object_key` empty on odd indices to verify URI scheme resolution!
            let cref = ColdSegmentRef {
                segment_id: format!("cold-seg-{idx}"),
                object_key: if idx % 2 == 0 {
                    (*expected_key).to_string()
                } else {
                    String::new()
                },
                object_uri: (*uri).to_string(),
                provider: *provider,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: ts,
                max_event_time_ms: ts,
                row_count: 1,
                raw_wire_bytes: wire_bytes as u64,
                bytes: pq_bytes.len() as u64,
                source_type_ids: vec![11],
                source_type_names: BTreeMap::from([(11, "windows_sysmon".to_string())]),
                source_type_counts: BTreeMap::from([(11, 1)]),
                tenant_ids: vec!["default".to_string()],
                sha256: sha,
                tiered_at_ms: ts + 100,
                trailer_sha256: None,
            };
            assert_eq!(resolve_cold_object_key(&cref).unwrap(), *expected_key);
            cold_refs.push(cref);
        }

        let engine = QueryEngine::default();
        // First query: cold miss -> fetches all 6 objects from ObjectStore and caches locally.
        let (res1, _, cs1) = execute_federated_npl(
            &engine,
            "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes",
            &[],
            &cold_refs,
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(cs1.cold_segments_read, 6);
        assert_eq!(cs1.cold_remote_fetches, 6);
        assert_eq!(cs1.cold_cache_hits, 0);
        assert_eq!(res1.rows[0]["count"], json!(6));
        assert_eq!(res1.rows[0]["total_bytes"], json!(2100.0));

        // Second query: 100% local cache hits (0 remote fetches!).
        let (res2, _, cs2) = execute_federated_npl(
            &engine,
            "class_uid=1007 | sort device.hostname | table device.hostname",
            &[],
            &cold_refs,
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(cs2.cold_segments_read, 6);
        assert_eq!(cs2.cold_remote_fetches, 0);
        assert_eq!(cs2.cold_cache_hits, 6);
        assert_eq!(res2.rows.len(), 6);
    }

    #[test]
    fn test_p0_1_open_sandboxed_omits_stream_vtab_and_csprng_tokens_and_ro_scratch_fallback() {
        // 1. Sandboxed executor MUST NOT register `ocsf_stream_arrow`, MUST lock external access,
        //    and MUST reject `execute_plan_over_stream`!
        let sandboxed = DuckDbExecutor::open_sandboxed(DuckDbConfig::default()).unwrap();
        assert!(sandboxed.is_sandboxed());
        let vtab_err = sandboxed
            .connection()
            .prepare("SELECT * FROM ocsf_stream_arrow(CAST(1 AS UBIGINT), CAST(1 AS UBIGINT))");
        assert!(
            vtab_err.is_err(),
            "open_sandboxed MUST NOT register ocsf_stream_arrow"
        );
        let ext_access: bool = sandboxed
            .connection()
            .query_row(
                "SELECT current_setting('enable_external_access')::BOOLEAN",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!ext_access, "open_sandboxed must disable external access");

        let batch = build_arrow_batch(vec![("x".into(), ColumnBuffer::Int64(vec![1]))]).unwrap();
        let schema = batch.schema();
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(batch)).unwrap();
        drop(tx);
        let plan = parse_and_optimize("* | stats count").unwrap();
        assert!(
            sandboxed
                .execute_plan_over_stream(&plan, schema, rx, 1, Instant::now())
                .is_err(),
            "sandboxed executor must refuse stream VTab execution"
        );

        // 2. Trusted `open()` uses 128-bit CSPRNG non-sequential stream tokens and one-time bind!
        let t1 = mint_csprng_stream_token();
        let t2 = mint_csprng_stream_token();
        let t3 = mint_csprng_stream_token();
        assert_ne!(t1, 0);
        assert_ne!(t1, t2);
        assert_ne!(t2, t3);
        assert_ne!(t2, t1.wrapping_add(1), "stream tokens must not be sequential");
        assert_ne!(t3, t2.wrapping_add(1), "stream tokens must not be sequential");

        let trusted = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        assert!(!trusted.is_sandboxed());
        let batch2 = build_arrow_batch(vec![("x".into(), ColumnBuffer::Int64(vec![10, 20]))]).unwrap();
        let schema2 = batch2.schema();
        let (tx2, rx2) = std::sync::mpsc::channel();
        tx2.send(Ok(batch2)).unwrap();
        drop(tx2);
        let res = trusted
            .execute_plan_over_stream(&plan, schema2, rx2, 2, Instant::now())
            .unwrap();
        assert_eq!(res.rows[0]["count"], json!(2));

        // 3. Unwritable preferred temp_directory falls back cleanly to NANO_OCSF_SCRATCH_DIR!
        let tmp = tempdir().unwrap();
        let blocker_file = tmp.path().join("ro_blocker");
        std::fs::write(&blocker_file, b"not-a-directory").unwrap();
        let unwritable = blocker_file.join("duckdb_spill");
        let scratch_root = tmp.path().join("writable_scratch");
        let resolved = resolve_duckdb_temp_dir_with_lookup(Some(&unwritable), |k| {
            if k == DUCKDB_SCRATCH_DIR_ENV {
                Some(scratch_root.to_string_lossy().to_string())
            } else {
                None
            }
        })
        .unwrap()
        .unwrap();
        assert_eq!(resolved, scratch_root.join("duckdb_spill"));
        assert!(resolved.is_dir());

        // Also verify `open_sandboxed` itself succeeds with an unwritable preferred `temp_directory`!
        let sandboxed_ro = DuckDbExecutor::open_sandboxed(DuckDbConfig {
            temp_directory: Some(unwritable),
            ..DuckDbConfig::default()
        })
        .unwrap();
        assert!(sandboxed_ro.config().temp_directory.is_some());
    }

    #[test]
    fn test_p1_5_federated_cold_parquet_pinned_under_tiny_lru_budget() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("tiny_lru");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();

        let make_cold_pq = |idx: usize| -> ColdSegmentRef {
            let ts = 1_760_000_000_000i64 + (idx as i64) * 1_000;
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("pinned-host-{idx}") },
                "traffic": { "bytes": (idx as i64 + 1) * 100 }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            let rec = OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 11,
                source_type: "windows_sysmon".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            };
            let pq_bytes = export_records_to_parquet_bytes(
                &[rec],
                "default",
                &["device.hostname".into(), "traffic.bytes".into()],
                &scratch,
            )
            .unwrap();
            let key = format!("cold/pinned_{idx}.parquet");
            let sha = crate::storage::hex_encode(&crate::storage::sha256(&pq_bytes));
            store.put(&key, &pq_bytes).unwrap();
            ColdSegmentRef {
                segment_id: format!("cold-pinned-{idx}"),
                object_key: key.clone(),
                object_uri: format!("s3://bucket/{key}"),
                provider: ColdTierProvider::S3,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: ts,
                max_event_time_ms: ts,
                row_count: 1,
                raw_wire_bytes: wire_bytes as u64,
                bytes: pq_bytes.len() as u64,
                source_type_ids: vec![11],
                source_type_names: BTreeMap::from([(11, "windows_sysmon".to_string())]),
                source_type_counts: BTreeMap::from([(11, 1)]),
                tenant_ids: vec!["default".to_string()],
                sha256: sha,
                tiered_at_ms: ts + 100,
                trailer_sha256: None,
            }
        };

        let c0 = make_cold_pq(0);
        let c1 = make_cold_pq(1);
        let c2 = make_cold_pq(2);

        // Set high_water_bytes SMALLER than a single Parquet file to exercise oversized bypass,
        // and verify DuckDB reads all 3 cold Parquet files cleanly with 0 leftover cache files!
        let tiny_cache = Arc::new(NvmeLruCache::open_with_high_water(&cache_dir, 256, 128).unwrap());
        let engine = QueryEngine::default();
        let (res, _, cs) = execute_federated_npl_with_cache(
            &engine,
            "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes",
            &[],
            &[c0, c1, c2],
            Some(&store_dyn),
            &tiny_cache,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(cs.cold_segments_read, 3);
        assert_eq!(res.rows[0]["count"], json!(3));
        assert_eq!(res.rows[0]["total_bytes"], json!(600.0));
        assert_eq!(tiny_cache.metrics().current_bytes, 0);
        assert_eq!(tiny_cache.active_pin_count(), 0);
    }

    #[test]
    fn test_w9_3_interrupt_handle_cancels_runaway_duckdb_query() {
        let exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "128MB".into(),
            threads: 1,
            ..DuckDbConfig::default()
        })
        .unwrap();
        let ih = exec.interrupt_handle();

        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            ih.interrupt();
        });

        let started = Instant::now();
        let res = exec.query_arrow_batches(
            "SELECT count(*) FROM range(500000) a CROSS JOIN range(500000) b WHERE (a.range + b.range) % 97 = 0",
        );
        killer.join().unwrap();

        assert!(
            res.is_err(),
            "runaway DuckDB query MUST return Err when cancelled via InterruptHandle"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "interrupted DuckDB query should cancel promptly, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn test_w9_3_spillable_global_and_multi_dc_rewrite_including_empty_input() {
        let tmp = tempdir().unwrap();
        let exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "32MB".into(),
            temp_directory: Some(tmp.path().join("dc_spill")),
            threads: 2,
            preserve_insertion_order: false,
            ..DuckDbConfig::default()
        })
        .unwrap();

        let cols = vec![
            "g".to_string(),
            "a".to_string(),
            "b".to_string(),
            "v".to_string(),
        ];

        // 1. Verify SQL codegen uses 2-stage spillable rewrites (ZERO single-stage COUNT(DISTINCT ...))!
        for q in [
            "* | stats count, dc(a) as da, sum(v) as sv",
            "* | stats count, dc(a) as da, dc(b) as db, avg(v) as av",
            "* | stats count, dc(a) as da, dc(b) as db, min(a) as ma by g",
        ] {
            let plan = parse_and_optimize(q).unwrap();
            let sql = compile_stages_to_duckdb_sql("_scan", &cols, &plan.stages).unwrap();
            assert!(
                !sql.contains("COUNT(DISTINCT"),
                "expected 2-stage spillable rewrite without COUNT(DISTINCT) for `{q}`, got:\n{sql}"
            );
            assert!(
                sql.contains("_dc_stage1"),
                "expected 2-stage `_dc_stage1` subquery for `{q}`, got:\n{sql}"
            );
        }

        // 2. Populated batch parity across global single-dc, global multi-dc, and grouped multi-dc!
        let n = 4_000usize;
        let mut gs = Vec::with_capacity(n);
        let mut as_ = Vec::with_capacity(n);
        let mut bs = Vec::with_capacity(n);
        let mut vs = Vec::with_capacity(n);
        for i in 0..n {
            gs.push(format!("grp-{}", i % 4));
            as_.push(if i % 10 == 0 {
                String::new()
            } else {
                format!("a-{}", i % 100)
            });
            bs.push(if i % 8 == 0 {
                String::new()
            } else {
                format!("b-{}", i % 250)
            });
            vs.push((i % 10) as i64);
        }
        let batch = build_arrow_batch(vec![
            ("g".into(), ColumnBuffer::Utf8(gs)),
            ("a".into(), ColumnBuffer::Utf8(as_)),
            ("b".into(), ColumnBuffer::Utf8(bs)),
            ("v".into(), ColumnBuffer::Int64(vs)),
        ])
        .unwrap();
        let schema = batch.schema();

        // Global single-dc (a has 90 non-empty distinct values: 100 minus multiples of 10!)
        let p_g1 = parse_and_optimize("* | stats count, dc(a) as da, sum(v) as sv").unwrap();
        let r_g1 = exec
            .execute_plan_over_batches(&p_g1, &schema, [batch.clone()], n)
            .unwrap();
        assert_eq!(r_g1.rows.len(), 1);
        assert_eq!(r_g1.rows[0]["count"], json!(4_000));
        assert_eq!(r_g1.rows[0]["da"], json!(90));
        assert_eq!(r_g1.rows[0]["sv"], json!(18_000.0));

        // Global multi-dc (b: i % 8 != 0 -> among 0..250, gcd(8,250)=2 -> even i % 8 == 0 skips 1/4 of even residues,
        // wait: i runs 0..4000 (LCM(8,250)=1000, so every residue r mod 250 hits ALL mod-8 classes of same parity!).
        // Even r has i % 8 in {0,2,4,6} -> at least 3 non-zero mod 8 hits! So ALL 250 distinct b values appear non-empty!)
        let p_g2 =
            parse_and_optimize("* | stats count, dc(a) as da, dc(b) as db, avg(v) as av").unwrap();
        let r_g2 = exec
            .execute_plan_over_batches(&p_g2, &schema, [batch.clone()], n)
            .unwrap();
        assert_eq!(r_g2.rows.len(), 1);
        assert_eq!(r_g2.rows[0]["count"], json!(4_000));
        assert_eq!(r_g2.rows[0]["da"], json!(90));
        assert_eq!(r_g2.rows[0]["db"], json!(250));
        assert_eq!(r_g2.rows[0]["av"], json!(4.5));

        // Grouped multi-dc
        let p_grp =
            parse_and_optimize("* | stats count, dc(a) as da, dc(b) as db by g | sort g").unwrap();
        let r_grp = exec
            .execute_plan_over_batches(&p_grp, &schema, [batch], n)
            .unwrap();
        assert_eq!(r_grp.rows.len(), 4);
        for row in &r_grp.rows {
            assert_eq!(row["count"], json!(1_000));
            assert_eq!(row["db"], json!(125));
        }

        // 3. Empty 0-row input MUST still return 1 row with count=0, da=0, db=0 (not NULL!)
        let empty_batch = build_arrow_batch(vec![
            ("g".into(), ColumnBuffer::Utf8(Vec::new())),
            ("a".into(), ColumnBuffer::Utf8(Vec::new())),
            ("b".into(), ColumnBuffer::Utf8(Vec::new())),
            ("v".into(), ColumnBuffer::Int64(Vec::new())),
        ])
        .unwrap();
        let r_empty1 = exec
            .execute_plan_over_batches(&p_g1, &schema, [empty_batch.clone()], 0)
            .unwrap();
        assert_eq!(r_empty1.rows.len(), 1);
        assert_eq!(r_empty1.rows[0]["count"], json!(0));
        assert_eq!(r_empty1.rows[0]["da"], json!(0));
        assert_eq!(r_empty1.rows[0]["sv"], json!(0.0));

        let r_empty2 = exec
            .execute_plan_over_batches(&p_g2, &schema, [empty_batch], 0)
            .unwrap();
        assert_eq!(r_empty2.rows.len(), 1);
        assert_eq!(r_empty2.rows[0]["count"], json!(0));
        assert_eq!(r_empty2.rows[0]["da"], json!(0));
        assert_eq!(r_empty2.rows[0]["db"], json!(0));
    }

    #[test]
    fn test_w9_3_true_columnar_cold_parquet_compat_and_no_hot_row_cap() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore, MemorySource};
        use crate::storage::writer::{SegmentWriter, WriterConfig};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("cold_cache");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base_ts = 1_760_000_000_000i64;

        // 1. Export a V1_9 cold Parquet segment + a V2_0 cold Parquet segment (with OCSF 2.0 column names!)
        let mut v1_cold_recs = Vec::new();
        for i in 0..5 {
            let payload = json!({
                "class_uid": 1007,
                "status_id": 1,
                "device": { "hostname": format!("cold-v1-{i}") },
                "dst_endpoint": { "domain": "v1.cold.test" },
                "traffic": { "bytes": (i + 1) * 100 },
                "extra_unpromoted": format!("raw-v1-{i}")
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            v1_cold_recs.push(OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: base_ts + i * 1_000,
                ingest_time_ms: base_ts + i * 1_000 + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 11,
                source_type: "sysmon_v1".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        let mut v2_cold_recs = Vec::new();
        for i in 0..5 {
            let payload = json!({
                "class_uid": 1007,
                "status_id": 1,
                "endpoint": { "host": { "hostname": format!("cold-v2-{i}") } },
                "network": { "dst": { "domain": "v2.cold.test" } },
                "traffic": { "bytes": (i + 1) * 100 },
                "extra_unpromoted": format!("raw-v2-{i}")
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            v2_cold_recs.push(OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: base_ts + 20_000 + i * 1_000,
                ingest_time_ms: base_ts + 20_000 + i * 1_000 + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V2_0,
                source_type_id: 12,
                source_type: "sysmon_v2".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        let pq_v1 = export_records_to_parquet_bytes(
            &v1_cold_recs,
            "default",
            &[
                "status_id".into(),
                "device.hostname".into(),
                "dst_endpoint.domain".into(),
                "traffic.bytes".into(),
            ],
            &scratch,
        )
        .unwrap();
        let pq_v2 = export_records_to_parquet_bytes(
            &v2_cold_recs,
            "default",
            &[
                "status_id".into(),
                "endpoint.host.hostname".into(),
                "network.dst.domain".into(),
                "traffic.bytes".into(),
            ],
            &scratch,
        )
        .unwrap();

        store.put("cold/v1.parquet", &pq_v1).unwrap();
        store.put("cold/v2.parquet", &pq_v2).unwrap();

        let make_ref = |id: &str, key: &str, ver: OcsfVersion, stid: u16, stname: &str, bytes: &[u8], min_t: i64, max_t: i64| ColdSegmentRef {
            segment_id: id.into(),
            object_key: key.into(),
            object_uri: format!("s3://bucket/{key}"),
            provider: ColdTierProvider::S3,
            class_uid: 1007,
            ocsf_version: ver,
            min_event_time_ms: min_t,
            max_event_time_ms: max_t,
            row_count: 5,
            raw_wire_bytes: bytes.len() as u64,
            bytes: bytes.len() as u64,
            source_type_ids: vec![stid],
            source_type_names: BTreeMap::from([(stid, stname.into())]),
            source_type_counts: BTreeMap::from([(stid, 5)]),
            tenant_ids: vec!["default".into()],
            sha256: hex_encode(&sha256(bytes)),
            tiered_at_ms: max_t + 10,
            trailer_sha256: None,
        };
        let cold_refs = vec![
            make_ref("c-v1", "cold/v1.parquet", OcsfVersion::V1_9, 11, "sysmon_v1", &pq_v1, base_ts, base_ts + 4_000),
            make_ref("c-v2", "cold/v2.parquet", OcsfVersion::V2_0, 12, "sysmon_v2", &pq_v2, base_ts + 20_000, base_ts + 24_000),
        ];

        // 2. Also build a hot segment with 30 rows, and set `engine.with_result_limit(5)` to prove
        //    federation NEVER truncates hot rows at `result_limit` before DuckDB aggregation!
        let mut hot_recs = Vec::new();
        for i in 0..30 {
            let payload = json!({
                "class_uid": 1007,
                "status_id": 1,
                "device": { "hostname": format!("hot-v1-{i}") },
                "dst_endpoint": { "domain": "hot.test" },
                "traffic": { "bytes": 250 }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            hot_recs.push(OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: base_ts + 50_000 + i * 100,
                ingest_time_ms: base_ts + 50_000 + i * 100 + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 11,
                source_type: "sysmon_v1".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_recs,
            WriterConfig {
                segment_id: "hot-w93".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg = Arc::new(SegmentReader::open_source(Arc::new(MemorySource::new(hot_bytes))).unwrap());

        // Set tiny `result_limit = 5` on engine: previously, pre-scanning hot rows via `engine.execute_plan`
        // would cap hot rows at 5 (or 1,000,000 default) BEFORE `stats`! Now streaming hot Arrow has ZERO cap!
        let engine = QueryEngine::default().with_result_limit(5);

        // Columnar fast path: traffic.bytes > 150 matches 4 rows from c-v1 (200..500 = 1400),
        // 4 rows from c-v2 (200..500 = 1400), and ALL 30 rows from hot_seg (30 * 250 = 7500) -> total 38 rows, 10300 bytes!
        let (col_res, _, cs) = execute_federated_npl(
            &engine,
            r#"class_uid=1007 AND status_id="Success" AND traffic.bytes > 150 | stats count, sum(traffic.bytes) as total_bytes, dc(dst_endpoint.domain) as domains"#,
            &[hot_seg],
            &cold_refs,
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(cs.cold_segments_read, 2);
        assert_eq!(col_res.rows.len(), 1);
        assert_eq!(col_res.rows[0]["count"], json!(38));
        assert_eq!(col_res.rows[0]["total_bytes"], json!(10_300.0));
        assert_eq!(col_res.rows[0]["domains"], json!(3));

        // Prove the columnar fast path read Parquet directly via `read_parquet` with ZERO `_ocsf_json` touch!
        let gen_sql = col_res.generated_sql.as_deref().unwrap_or("");
        assert!(
            gen_sql.contains("read_parquet("),
            "expected direct DuckDB read_parquet SQL, got:\n{gen_sql}"
        );
        assert!(
            !gen_sql.contains("_ocsf_json"),
            "true columnar cold Parquet query MUST NOT read `_ocsf_json`, got:\n{gen_sql}"
        );
        assert!(
            gen_sql.contains("\"traffic.bytes\" > 150"),
            "expected direct Parquet row-group numeric predicate pushdown, got:\n{gen_sql}"
        );

        // Full `SELECT *` path on V2_0 cold Parquet: verifies `eval_json_with_compat` matches V2_0
        // `network.dst.domain`, reconstructs unpromoted `extra_unpromoted`, AND canonicalizes 2.0 column names!
        let engine_full = QueryEngine::default();
        let (star_res, _, _) = execute_federated_npl(
            &engine_full,
            r#"dst_endpoint.domain="v2.cold.test" | sort event_time_ms"#,
            &[],
            &cold_refs,
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(star_res.rows.len(), 5);
        assert_eq!(star_res.rows[0]["device.hostname"], json!("cold-v2-0"));
        assert_eq!(star_res.rows[0]["dst_endpoint.domain"], json!("v2.cold.test"));
        assert_eq!(star_res.rows[0]["extra_unpromoted"], json!("raw-v2-0"));
        assert!(
            !star_res.columns.iter().any(|c| c == "network.dst.domain" || c == "endpoint.host.hostname"),
            "SELECT * over V2_0 cold Parquet must canonicalize column names: {:?}",
            star_res.columns
        );
    }

    #[test]
    fn test_pinned_cold_parquet_read_and_nested_json_array_traversal_in_federated_query() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore, ObjectStore};

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cold-cache");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let base_ts = 1_765_000_000_000i64;

        // Cold Parquet event containing nested object arrays (`file.hashes.value`, `observables.value`, `enrichments.value`).
        let payload = json!({
            "class_uid": 1001,
            "activity_id": 1,
            "device": { "hostname": "wks-array-cold" },
            "file": {
                "name": "dropper.exe",
                "hashes": [
                    { "algorithm_id": 1, "value": "md5-cold-111" },
                    { "algorithm_id": 3, "value": "sha256-cold-deadbeef" }
                ]
            },
            "observables": [
                { "name": "ip", "value": "198.51.100.77" },
                { "name": "hash", "value": "sha256-cold-deadbeef" }
            ],
            "enrichments": [
                { "name": "ti", "value": "apt-cold-match" }
            ]
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms: base_ts,
            ingest_time_ms: base_ts + 5,
            class_uid: 1001,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 11,
            source_type: "edr_file".into(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        let pq_bytes = export_records_to_parquet_bytes(
            &[rec],
            "default",
            &["device.hostname".into()],
            tmp.path(),
        )
        .unwrap();
        store.put("cold/arr.parquet", &pq_bytes).unwrap();

        let cref = ColdSegmentRef {
            segment_id: "c-arr-1".into(),
            object_key: "cold/arr.parquet".into(),
            object_uri: "s3://bucket/cold/arr.parquet".into(),
            provider: ColdTierProvider::S3,
            class_uid: 1001,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: base_ts,
            max_event_time_ms: base_ts,
            row_count: 1,
            raw_wire_bytes: pq_bytes.len() as u64,
            bytes: pq_bytes.len() as u64,
            source_type_ids: vec![11],
            source_type_names: BTreeMap::from([(11, "edr_file".into())]),
            source_type_counts: BTreeMap::from([(11, 1)]),
            tenant_ids: vec!["default".into()],
            sha256: hex_encode(&sha256(&pq_bytes)),
            tiered_at_ms: base_ts + 10,
            trailer_sha256: None,
        };

        // 1. Pinned cold Parquet helper holds pin across read and releases cleanly on Drop.
        let cache = Arc::new(NvmeLruCache::open(&cache_dir, 4 * 1024 * 1024).unwrap());
        let pinned = ensure_cold_parquet_cached_pinned(&cref, store_dyn.as_ref(), &cache).unwrap();
        assert_eq!(cache.active_pin_count(), 1);
        assert!(pinned.path().is_file());
        drop(pinned);
        assert_eq!(cache.active_pin_count(), 0);

        // 2. Cold JSON array traversal matches dotted paths inside `file.hashes.value`, `observables.value`, `enrichments.value`!
        let engine = QueryEngine::default();
        for query in [
            r#"file.hashes.value="sha256-cold-deadbeef""#,
            r#"observables.value="198.51.100.77""#,
            r#"enrichments.value="apt-cold-match""#,
        ] {
            let (res, _, cs) = execute_federated_npl(
                &engine,
                query,
                &[],
                &[cref.clone()],
                Some(&store_dyn),
                &cache_dir,
                &RbacScope::unrestricted(),
            )
            .unwrap();
            assert_eq!(cs.cold_segments_read, 1, "query={query}");
            assert_eq!(res.rows.len(), 1, "cold nested array query MUST match: {query}");
            assert_eq!(res.rows[0]["device.hostname"], json!("wks-array-cold"));
        }

        // 3. Aggregated cold query (`| stats count`) over nested JSON object arrays also matches!
        let (agg_res, _, agg_cs) = execute_federated_npl(
            &engine,
            r#"file.hashes.value="sha256-cold-deadbeef" | stats count"#,
            &[],
            &[cref],
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(agg_cs.cold_segments_read, 1);
        assert_eq!(agg_res.rows.len(), 1);
        assert_eq!(agg_res.rows[0]["count"], json!(1));
    }

    #[test]
    fn f09_f12_gear2_duckdb_strips_nano_where_and_matches_rust_substr() {
        use crate::storage::{MemoryByteReader, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord};

        assert!(is_internal_helper_col("__nano_where_0"));
        assert!(is_internal_helper_col("__nano_where_42"));

        let base_ts = 1_765_000_000_000i64;
        let payload = json!({
            "class_uid": 1007,
            "device": { "hostname": "abcdef" },
            "process": { "name": "CMD.EXE", "cmd_line": "cmd.exe /c echo hi" }
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: mint_uuidv8(base_ts, 1007, 1, 1),
            event_time_ms: base_ts,
            ingest_time_ms: base_ts + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "sysmon".into(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-g2-f09-f12".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let engine = QueryEngine::default();
        let rbac = RbacScope::unrestricted();

        // F-09: `SELECT *` with function-based `| where` + downstream `| sort` must never leak `__nano_where_*`
        let (where_res, _) = engine
            .execute_npl_forced_gear2(
                r#"class_uid=1007 | where lower(process.name)="cmd.exe" AND len(process.cmd_line) > 5 | sort event_time_ms"#,
                &[seg.clone()],
                &rbac,
            )
            .unwrap();
        assert_eq!(where_res.rows.len(), 1);
        assert!(!where_res
            .columns
            .iter()
            .any(|c| c.starts_with("__nano_where_")));
        assert!(!where_res.rows[0]
            .keys()
            .any(|k| k.starts_with("__nano_where_")));

        // F-12: `substr`/`substring` 0-based start matches Rust `npl.rs` while preserving negative offsets
        let substr_q = r#"class_uid=1007 | eval s0=substr(device.hostname, 0, 3), s1=substr(device.hostname, 1, 3), s2=substr(device.hostname, 2, 3), s0_all=substr(device.hostname, 0), s_neg=substr(device.hostname, -2, 2), s_neg_len=substr(device.hostname, 1, -5) | table s0, s1, s2, s0_all, s_neg, s_neg_len"#;
        let (g1_sub, _) = engine.execute_npl(substr_q, &[seg.clone()], &rbac).unwrap();
        let (g2_sub, _) = engine
            .execute_npl_forced_gear2(substr_q, &[seg], &rbac)
            .unwrap();
        assert_eq!(g1_sub.rows.len(), 1);
        assert_eq!(g2_sub.rows.len(), 1);
        for col in ["s0", "s1", "s2", "s0_all", "s_neg", "s_neg_len"] {
            assert_eq!(
                g2_sub.rows[0][col], g1_sub.rows[0][col],
                "Gear-2 DuckDB substr mismatch vs Rust Gear-1 for {col}"
            );
        }
        assert_eq!(g2_sub.rows[0]["s0"], json!("abc"));
        assert_eq!(g2_sub.rows[0]["s1"], json!("abc"));
        assert_eq!(g2_sub.rows[0]["s2"], json!("bcd"));
        assert_eq!(g2_sub.rows[0]["s0_all"], json!("abcdef"));
        assert_eq!(g2_sub.rows[0]["s_neg"], json!("ef"));
        assert_eq!(g2_sub.rows[0]["s_neg_len"], json!(""));
    }

    #[test]
    fn wave_a_gear1_vs_gear2_eval_ci_and_cidr_parity() {
        let now_ms = 1_700_003_661_000i64; // 2023-11-14T23:14:21Z
        let payload = json!({
            "class_uid": 1007,
            "time": now_ms,
            "device": { "hostname": "WEB-PROD-01" },
            "process": { "name": "WMIC.exe", "cmd_line": "hello world" },
            "src_endpoint": { "ip": "10.42.7.9" },
            "dst_endpoint": { "ip": "2001:db8:abcd::42" },
            "http_request": { "url": { "url_string": "https://sub.evil.example.org:8443/path?a=b c" } }
        });
        let rec = OcsfRecord {
            id: crate::types::mint_uuidv8(now_ms, 1007, 7, 1),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "sysmon".into(),
            wire_bytes: payload.to_string().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-wave-a-parity".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap(),
        );
        let engine = QueryEngine::default();
        let rbac = RbacScope::unrestricted();

        // 1. Gear-1 vs Gear-2 exact parity across all new eval functions!
        let eval_q = r#"class_uid=1007 AND process.name="wmic.exe" AND src_endpoint.ip="10.0.0.0/8" AND dst_endpoint.ip="2001:db8::/32" | eval
            ent_zero=entropy("aaaa"),
            ent_two=round(entropy("abcd"), 4),
            b64e=base64_encode(process.cmd_line),
            b64d=base64_decode("aGVsbG8gd29ybGQ="),
            hexd=hex_decode("0x68656c6c6f"),
            rev=reverse("stressed"),
            tld=extract_tld(http_request.url.url_string),
            dom=extract_domain(http_request.url.url_string),
            priv_src=is_rfc1918(src_endpoint.ip),
            priv_pub=is_rfc1918("8.8.8.8"),
            priv_ll=is_rfc1918("169.254.1.1"),
            v4=ip_version(src_endpoint.ip),
            v6=ip_version(dst_endpoint.ip),
            v0=ip_version("not_ip"),
            sq=sqrt(81),
            pw=pow(2, 10),
            ln_e=round(log(2.718281828459045), 6),
            l10=round(log10(1000), 6),
            tl=tolong("42.9"),
            df=defang("http://evil.com/a.exe"),
            ue=urlencode("a b/c&d"),
            ud=urldecode("a%20b%2Fc%26d"),
            dt_hr=date_trunc("hour", event_time_ms),
            dp_hr=date_part("hour", event_time_ms),
            dp_yr=date_part("year", event_time_ms),
            sf=strftime(event_time_ms, "%Y-%m-%d %H:%M"),
            sp=strptime("2023-11-14 23:14:21", "%Y-%m-%d %H:%M:%S"),
            ci_eq=(process.name == "wmic.exe"),
            ci_in=in(process.name, "cmd.exe", "wmic.exe"),
            cidr_fn=cidrmatch("10.42.0.0/16", src_endpoint.ip),
            cidr_v6_fn=cidr_match(dst_endpoint.ip, "2001:db8::/32")
            | table ent_zero, ent_two, b64e, b64d, hexd, rev, tld, dom, priv_src, priv_pub, priv_ll, v4, v6, v0, sq, pw, ln_e, l10, tl, df, ue, ud, dt_hr, dp_hr, dp_yr, sf, sp, ci_eq, ci_in, cidr_fn, cidr_v6_fn"#;

        let (g1, _) = engine.execute_npl(eval_q, &[seg.clone()], &rbac).unwrap();
        let (g2, _) = engine
            .execute_npl_forced_gear2(eval_q, &[seg.clone()], &rbac)
            .unwrap();
        assert_eq!(g1.rows.len(), 1);
        assert_eq!(g2.rows.len(), 1);
        for col in [
            "b64e", "b64d", "hexd", "rev", "tld", "dom", "priv_src", "priv_pub", "priv_ll",
            "v4", "v6", "v0", "tl", "df", "ue", "ud", "dt_hr", "sf", "ci_eq", "ci_in",
            "cidr_fn", "cidr_v6_fn",
        ] {
            assert_eq!(g2.rows[0][col], g1.rows[0][col], "Gear-1 vs Gear-2 mismatch on {col}");
        }
        for num_col in ["ent_zero", "ent_two", "sq", "pw", "ln_e", "l10", "dp_hr", "dp_yr", "sp"] {
            let a = g1.rows[0][num_col].as_f64().unwrap();
            let b = g2.rows[0][num_col].as_f64().unwrap();
            assert!((a - b).abs() < 1e-6, "Gear-1 ({a}) vs Gear-2 ({b}) numeric mismatch on {num_col}");
        }
        assert_eq!(g2.rows[0]["b64e"], json!("aGVsbG8gd29ybGQ="));
        assert_eq!(g2.rows[0]["hexd"], json!("hello"));
        assert_eq!(g2.rows[0]["tld"], json!("org"));
        assert_eq!(g2.rows[0]["ue"], json!("a%20b%2Fc%26d"));
        assert_eq!(g2.rows[0]["ud"], json!("a b/c&d"));
        assert_eq!(g2.rows[0]["dt_hr"], json!("2023-11-14T23:00:00Z"));
        assert_eq!(g2.rows[0]["sf"], json!("2023-11-14 23:14"));

        // 2. Verify Gear-2 SQL filter parity on IPv4 & IPv6 CIDR (incl. non-nibble IPv6 /33 boundary!)
        let cidr_docs = vec![
            json!({ "src_endpoint": { "ip": "10.1.2.3" }, "dst_endpoint": { "ip": "2001:db8:7fff::1" }, "process": { "name": "WMIC.exe" } }),
            json!({ "src_endpoint": { "ip": "192.168.1.5" }, "dst_endpoint": { "ip": "2001:db8:8000::1" }, "process": { "name": "cmd.exe" } }),
        ];
        for pred in [
            FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Eq, value: "10.0.0.0/8".into() },
            FilterExpr::Compare { field: "src_endpoint.ip".into(), op: CmpOp::Neq, value: "10.0.0.0/8".into() },
            FilterExpr::Compare { field: "dst_endpoint.ip".into(), op: CmpOp::Eq, value: "2001:db8::/33".into() },
            FilterExpr::Compare { field: "dst_endpoint.ip".into(), op: CmpOp::Eq, value: "2001:db8:8000::/33".into() },
            FilterExpr::Compare { field: "process.name".into(), op: CmpOp::Eq, value: "wmic.exe".into() },
        ] {
            let cf = CiCompiledFilter::compile(&pred).unwrap();
            let rust_hits: Vec<u32> = cidr_docs
                .iter()
                .enumerate()
                .filter_map(|(i, d)| cf.eval_json(d).then_some(i as u32))
                .collect();
            let duck_hits = eval_filter_in_duckdb(&pred, &cidr_docs).unwrap();
            assert_eq!(rust_hits, duck_hits, "CIDR/CI drift on {pred:?}");
        }
    }

    #[test]
    fn r3_duckdb_gate_keeps_a_share_for_other_tenants() {
        // 1. Work-conserving: a lone tenant can burst above `per_tenant_cap()` to fill idle slots.
        let gate = Arc::new(DuckDbConcurrencyGate::new(6));
        assert_eq!(gate.per_tenant_cap(), 5);
        let mut held: Vec<_> = (0..5)
            .map(|_| gate.try_acquire_for(Some("a")).expect("a"))
            .collect();
        let burst = gate
            .try_acquire_for(Some("a"))
            .expect("lone tenant bursts into idle 6th slot");
        assert!(gate.try_acquire_for(Some("a")).is_none(), "gate full at 6");
        drop(burst);
        drop(held);
        assert_eq!(gate.active_count(), 0);

        // 2. Fairness engages immediately when a sibling tenant is active (`max=8, cap=6`):
        //    `a` holds 6 and `b` holds 1 (7 active, 1 free) -> `a` is blocked at cap 6 while
        //    `b` (or `c`) can take the remaining 8th slot.
        let gate8 = Arc::new(DuckDbConcurrencyGate::new(8));
        assert_eq!(gate8.per_tenant_cap(), 6);
        held = (0..6)
            .map(|_| gate8.try_acquire_for(Some("a")).expect("a"))
            .collect();
        let b = gate8.try_acquire_for(Some("b")).expect("b gets slot 7");
        assert!(
            gate8.try_acquire_for(Some("a")).is_none(),
            "a is capped at 6 while sibling b is active"
        );
        let err = gate8
            .acquire_timeout_for(Some("a"), Duration::from_millis(30), None)
            .err()
            .expect("a waits at its share while sibling b is active");
        assert!(err.to_string().contains("timed out"));
        let c = gate8
            .try_acquire_for(Some("c"))
            .expect("sibling c can still acquire the 8th slot");
        assert!(gate8.try_acquire_for(Some("d")).is_none(), "gate full");
        drop(c);
        drop(b);
        // Once all siblings leave, lone tenant `a` can burst immediately again.
        let a_burst = gate8
            .try_acquire_for(Some("a"))
            .expect("lone tenant a bursts once siblings drop");
        drop(a_burst);
        drop(held);
        assert_eq!(gate8.active_count(), 0);
    }

    #[test]
    fn test_heavy_duckdb_concurrency_gate_is_isolated_from_global_gate() {
        let interactive = global_duckdb_concurrency_gate();
        let heavy = heavy_duckdb_concurrency_gate();
        assert!(!Arc::ptr_eq(interactive, heavy));
        assert!(heavy.max_concurrent() >= 1);

        // Exhaust a dedicated pair of interactive & heavy gates to prove complete isolation
        // without blocking parallel tests on the process-wide singletons.
        let int_gate = Arc::new(DuckDbConcurrencyGate::new(2));
        let hvy_gate = Arc::new(DuckDbConcurrencyGate::new(DEFAULT_MAX_HEAVY_DUCKDB));
        assert_eq!(hvy_gate.max_concurrent(), 2);

        let _p1 = int_gate.try_acquire().expect("slot 1");
        let _p2 = int_gate.try_acquire().expect("slot 2");
        assert!(int_gate.try_acquire().is_none(), "interactive gate saturated");
        // Heavy gate remains completely unaffected while interactive gate is saturated!
        let _h1 = hvy_gate.try_acquire().expect("heavy slot 1");
        let _h2 = hvy_gate.try_acquire().expect("heavy slot 2");
        assert!(hvy_gate.try_acquire().is_none(), "heavy gate saturated at 2");
    }

    #[test]
    fn test_read_cold_parquet_records_limited_pushes_limit_and_enforces_rbac() {
        let tmp = tempfile::tempdir().unwrap();
        let base_ms = 1_765_000_000_000i64;
        let mut recs = Vec::with_capacity(60);
        for i in 0..60u64 {
            let denied = i % 2 == 0;
            let st_id: u16 = if denied { 99 } else { 7 };
            let st_name = if denied { "audit" } else { "sysmon" };
            let payload = json!({
                "class_uid": 1007,
                "time": base_ms + (i as i64) * 1000,
                "device": { "hostname": format!("host-{i}") },
                "unmapped": { "sample_idx": i }
            });
            recs.push(OcsfRecord {
                id: crate::types::mint_uuidv8(base_ms + (i as i64) * 1000, 1007, st_id, i + 1),
                event_time_ms: base_ms + (i as i64) * 1000,
                ingest_time_ms: base_ms + (i as i64) * 1000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: st_name.to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "cold-limit-seg".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        let parquet_bytes = export_segment_to_parquet_bytes(&seg, tmp.path()).unwrap();
        let parquet_path = tmp.path().join("cold-limit-seg.parquet");
        std::fs::write(&parquet_path, &parquet_bytes).unwrap();

        let rbac = RbacScope {
            tenant_id: None,
            allowed_source_type_ids: None,
            denied_source_type_ids: vec![99],
            segment_row_masks: None,
        };
        let zero = read_cold_parquet_records_limited(&parquet_path, (None, None), &rbac, Some(0))
            .unwrap();
        assert!(zero.is_empty());

        let limited =
            read_cold_parquet_records_limited(&parquet_path, (None, None), &rbac, Some(10))
                .unwrap();
        assert_eq!(limited.len(), 10);
        assert!(limited.iter().all(|r| r.source_type_id == 7));

        let all = read_cold_parquet_records_limited(&parquet_path, (None, None), &rbac, None)
            .unwrap();
        assert_eq!(all.len(), 30);
        assert!(all.iter().all(|r| r.source_type_id == 7));
    }

    #[test]
    fn nan_6092_duckdb_connection_pool_reuse_reset_lane_isolation_and_dirty_discard() {
        let pool = DuckDbConnectionPool::new(4);
        let interactive_cfg = DuckDbConfig {
            memory_limit: "256MB".to_string(),
            temp_directory: None,
            max_temp_directory_size: "1GB".to_string(),
            threads: 2,
            preserve_insertion_order: false,
        };
        let heavy_cfg = DuckDbConfig {
            memory_limit: "512MB".to_string(),
            temp_directory: None,
            max_temp_directory_size: "2GB".to_string(),
            threads: 4,
            preserve_insertion_order: false,
        };

        // 1. First borrow is a miss; create regular + temp tables & views, verify `window_self_join` disabled.
        {
            let lease = pool.acquire_stream(interactive_cfg.clone()).unwrap();
            let disabled: String = lease
                .executor()
                .connection()
                .query_row(
                    "SELECT current_setting('disabled_optimizers')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                disabled.contains("window_self_join"),
                "stream-VTab pooled conn must keep window_self_join disabled, got `{disabled}`"
            );
            lease
                .executor()
                .connection()
                .execute_batch(
                    "CREATE TABLE leaked_tbl (x INT); \
                     CREATE TEMP TABLE leaked_temp_tbl (y INT); \
                     CREATE VIEW leaked_view AS SELECT 1 AS a; \
                     CREATE TEMP VIEW leaked_temp_view AS SELECT 2 AS b;",
                )
                .unwrap();
        }
        let s1 = pool.stats();
        assert_eq!(s1.misses, 1);
        assert_eq!(s1.hits, 0);
        assert_eq!(s1.returned, 1);
        assert_eq!(s1.idle_count, 1);

        // 2. Second borrow with same config MUST reuse the pooled connection AND have 0 leaked tables/views!
        {
            let lease = pool.acquire_stream(interactive_cfg.clone()).unwrap();
            let user_tables: i64 = lease
                .executor()
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM duckdb_tables() WHERE NOT internal",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let user_views: i64 = lease
                .executor()
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM duckdb_views() WHERE NOT internal",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(user_tables, 0, "pooled conn must drop tables between borrows");
            assert_eq!(user_views, 0, "pooled conn must drop temp/main views between borrows");
            // Still keeps `window_self_join` disabled across reuse!
            let disabled: String = lease
                .executor()
                .connection()
                .query_row(
                    "SELECT current_setting('disabled_optimizers')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(disabled.contains("window_self_join"));
        }
        let s2 = pool.stats();
        assert_eq!(s2.hits, 1);
        assert_eq!(s2.misses, 1);
        assert_eq!(s2.returned, 2);

        // 3. Heavy config does NOT reuse the Interactive connection (strict config isolation!).
        {
            let _heavy_lease = pool.acquire_stream(heavy_cfg.clone()).unwrap();
        }
        let s3 = pool.stats();
        assert_eq!(s3.misses, 2, "heavy config must open its own distinct executor");
        assert_eq!(s3.idle_count, 2);

        // 4. Dirty / cancelled / errored connections are discarded instead of returned to the pool!
        {
            let lease = pool.acquire_stream(interactive_cfg.clone()).unwrap();
            let dirty_flag = lease.dirty_flag();
            let ih = lease.executor().interrupt_handle();
            dirty_flag.store(true, Ordering::Release);
            ih.interrupt();
            assert!(lease.is_dirty());
        }
        let s4 = pool.stats();
        assert_eq!(s4.hits, 2);
        assert_eq!(s4.discarded, 1, "cancelled/dirty conn must be discarded");
        assert_eq!(s4.idle_count, 1, "only heavy conn remains idle after interactive discard");

        // 5. Concurrent sequential/parallel reuse across threads stays safe & bounded.
        let shared_pool = Arc::new(DuckDbConnectionPool::new(3));
        std::thread::scope(|sc| {
            for t in 0..6u64 {
                let p = Arc::clone(&shared_pool);
                let cfg = interactive_cfg.clone();
                sc.spawn(move || {
                    for iter in 0..4u64 {
                        let lease = p.acquire_stream(cfg.clone()).unwrap();
                        let val: i64 = lease
                            .executor()
                            .connection()
                            .query_row(
                                &format!("SELECT {} + {}", t, iter),
                                [],
                                |r| r.get(0),
                            )
                            .unwrap();
                        assert_eq!(val, (t + iter) as i64);
                    }
                });
            }
        });
        let cs = shared_pool.stats();
        assert_eq!(cs.hits + cs.misses, 24);
        assert!(cs.hits > 0, "concurrent pool must reuse connections: {cs:?}");
        assert!(cs.idle_count <= 3, "idle count must stay <= max_idle: {cs:?}");
        assert_eq!(cs.discarded, 0);

        // 6. Global interactive and heavy pools are strictly separate instances.
        assert!(!std::ptr::eq(interactive_duckdb_pool(), heavy_duckdb_pool()));
        assert!(!std::ptr::eq(
            interactive_duckdb_pool(),
            cold_parquet_duckdb_pool()
        ));
    }

    #[test]
    fn test_pooled_duckdb_conn_discards_during_panic_unwind() {
        let pool = DuckDbConnectionPool::new(2);
        let cfg = DuckDbConfig::default();

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _lease = pool.acquire_stream(cfg.clone()).unwrap();
            panic!("simulated panic while holding PooledDuckDbConn");
        }));
        assert!(panic_res.is_err());

        let st = pool.stats();
        assert_eq!(
            st.discarded, 1,
            "PooledDuckDbConn dropped during panic unwind must be discarded without SQL reset"
        );
        assert_eq!(st.idle_count, 0);
        assert_eq!(st.returned, 0);
    }

    #[test]
    fn a3_1_duckdb_concurrency_gate_acquire_timeout_and_cancel() {
        let gate = Arc::new(DuckDbConcurrencyGate::new(1));
        let _held = gate.acquire();

        // 1. Timeout fails cleanly instead of blocking forever.
        let t0 = Instant::now();
        let err = gate
            .acquire_timeout(Duration::from_millis(60), None)
            .err()
            .expect("saturated gate must time out");
        assert!(err.to_string().contains("timed out"), "unexpected err: {err}");
        assert!(t0.elapsed() >= Duration::from_millis(45));

        // 2. Cancellation wakes wait promptly without waiting for full timeout.
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let waiter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            cancel_bg.store(true, Ordering::Release);
        });
        let t1 = Instant::now();
        let err_c = gate
            .acquire_timeout(Duration::from_secs(5), Some(cancel.as_ref()))
            .err()
            .expect("cancelled wait must return Err");
        waiter.join().unwrap();
        assert!(err_c.to_string().contains("cancelled"), "unexpected err: {err_c}");
        assert!(
            t1.elapsed() < Duration::from_secs(1),
            "cancellation should wake well before 5s timeout, took {:?}",
            t1.elapsed()
        );
    }

    #[test]
    fn fp7_duckdb_connection_pool_evicts_idle_connections_after_ttl() {
        assert_eq!(DEFAULT_DUCKDB_IDLE_TTL_SECS, 60);
        let pool = DuckDbConnectionPool::with_idle_ttl(4, Duration::from_millis(45));
        assert_eq!(pool.idle_ttl(), Duration::from_millis(45));
        let cfg = DuckDbConfig::default();

        // 1. Fresh acquire + return -> immediate reuse hits cache (0 idle evictions).
        {
            let _c1 = pool.acquire_stream(cfg.clone()).unwrap();
        }
        assert_eq!(pool.stats().idle_count, 1);
        {
            let _c2 = pool.acquire_stream(cfg.clone()).unwrap();
        }
        let st = pool.stats();
        assert_eq!(st.hits, 1);
        assert_eq!(st.misses, 1);
        assert_eq!(st.evicted_idle, 0);
        assert_eq!(st.idle_count, 1);

        // 2. After idle TTL elapses, explicit `evict_expired()` reclaims the idle DuckDB arena.
        std::thread::sleep(Duration::from_millis(65));
        assert_eq!(pool.evict_expired(), 1);
        let st = pool.stats();
        assert_eq!(st.idle_count, 0);
        assert_eq!(st.evicted_idle, 1);

        // 3. Lazy eviction on acquire also evicts expired entries before matching.
        {
            let _c3 = pool.acquire_stream(cfg.clone()).unwrap();
        }
        assert_eq!(pool.stats().idle_count, 1);
        std::thread::sleep(Duration::from_millis(65));
        {
            let _c4 = pool.acquire_stream(cfg).unwrap();
        }
        let st = pool.stats();
        assert_eq!(st.evicted_idle, 2);
        assert_eq!(st.misses, 3);
        assert_eq!(st.hits, 1);
    }

    #[tokio::test]
    async fn fp11_duckdb_concurrency_gate_async_shares_slots_with_sync_and_enforces_tenant_timeout_cancel() {
        let gate = Arc::new(DuckDbConcurrencyGate::new(2));

        // 1. Sync + async share the exact same max_concurrent slots.
        let p_sync = gate.acquire();
        let p_async = gate.acquire_async().await;
        assert_eq!(gate.active_count(), 2);
        assert!(gate.try_acquire().is_none(), "gate must be saturated at 2");

        // Spawn an async waiter that must wake as soon as the sync permit drops.
        let g_wait = Arc::clone(&gate);
        let waiter = tokio::spawn(async move {
            let permit = g_wait.acquire_async().await;
            assert_eq!(g_wait.active_count(), 2);
            permit
        });
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!waiter.is_finished(), "waiter must stay parked while saturated");

        drop(p_sync);
        let p_woken = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("async waiter must wake promptly on sync permit drop")
            .unwrap();
        assert!(gate.total_waits() >= 1);
        drop(p_async);
        drop(p_woken);
        assert_eq!(gate.active_count(), 0);

        // 2. Work-conserving per-tenant cap across async callers (`max=2` => cap=1):
        //    - Lone `tenant-a` bursts into BOTH slots so 4 GiB / 2-slot single-tenant nodes
        //      never waste 50% of DuckDB capacity.
        //    - The instant `tenant-b` queues behind `tenant-a` (even behind an earlier queued
        //      `tenant-a` waiter!), releasing 1 slot hands it to `tenant-b` immediately and keeps
        //      `tenant-a` capped at `per_tenant_cap() == 1`.
        let p_a1 = gate.acquire_for_async(Some("tenant-a")).await;
        let p_a2 = gate
            .acquire_timeout_for_async(Some("tenant-a"), Duration::from_millis(100), None)
            .await
            .expect("lone tenant-a must burst to max_concurrent=2");
        assert_eq!(gate.active_count(), 2);

        // Enqueue `tenant-a` FIRST, then `tenant-b` SECOND while saturated.
        let g_a3 = Arc::clone(&gate);
        let a_waiter = tokio::spawn(async move {
            g_a3.acquire_timeout_for_async(Some("tenant-a"), Duration::from_millis(200), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let g_b1 = Arc::clone(&gate);
        let b_waiter = tokio::spawn(async move {
            g_b1.acquire_timeout_for_async(Some("tenant-b"), Duration::from_millis(400), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Dropping 1 `tenant-a` permit MUST wake `tenant-b` (fairness), NOT `a_waiter`!
        drop(p_a2);
        let p_b1 = tokio::time::timeout(Duration::from_secs(1), b_waiter)
            .await
            .expect("tenant-b must acquire freed slot promptly")
            .unwrap()
            .expect("tenant-b permit");
        // While `tenant-a` holds 1 and `tenant-b` holds 1, `a_waiter` stays blocked and times out.
        let a_timeout = a_waiter.await.unwrap();
        assert!(
            a_timeout.is_err(),
            "tenant-a exceeding per_tenant_cap while sibling tenant-b is active/waiting must block"
        );
        drop(p_b1);
        drop(p_a1);
        assert_eq!(gate.active_count(), 0);

        // 2b. Dropping a sibling tenant that unlocks >= 2 work-conserving burst slots
        //     simultaneously MUST chain-wake ALL eligible waiters (no lost wakeup on A8!).
        let gate8 = Arc::new(DuckDbConcurrencyGate::new(8));
        let a_six: Vec<_> = (0..6)
            .map(|_| gate8.try_acquire_for(Some("tenant-a")).unwrap())
            .collect();
        let b_one = gate8.try_acquire_for(Some("tenant-b")).unwrap();
        let g8_a7 = Arc::clone(&gate8);
        let a7_waiter = tokio::spawn(async move {
            g8_a7
                .acquire_timeout_for_async(Some("tenant-a"), Duration::from_secs(1), None)
                .await
        });
        let g8_a8 = Arc::clone(&gate8);
        let a8_waiter = tokio::spawn(async move {
            g8_a8
                .acquire_timeout_for_async(Some("tenant-a"), Duration::from_secs(1), None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            !a7_waiter.is_finished() && !a8_waiter.is_finished(),
            "tenant-a must wait at cap=6 while sibling tenant-b is active"
        );
        drop(b_one);
        let p_a7 = tokio::time::timeout(Duration::from_secs(1), a7_waiter)
            .await
            .expect("tenant-a A7 must wake promptly once sibling tenant-b releases")
            .unwrap()
            .expect("tenant-a 7th permit");
        let p_a8 = tokio::time::timeout(Duration::from_secs(1), a8_waiter)
            .await
            .expect("tenant-a A8 must chain-wake immediately without stalling on idle slot")
            .unwrap()
            .expect("tenant-a 8th permit");
        assert_eq!(gate8.active_count(), 8);
        drop(p_a8);
        drop(p_a7);
        drop(a_six);
        assert_eq!(gate8.active_count(), 0);

        // 3. Cancellation wakes `acquire_timeout_async` promptly and leaks 0 slots.
        let p_hold1 = gate.acquire_async().await;
        let p_hold2 = gate.acquire_async().await;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            cancel_bg.store(true, Ordering::Release);
        });
        let t0 = Instant::now();
        let err = gate
            .acquire_timeout_async(Duration::from_secs(5), Some(cancel.as_ref()))
            .await
            .err()
            .expect("cancelled async acquire must error");
        assert!(err.to_string().contains("cancelled"));
        assert!(t0.elapsed() < Duration::from_secs(1));
        drop(p_hold1);
        drop(p_hold2);
        assert_eq!(gate.active_count(), 0);

        // 4. Opus M1: Fair FIFO wakeup forwarding — cancelling a head-of-line waiter after a slot
        //    release never stalls subsequent queued waiters, and a tenant-blocked head waiter never
        //    blocks an eligible second tenant behind it!
        let g1 = Arc::new(DuckDbConcurrencyGate::new(2));
        let p_a = g1.acquire_for_async(Some("tenant-a")).await;
        let p_other = g1.acquire_for_async(Some("tenant-c")).await;
        let g_ta = Arc::clone(&g1);
        let w_ta = tokio::spawn(async move { g_ta.acquire_for_async(Some("tenant-a")).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let g_tb = Arc::clone(&g1);
        let w_tb = tokio::spawn(async move { g_tb.acquire_for_async(Some("tenant-b")).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Releasing tenant-c leaves tenant-a still at cap (1/1), so tenant-b MUST wake directly!
        drop(p_other);
        let p_b = tokio::time::timeout(Duration::from_secs(1), w_tb)
            .await
            .expect("eligible second tenant must wake past tenant-capped head waiter")
            .unwrap();
        // Cancel w_ta cleanly while still waiting, then ensure a third waiter wakes when p_a drops.
        w_ta.abort();
        let _ = w_ta.await;
        let g_tc = Arc::clone(&g1);
        let w_tc = tokio::spawn(async move { g_tc.acquire_for_async(Some("tenant-c")).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(p_a);
        let p_c = tokio::time::timeout(Duration::from_secs(1), w_tc)
            .await
            .expect("subsequent waiter must wake cleanly after cancelled waiter")
            .unwrap();
        drop(p_b);
        drop(p_c);
        assert_eq!(g1.active_count(), 0);

        // 5. Opus L3: Duration::MAX timeout never panics on Instant::checked_add.
        let p_max_async = g1
            .acquire_timeout_async(Duration::MAX, None)
            .await
            .expect("Duration::MAX async acquire must succeed without panic");
        drop(p_max_async);
        let p_max_sync = g1
            .acquire_timeout(Duration::MAX, None)
            .expect("Duration::MAX sync acquire must succeed without panic");
        drop(p_max_sync);
    }

    #[test]
    fn a3_6_gear2_dedup_is_deterministic_newest_event_time() {
        let schema = Arc::new(Schema::new(vec![
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("_id", DataType::Utf8, false),
            Field::new("src_endpoint.ip", DataType::Utf8, false),
            Field::new("device.hostname", DataType::Utf8, false),
        ]));
        let rb = build_arrow_batch(vec![
            ("event_time_ms".into(), ColumnBuffer::Int64(vec![100, 300, 200, 500, 400])),
            (
                "_id".into(),
                ColumnBuffer::Utf8(vec![
                    "id-1".into(),
                    "id-3".into(),
                    "id-2".into(),
                    "id-5".into(),
                    "id-4".into(),
                ]),
            ),
            (
                "src_endpoint.ip".into(),
                ColumnBuffer::Utf8(vec![
                    "10.0.0.1".into(),
                    "10.0.0.1".into(),
                    "10.0.0.1".into(),
                    "10.0.0.2".into(),
                    "10.0.0.2".into(),
                ]),
            ),
            (
                "device.hostname".into(),
                ColumnBuffer::Utf8(vec![
                    "old-a".into(),
                    "newest-a".into(),
                    "mid-a".into(),
                    "newest-b".into(),
                    "old-b".into(),
                ]),
            ),
        ])
        .unwrap();

        let plan = parse_and_optimize(r#"* | dedup src_endpoint.ip"#).unwrap();
        let cfg = DuckDbConfig {
            threads: 4,
            preserve_insertion_order: false,
            ..DuckDbConfig::default()
        };
        let exec = DuckDbExecutor::open(cfg).unwrap();
        for _ in 0..5 {
            let res = exec
                .execute_plan_over_batches(&plan, &schema, vec![rb.clone()], 5)
                .unwrap();
            assert_eq!(res.rows.len(), 2);
            let mut by_ip: BTreeMap<String, String> = BTreeMap::new();
            for row in res.rows {
                by_ip.insert(
                    row["src_endpoint.ip"].as_str().unwrap().to_string(),
                    row["device.hostname"].as_str().unwrap().to_string(),
                );
            }
            assert_eq!(by_ip.get("10.0.0.1").map(String::as_str), Some("newest-a"));
            assert_eq!(by_ip.get("10.0.0.2").map(String::as_str), Some("newest-b"));
        }
    }

    #[test]
    fn a9_1_duckdb_defense_in_depth_lockdown_and_scoped_allowed_directories() {
        // 1. Standard & sandboxed executors lock configuration, disable extensions, and reject non-SELECT.
        let exec = DuckDbExecutor::open_sandboxed(DuckDbConfig::default()).unwrap();
        assert!(exec.query_arrow_batches_limited("SELECT 1 AS ok", 10).is_ok());
        assert!(exec.query_arrow_batches_limited("SET enable_external_access = true", 10).is_err());
        assert!(exec.query_arrow_batches_limited("COPY (SELECT 1) TO '/tmp/evil.csv'", 10).is_err());
        assert!(exec.query_arrow_batches_limited("ATTACH '/tmp/evil.duckdb' AS e", 10).is_err());
        assert!(exec.query_arrow_batches_limited("SELECT 1; SELECT 2", 10).is_err());
        assert!(exec.query_arrow_batches("SET enable_external_access = true").is_err());
        // Agent Lane compatibility: idempotent `SET lock_configuration = true` and `CREATE OR REPLACE VIEW`.
        assert!(exec.query_arrow_batches("SET lock_configuration = true").is_ok());
        // Direct connection check proves `lock_configuration = true` & extensions are disabled inside DuckDB.
        assert!(exec.connection().execute_batch("SET enable_external_access = true;").is_err());
        let autoinstall: String = exec
            .connection()
            .query_row(
                "SELECT value FROM duckdb_settings() WHERE name = 'autoinstall_known_extensions'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(autoinstall, "false");
        let autoload: String = exec
            .connection()
            .query_row(
                "SELECT value FROM duckdb_settings() WHERE name = 'autoload_known_extensions'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(autoload, "false");
        let locked: String = exec
            .connection()
            .query_row(
                "SELECT value FROM duckdb_settings() WHERE name = 'lock_configuration'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(locked, "true");

        // 2. Federated Parquet connection scoped strictly to `allowed_dir` allows `read_parquet`
        //    inside `allowed_dir` while rejecting outside paths, `/etc/passwd`, `COPY`, and `ATTACH`!
        let allowed_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let sample_rec = OcsfRecord {
            id: crate::types::mint_uuidv8(1_767_500_000_000, 3002, 1, 1),
            event_time_ms: 1_767_500_000_000,
            ingest_time_ms: 1_767_500_000_000,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "auth".to_string(),
            payload: json!({
                "class_uid": 3002,
                "user": { "name": "alice" }
            }),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        };
        let pq_bytes = export_records_to_parquet_bytes(
            &[sample_rec],
            "t1",
            &["user.name".to_string()],
            allowed_dir.path(),
        )
        .expect("locked-down Parquet exporter must succeed inside scratch_dir");
        let allowed_pq = allowed_dir.path().join("cold.parquet");
        let outside_pq = outside_dir.path().join("outside.parquet");
        std::fs::write(&allowed_pq, &pq_bytes).unwrap();
        std::fs::write(&outside_pq, &pq_bytes).unwrap();

        let fed = DuckDbExecutor::open_for_federated_parquet(
            DuckDbConfig::default(),
            &[allowed_dir.path().to_path_buf()],
        )
        .unwrap();

        // Reading inside allowed_dir MUST succeed!
        let ok_sql = format!(
            "SELECT COUNT(*) FROM read_parquet({})",
            sql_string_lit(&allowed_pq.to_string_lossy())
        );
        let cnt: i64 = fed.connection().query_row(&ok_sql, [], |r| r.get(0)).unwrap();
        assert_eq!(cnt, 1, "read_parquet inside allowed_directories must succeed");

        // Reading outside allowed_dir or `/etc/passwd` MUST fail!
        let outside_sql = format!(
            "SELECT COUNT(*) FROM read_parquet({})",
            sql_string_lit(&outside_pq.to_string_lossy())
        );
        assert!(
            fed.connection().query_row(&outside_sql, [], |r| r.get::<_, i64>(0)).is_err(),
            "read_parquet outside allowed_directories MUST be blocked"
        );
        assert!(
            fed.connection()
                .execute_batch("SELECT * FROM read_csv('/etc/passwd');")
                .is_err(),
            "read_csv('/etc/passwd') MUST be blocked on federated Parquet connection"
        );
        assert!(
            fed.connection()
                .execute_batch(&format!(
                    "ATTACH {} AS evil;",
                    sql_string_lit(&outside_dir.path().join("evil.duckdb").to_string_lossy())
                ))
                .is_err(),
            "ATTACH outside allowed_directories MUST be blocked"
        );
        assert!(
            fed.connection()
                .execute_batch(&format!(
                    "COPY (SELECT 1) TO {};",
                    sql_string_lit(&outside_dir.path().join("exfil.parquet").to_string_lossy())
                ))
                .is_err(),
            "COPY outside allowed_directories MUST be blocked"
        );
        assert!(
            fed.connection()
                .execute_batch("SET enable_external_access = true;")
                .is_err(),
            "lock_configuration MUST prevent weakening federated Parquet security"
        );
    }

    #[test]
    fn test_a2_6_streaming_bounded_cold_parquet_reads_and_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let base_ts = 1_760_800_000_000i64;
        let mut records = Vec::new();
        for i in 0..40usize {
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("cold-host-{i:02}") },
                "user": { "name": format!("cold-user-{i:02}") },
                "message": format!("cold event payload {} {}", i, "x".repeat(256)),
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            records.push(OcsfRecord {
                id: crate::types::mint_uuidv8(base_ts + (i as i64) * 1_000, 1007, 1, (i + 1) as u64),
                event_time_ms: base_ts + (i as i64) * 1_000,
                ingest_time_ms: base_ts + (i as i64) * 1_000 + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        let pq_bytes = export_records_to_parquet_bytes(
            &records,
            "tenant-cold",
            &["device.hostname".to_string(), "user.name".to_string()],
            tmp.path(),
        )
        .unwrap();
        let pq_path = tmp.path().join("cold_a26.parquet");
        std::fs::write(&pq_path, &pq_bytes).unwrap();

        let rbac = RbacScope {
            tenant_id: Some("tenant-cold".to_string()),
            ..RbacScope::default()
        };

        // 1. Row cap hit -> returns exact `max_rows` AND sets `truncated = true`!
        let (capped_rows, truncated_row) =
            read_cold_parquet_records_bounded(&pq_path, (None, None), &rbac, Some(10), None)
                .unwrap();
        assert_eq!(capped_rows.len(), 10);
        assert!(
            truncated_row,
            "reading 10 of 40 cold Parquet rows MUST report truncated = true"
        );

        // 2. Exact full fit (`max_rows = 40`) -> returns all 40 rows AND `truncated = false`!
        let (all_rows, truncated_none) =
            read_cold_parquet_records_bounded(&pq_path, (None, None), &rbac, Some(40), None)
                .unwrap();
        assert_eq!(all_rows.len(), 40);
        assert!(
            !truncated_none,
            "reading all 40 matching cold Parquet rows MUST report truncated = false"
        );

        // 3. Memory/byte guard hit -> stops cleanly before reading all 40 rows AND sets `truncated = true`!
        let (byte_capped, truncated_bytes) = read_cold_parquet_records_bounded(
            &pq_path,
            (None, None),
            &rbac,
            Some(100),
            Some(2_048),
        )
        .unwrap();
        assert!(!byte_capped.is_empty() && byte_capped.len() < 40);
        assert!(
            truncated_bytes,
            "hitting cold Parquet byte guard MUST report truncated = true"
        );

        // 4. Streaming callback supports early stop without materializing all rows.
        let mut streamed_count = 0usize;
        let st = stream_cold_parquet_records(
            &pq_path,
            (None, None),
            &rbac,
            Some(40),
            None,
            |_row| {
                streamed_count += 1;
                Ok(streamed_count < 7)
            },
        )
        .unwrap();
        assert_eq!(streamed_count, 7);
        assert_eq!(st.rows_emitted, 7);

        // 5. O(1)-RAM metadata summary recovers exact row count, bounds, class, tenant, and sources!
        let summary = summarize_cold_parquet_metadata(&pq_path).unwrap();
        assert_eq!(summary.row_count, 40);
        assert_eq!(summary.min_event_time_ms, Some(base_ts));
        assert_eq!(summary.max_event_time_ms, Some(base_ts + 39_000));
        assert_eq!(summary.class_uid, Some(1007));
        assert_eq!(summary.ocsf_version, Some(OcsfVersion::V1_9));
        assert_eq!(summary.tenant_ids, vec!["tenant-cold".to_string()]);
        assert_eq!(summary.source_type_ids, vec![1u16]);
        assert_eq!(
            summary.source_type_names.get(&1).map(String::as_str),
            Some("sysmon")
        );
    }

    fn f032_record(i: i64, payload: Value) -> OcsfRecord {
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms: 1_767_500_000_000 + i,
            ingest_time_ms: 1_767_500_000_000 + i + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 11,
            source_type: "sysmon".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn f032_dedupe_cols_case_insensitive_is_deterministic() {
        // The all-lowercase spelling wins; otherwise the byte-wise smallest; output sorted.
        assert_eq!(
            dedupe_cols_case_insensitive(["Foo", "foo", "FOO", "BAR", "Bar", "x", "x"]),
            vec!["BAR".to_string(), "foo".to_string(), "x".to_string()]
        );
        assert!(is_reserved_parquet_col("Class_UID"));
        assert!(is_reserved_parquet_col("TENANT_ID"));
        assert!(is_reserved_parquet_col("Unmapped_Tail"));
        assert!(is_reserved_parquet_col("_anything"));
        assert!(!is_reserved_parquet_col("class_name"));
    }

    #[test]
    fn f032_case_variant_payload_keys_do_not_break_parquet_seal() {
        let tmp = tempdir().unwrap();
        let recs: Vec<OcsfRecord> = (0..4)
            .map(|i| {
                f032_record(
                    i,
                    json!({
                        "class_uid": 1007,
                        "Class_UID": "spoofed",
                        "Tenant_Id": "other-tenant",
                        "foo": format!("lower-{i}"),
                        "Foo": format!("title-{i}"),
                        "FOO": i,
                        "device": { "hostname": format!("h-{i}"), "HostName": "dup" }
                    }),
                )
            })
            .collect();
        // Exactly what a segment's scalar column list holds for that payload.
        let cols: Vec<String> = [
            "Class_UID", "Tenant_Id", "foo", "Foo", "FOO", "device.hostname", "device.HostName",
            "_ID", "Unmapped_Tail",
        ]
        .iter()
        .map(|c| c.to_string())
        .collect();
        let t = std::time::Instant::now();
        let pq = export_records_to_parquet_bytes(&recs, "t1", &cols, tmp.path())
            .expect("case-variant payload keys must not fail the Parquet seal");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        verify_parquet_magic(&pq).unwrap();

        let path = tmp.path().join("f032.parquet");
        std::fs::write(&path, &pq).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        let schema = describe_parquet_columns(&conn, &path).unwrap();
        // One column per case-folded name; reserved names keep their canonical system type.
        let mut folded: Vec<String> = schema.keys().map(|k| k.to_ascii_lowercase()).collect();
        folded.sort();
        let before = folded.len();
        folded.dedup();
        assert_eq!(before, folded.len(), "duplicate case-folded columns: {schema:?}");
        assert!(schema.contains_key("foo") && !schema.contains_key("Foo") && !schema.contains_key("FOO"));
        assert!(schema.contains_key("device.hostname") && !schema.contains_key("device.HostName"));
        assert_eq!(schema.get("class_uid"), Some(&DataType::Int64));
        assert_eq!(schema.get("tenant_id"), Some(&DataType::Utf8));
        // `_ocsf_json` still carries every original key.
        let json: String = conn
            .query_row(
                &format!(
                    "SELECT \"_ocsf_json\" FROM read_parquet({}) ORDER BY event_time_ms LIMIT 1",
                    sql_string_lit(&path.to_string_lossy())
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["Foo"], json!("title-0"));
        assert_eq!(v["Class_UID"], json!("spoofed"));
    }

    #[test]
    fn f032_select_all_over_case_variant_cold_keys_does_not_fail() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("cold_cache");
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        let recs: Vec<OcsfRecord> = (0..3)
            .map(|i| {
                f032_record(
                    i,
                    json!({ "class_uid": 1007, "foo": "lower", "Foo": "title", "Class_UID": "x" }),
                )
            })
            .collect();
        let min_t = recs[0].event_time_ms;
        let max_t = recs[2].event_time_ms;
        let pq = export_records_to_parquet_bytes(&recs, "default", &["foo".into()], &scratch).unwrap();
        store.put("cold/f032.parquet", &pq).unwrap();
        let cold_ref = ColdSegmentRef {
            segment_id: "c-f032".into(),
            object_key: "cold/f032.parquet".into(),
            object_uri: "s3://bucket/cold/f032.parquet".into(),
            provider: ColdTierProvider::S3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: min_t,
            max_event_time_ms: max_t,
            row_count: 3,
            raw_wire_bytes: pq.len() as u64,
            bytes: pq.len() as u64,
            source_type_ids: vec![11],
            source_type_names: BTreeMap::from([(11, "sysmon".into())]),
            source_type_counts: BTreeMap::from([(11, 3)]),
            tenant_ids: vec!["default".into()],
            sha256: hex_encode(&sha256(&pq)),
            tiered_at_ms: max_t + 10,
            trailer_sha256: None,
        };
        let engine = QueryEngine::default();
        let (res, _, _) = execute_federated_npl(
            &engine,
            "class_uid=1007 | sort event_time_ms",
            &[],
            &[cold_ref],
            Some(&store_dyn),
            &cache_dir,
            &RbacScope::unrestricted(),
        )
        .expect("select-all over `foo`/`Foo` payload keys must not be a duplicate-column error");
        assert_eq!(res.rows.len(), 3);
        let folded: BTreeSet<String> = res.columns.iter().map(|c| c.to_ascii_lowercase()).collect();
        assert_eq!(folded.len(), res.columns.len(), "columns: {:?}", res.columns);
        assert_eq!(res.rows[0]["foo"], json!("lower"));
    }

    fn f012_nest(name: &str, depth: usize) -> EvalExpr {
        let mut e = EvalExpr::Field("process.name".into());
        for _ in 0..depth {
            e = EvalExpr::FuncCall { name: name.into(), args: vec![e] };
        }
        e
    }

    #[test]
    fn f012_nested_duplicating_eval_functions_fail_fast_not_exponential() {
        let types = HashMap::new();
        // Each `isnull` splices its argument twice: 2^40 bytes before the budget.
        for name in ["isnull", "isnotnull"] {
            let t = std::time::Instant::now();
            let err = eval_expr_to_duckdb_sql(&f012_nest(name, 40), &types).unwrap_err().to_string();
            assert!(err.contains("bytes of Gear-2 SQL"), "{err}");
            assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
        }
        // `if` / binary ops / `case` nesting through `coerce_branch_sql` / bool wrappers.
        let mut e = EvalExpr::Field("a".into());
        for _ in 0..40 {
            e = EvalExpr::FuncCall {
                name: "if".into(),
                args: vec![
                    EvalExpr::FuncCall { name: "isnull".into(), args: vec![e.clone()] },
                    e,
                    EvalExpr::StrLit("x".into()),
                ],
            };
            // Keep the AST itself linear in size for the test: only the SQL should blow up.
            if let EvalExpr::FuncCall { args, .. } = &mut e {
                args[1] = EvalExpr::Field("b".into());
            }
        }
        let t = std::time::Instant::now();
        assert!(eval_expr_to_duckdb_sql(&e, &types).is_err());
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
        // Shallow nesting still compiles, and the depth counter was restored after the errors.
        let ok = eval_expr_to_duckdb_sql(&f012_nest("isnull", 6), &types).unwrap();
        assert!(ok.len() < MAX_EVAL_SQL_BYTES);
        EVAL_SQL_DEPTH.with(|d| assert_eq!(d.get(), 0));
    }

    #[test]
    fn f012_eval_sql_depth_cap_is_a_clean_error() {
        let types = HashMap::new();
        // `abs` does not duplicate, so only the depth guard can stop this.
        let err = eval_expr_to_duckdb_sql(&f012_nest("abs", MAX_EVAL_SQL_DEPTH + 10), &types)
            .unwrap_err()
            .to_string();
        assert!(err.contains("nested too deeply"), "{err}");
        EVAL_SQL_DEPTH.with(|d| assert_eq!(d.get(), 0));
        assert!(eval_expr_to_duckdb_sql(&f012_nest("abs", 50), &types).is_ok());
    }

    #[test]
    fn f019_max_expanded_stages_execute_in_gear2_without_overflow() {
        // The largest pipeline the parser now admits (every stage a nested SQL layer) must run.
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let batch = build_arrow_batch(vec![
            ("event_time_ms".into(), ColumnBuffer::Int64(vec![1, 2])),
            ("x".into(), ColumnBuffer::Utf8(vec!["a".into(), "b".into()])),
        ])
        .unwrap();
        let schema = batch.schema();
        let per_stage = crate::query::npl::MAX_EVAL_ASSIGNMENTS_PER_STAGE;
        let stages = crate::query::npl::MAX_NPL_EXPANDED_STAGES / per_stage;
        let mut q = String::from("*");
        for s in 0..stages {
            let assigns: Vec<String> = (0..per_stage).map(|i| format!("v{s}_{i}=x")).collect();
            q.push_str(&format!(" | eval {}", assigns.join(", ")));
        }
        let plan = parse_and_optimize(&q).unwrap();
        let res = exec.execute_plan_over_batches(&plan, &schema, [batch], 10).unwrap();
        assert_eq!(res.rows.len(), 2);
        assert_eq!(res.rows[0][&format!("v{}_0", stages - 1)], json!("a"));
    }

    #[test]
    fn carbon_482_stream_arrow_returns_err_without_panicking() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        // Runtime cast error during streaming must return Err, never panic across C-ABI.
        let err1 = exec
            .query_arrow_batches("SELECT CAST('not_a_number' AS INTEGER) AS bad")
            .unwrap_err();
        assert!(
            !err1.to_string().is_empty(),
            "expected non-empty DuckDB stream error"
        );
        let err2 = exec
            .query_arrow_batches_limited("SELECT CAST('still_bad' AS INTEGER) AS bad", 10)
            .unwrap_err();
        assert!(
            !err2.to_string().is_empty(),
            "expected non-empty limited DuckDB stream error"
        );
    }

    #[test]
    fn carbon_482_stream_arrow_vtab_unblocks_on_cancel() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let schema = Arc::new(Schema::new(vec![Field::new("x", DataType::Int64, false)]));
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);

        // Keep producer sender alive without sending so `StreamArrowVTab` blocks in `recv_timeout`.
        let producer = std::thread::spawn(move || {
            let _keep_tx = tx;
            std::thread::sleep(std::time::Duration::from_millis(80));
            cancel_bg.store(true, Ordering::Release);
            std::thread::sleep(std::time::Duration::from_millis(200));
        });

        let started = std::time::Instant::now();
        let res = exec.query_sql_over_stream_limited_with_cancel(
            Arc::clone(&schema),
            rx,
            |table_expr| Ok(format!("SELECT x FROM {table_expr}")),
            100,
            Some(Arc::clone(&cancel)),
        );
        let elapsed = started.elapsed();
        producer.join().unwrap();

        assert!(res.is_err(), "cancelled stream query must return Err");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "StreamArrowVTab must unblock promptly on cancel, took {:?}",
            elapsed
        );
    }

    #[test]
    fn carbon_482_pooled_duckdb_conn_resets_result_byte_cap_on_drop() {
        let pool = DuckDbConnectionPool::new(2);
        let cfg = DuckDbConfig::default();
        let default_cap = configured_gear2_max_result_bytes();
        {
            let mut conn = pool.acquire_stream(cfg.clone()).unwrap();
            conn.executor_mut().set_result_byte_cap(64);
            let _ = conn
                .executor()
                .query_arrow_batches_limited(
                    "SELECT repeat('A', 200) AS big FROM range(10)",
                    100,
                )
                .unwrap();
            assert!(
                conn.executor().take_result_bytes_capped(),
                "expected cap hit when byte cap=64"
            );
            // Set cap hit again before returning to pool so drop must clear BOTH cap and sticky flag.
            let _ = conn
                .executor()
                .query_arrow_batches_limited(
                    "SELECT repeat('B', 200) AS big FROM range(10)",
                    100,
                )
                .unwrap();
        }
        // Re-acquire the pooled connection: byte cap and sticky flag must be cleanly reset.
        let conn2 = pool.acquire_stream(cfg).unwrap();
        assert_eq!(
            conn2.executor().result_byte_cap.load(Ordering::Relaxed),
            default_cap
        );
        assert!(!conn2.executor().take_result_bytes_capped());
        let batches = conn2
            .executor()
            .query_arrow_batches_limited("SELECT repeat('C', 200) AS big FROM range(10)", 100)
            .unwrap();
        let rows: usize = batches.iter().map(|b| b.num_rows()).sum();
        assert_eq!(rows, 10, "reused pooled conn must not retain stale 64-byte cap");
    }

    #[test]
    fn carbon_482_record_batches_to_rows_enforces_byte_cap() {
        let batch = build_arrow_batch(vec![(
            "payload".into(),
            ColumnBuffer::Utf8((0..100).map(|i| format!("row-{i:03}-{}", "x".repeat(100))).collect()),
        )])
        .unwrap();
        let (_cols, rows, capped) = record_batches_to_rows_with_array_leaves_capped(
            &[batch],
            100,
            &HashSet::new(),
            512,
        );
        assert!(capped, "expected byte cap to trigger");
        assert!(rows.len() > 0 && rows.len() < 100, "rows={}", rows.len());
    }

    #[test]
    fn carbon_480_pool_scaling_helpers_and_idle_eviction() {
        assert_eq!(auto_duckdb_idle_ttl_secs(2048), 15);
        assert_eq!(auto_duckdb_idle_ttl_secs(4096), 20);
        assert_eq!(auto_duckdb_idle_ttl_secs(8192), 60);

        assert_eq!(auto_duckdb_pool_max_idle_for_mem_mib(4, 2048, 2), 1);
        assert_eq!(auto_duckdb_pool_max_idle_for_mem_mib(4, 4096, 1), 1);
        assert_eq!(auto_duckdb_pool_max_idle_for_mem_mib(4, 8192, 1), 4);

        assert_eq!(auto_gear2_max_result_bytes_for_mem_mib(2048), 32 * 1024 * 1024);
        assert_eq!(auto_gear2_max_result_bytes_for_mem_mib(4096), 64 * 1024 * 1024);
        assert_eq!(auto_gear2_max_result_bytes_for_mem_mib(8192), 128 * 1024 * 1024);
        assert_eq!(auto_gear2_max_result_bytes_for_mem_mib(16384), 256 * 1024 * 1024);

        // Warm one interactive connection into the pool, drop it to idle, then evict all idle pools.
        {
            let _conn = interactive_duckdb_pool()
                .acquire_stream(DuckDbConfig::default())
                .unwrap();
        }
        let evicted = evict_all_idle_duckdb_pools();
        assert!(evicted >= 1, "expected at least 1 idle DuckDB connection evicted");
    }

    #[test]
    fn carbon_481_export_segment_to_parquet_streams_multi_stripe_and_arrow_only_reads_back() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};

        let tmp = tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let cache_dir = tmp.path().join("cold_cache");
        let mut recs = Vec::new();
        for i in 0..25 {
            recs.push(f032_record(
                i,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": format!("host-{}", i % 3) },
                    "traffic": { "bytes": (i as i64) * 10 },
                    "flag": i % 2 == 0,
                }),
            ));
        }
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs.clone(),
            WriterConfig {
                segment_id: "seg-stream-pq".into(),
                tenant_id: "default".into(),
                stripe_rows: 7, // 4 stripes!
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        assert!(reader.stripe_count() >= 4, "must span multiple stripes");

        let pq = export_segment_to_parquet_bytes(&reader, &scratch).unwrap();
        assert!(!pq.is_empty());

        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        store.put("cold/stream.parquet", &pq).unwrap();
        let cold_ref = ColdSegmentRef {
            segment_id: "c-stream".into(),
            object_key: "cold/stream.parquet".into(),
            object_uri: "s3://bucket/cold/stream.parquet".into(),
            provider: ColdTierProvider::S3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: recs.first().unwrap().event_time_ms,
            max_event_time_ms: recs.last().unwrap().event_time_ms,
            row_count: recs.len() as u64,
            raw_wire_bytes: pq.len() as u64,
            bytes: pq.len() as u64,
            source_type_ids: vec![11],
            source_type_names: BTreeMap::from([(11, "sysmon".into())]),
            source_type_counts: BTreeMap::from([(11, recs.len() as u64)]),
            tenant_ids: vec!["default".into()],
            sha256: hex_encode(&sha256(&pq)),
            tiered_at_ms: recs.last().unwrap().event_time_ms + 10,
            trailer_sha256: None,
        };
        let lru = Arc::new(NvmeLruCache::open(cache_dir, 64 * 1024 * 1024).unwrap());
        let plan = parse_and_optimize("class_uid=1007 | table event_time_ms, device.hostname, traffic.bytes").unwrap();
        let mut total_rows = 0usize;
        let (_scan_stats, cstats, stopped_early) = stream_cold_parquet_plan_arrow_only_with_cache(
            &plan,
            &[cold_ref.clone()],
            &store_dyn,
            &lru,
            &RbacScope::unrestricted(),
            &DuckDbConfig::default(),
            None,
            cold_parquet_duckdb_pool(),
            None,
            |rb| {
                total_rows += rb.num_rows();
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(total_rows, 25);
        assert!(!stopped_early);
        assert!(!cstats.truncated);
        assert_eq!(cstats.cold_segments_read, 1);

        // Cancelled FederatedCancel must abort cleanly before scanning.
        let cancelled = FederatedCancel::with_cancel_flag(Arc::new(AtomicBool::new(true)));
        let cancel_err = stream_cold_parquet_plan_arrow_only_with_cache(
            &plan,
            &[cold_ref],
            &store_dyn,
            &lru,
            &RbacScope::unrestricted(),
            &DuckDbConfig::default(),
            None,
            cold_parquet_duckdb_pool(),
            Some(&cancelled),
            |_rb| Ok(true),
        )
        .unwrap_err();
        assert!(
            cancel_err.to_string().to_ascii_lowercase().contains("cancel"),
            "got {cancel_err}"
        );
    }

    #[test]
    fn v26_review_p2_4_prune_cold_segments_for_plan_source_type_completeness_guard() {
        use crate::storage::object_store::ColdTierProvider;

        let mk_ref = |id: &str, ids: Vec<u16>, names: BTreeMap<u16, String>| ColdSegmentRef {
            segment_id: id.into(),
            object_key: format!("cold/{id}.parquet"),
            object_uri: format!("s3://bucket/cold/{id}.parquet"),
            provider: ColdTierProvider::S3,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: 1_700_000_000_000,
            max_event_time_ms: 1_700_000_060_000,
            row_count: 10,
            raw_wire_bytes: 1024,
            bytes: 512,
            source_type_ids: ids,
            source_type_names: names,
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            sha256: "00".repeat(32),
            tiered_at_ms: 1_700_000_070_000,
            trailer_sha256: None,
        };

        let only_sysmon = BTreeMap::from([(11u16, "sysmon".to_string())]);
        let refs = vec![
            mk_ref("complete_mismatch", vec![11], only_sysmon.clone()),
            mk_ref("quarantine_unmapped", vec![0, 11], only_sysmon.clone()),
            mk_ref("incomplete_map", vec![11, 12], only_sysmon.clone()),
            mk_ref("empty_ids", vec![], only_sysmon),
        ];

        let plan = parse_and_optimize("source_type=\"okta\"").unwrap();
        let (surviving, _) =
            prune_cold_segments_for_plan(&refs, &plan, &RbacScope::unrestricted());
        let kept: Vec<&str> = surviving.iter().map(|c| c.segment_id.as_str()).collect();
        assert_eq!(
            kept,
            vec!["quarantine_unmapped", "incomplete_map", "empty_ids"]
        );
    }

    fn test_arrow_cell_preserving_nulls(arr: &dyn Array, row: usize) -> Value {
        if arr.is_null(row) {
            return Value::Null;
        }
        if let Some(a) = arr.as_any().downcast_ref::<ListArray>() {
            let vals = a.value(row);
            return Value::Array(
                (0..vals.len())
                    .map(|i| test_arrow_cell_preserving_nulls(vals.as_ref(), i))
                    .collect(),
            );
        }
        if let Some(a) = arr.as_any().downcast_ref::<LargeListArray>() {
            let vals = a.value(row);
            return Value::Array(
                (0..vals.len())
                    .map(|i| test_arrow_cell_preserving_nulls(vals.as_ref(), i))
                    .collect(),
            );
        }
        arrow_cell_to_json(arr, row)
    }

    fn query_test_sql_to_json(exec: &DuckDbExecutor, sql: &str) -> Result<Vec<Value>> {
        let batches = exec.query_arrow_batches(sql)?;
        let mut rows = Vec::new();
        for rb in batches {
            let schema = rb.schema();
            for r in 0..rb.num_rows() {
                let mut obj = serde_json::Map::new();
                for (c, field) in schema.fields().iter().enumerate() {
                    obj.insert(
                        field.name().clone(),
                        test_arrow_cell_preserving_nulls(rb.column(c).as_ref(), r),
                    );
                }
                rows.push(Value::Object(obj));
            }
        }
        Ok(rows)
    }

    #[test]
    fn v26_rc5_record_batch_to_duckdb_data_chunk_safe_all_arrow_types() {
        use crate::arrow::array::{
            BinaryArray, BinaryViewArray, Date32Array, Date64Array, Decimal128Array,
            Decimal32Array, Decimal64Array, DurationMillisecondArray, FixedSizeBinaryArray,
            FixedSizeListArray, LargeBinaryArray, LargeListArray, LargeStringArray, ListArray,
            MapArray, StringViewArray, StructArray, Time32SecondArray, Time64MicrosecondArray,
            TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
            TimestampSecondArray,
        };
        use crate::arrow::buffer::{NullBuffer, OffsetBuffer, ScalarBuffer};
        use crate::arrow::datatypes::{Fields, TimeUnit};

        let uuid0 = uuid::Uuid::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10);
        let uuid2 = uuid::Uuid::from_u128(0xa1a2a3a4_b1b2_c1c2_d1d2_d3d4d5d6d7d8);
        let uuid_arr = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            [Some(uuid0.as_bytes().as_slice()), None, Some(uuid2.as_bytes().as_slice())].into_iter(),
            16,
        )
        .unwrap();
        let uuid_field = Field::new("c_uuid", DataType::FixedSizeBinary(16), true).with_metadata(
            HashMap::from([("ARROW:extension:name".to_string(), "arrow.uuid".to_string())]),
        );

        let list_utf8 = ListArray::try_new(
            Arc::new(Field::new("item", DataType::Utf8, true)),
            OffsetBuffer::new(ScalarBuffer::from(vec![0i32, 2, 2, 4])),
            Arc::new(StringArray::from(vec![Some("alpha"), Some("beta"), Some("gamma"), None])),
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        let large_list_i32 = LargeListArray::try_new(
            Arc::new(Field::new("item", DataType::Int32, true)),
            OffsetBuffer::new(ScalarBuffer::from(vec![0i64, 1, 1, 3])),
            Arc::new(Int32Array::from(vec![Some(10), Some(20), Some(30)])),
            Some(NullBuffer::from(vec![true, true, true])),
        )
        .unwrap();

        let fsl_i32 = FixedSizeListArray::try_new(
            Arc::new(Field::new("item", DataType::Int32, true)),
            2,
            Arc::new(Int32Array::from(vec![Some(1), Some(2), None, None, Some(5), Some(6)])),
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        let struct_fields = Fields::from(vec![
            Field::new("a", DataType::Int32, true),
            Field::new("b", DataType::Utf8, true),
        ]);
        let struct_arr = StructArray::try_new(
            struct_fields.clone(),
            vec![
                Arc::new(Int32Array::from(vec![Some(7), None, Some(9)])) as ArrayRef,
                Arc::new(StringArray::from(vec![Some("s0"), None, Some("s2_long_heap_string_over_12b")]))
                    as ArrayRef,
            ],
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        let map_entries_fields = Fields::from(vec![
            Field::new("keys", DataType::Utf8, false),
            Field::new("values", DataType::Int32, true),
        ]);
        let map_entries = StructArray::try_new(
            map_entries_fields.clone(),
            vec![
                Arc::new(StringArray::from(vec!["k1", "k2"])) as ArrayRef,
                Arc::new(Int32Array::from(vec![Some(100), Some(200)])) as ArrayRef,
            ],
            None,
        )
        .unwrap();
        let map_field = Arc::new(Field::new(
            "entries",
            DataType::Struct(map_entries_fields),
            false,
        ));
        let map_arr = MapArray::try_new(
            Arc::clone(&map_field),
            OffsetBuffer::new(ScalarBuffer::from(vec![0i32, 1, 1, 2])),
            map_entries,
            Some(NullBuffer::from(vec![true, false, true])),
            false,
        )
        .unwrap();

        let schema = Arc::new(Schema::new(vec![
            Field::new("c_i8", DataType::Int8, true),
            Field::new("c_i16", DataType::Int16, true),
            Field::new("c_i32", DataType::Int32, true),
            Field::new("c_i64", DataType::Int64, true),
            Field::new("c_u8", DataType::UInt8, true),
            Field::new("c_u16", DataType::UInt16, true),
            Field::new("c_u32", DataType::UInt32, true),
            Field::new("c_u64", DataType::UInt64, true),
            Field::new("c_f32", DataType::Float32, true),
            Field::new("c_f64", DataType::Float64, true),
            Field::new("c_bool", DataType::Boolean, true),
            Field::new("c_utf8", DataType::Utf8, true),
            Field::new("c_large_utf8", DataType::LargeUtf8, true),
            Field::new("c_utf8_view", DataType::Utf8View, true),
            Field::new("c_bin", DataType::Binary, true),
            Field::new("c_large_bin", DataType::LargeBinary, true),
            Field::new("c_bin_view", DataType::BinaryView, true),
            Field::new("c_fsb", DataType::FixedSizeBinary(4), true),
            uuid_field,
            Field::new("c_dec32", DataType::Decimal32(4, 2), true),
            Field::new("c_dec64", DataType::Decimal64(9, 2), true),
            Field::new("c_dec128", DataType::Decimal128(20, 4), true),
            Field::new("c_ts_s", DataType::Timestamp(TimeUnit::Second, None), true),
            Field::new("c_ts_ms", DataType::Timestamp(TimeUnit::Millisecond, None), true),
            Field::new("c_ts_us", DataType::Timestamp(TimeUnit::Microsecond, None), true),
            Field::new("c_ts_ns", DataType::Timestamp(TimeUnit::Nanosecond, None), true),
            Field::new("c_ts_tz", DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into())), true),
            Field::new("c_date32", DataType::Date32, true),
            Field::new("c_date64", DataType::Date64, true),
            Field::new("c_time32", DataType::Time32(TimeUnit::Second), true),
            Field::new("c_time64", DataType::Time64(TimeUnit::Microsecond), true),
            Field::new("c_dur", DataType::Duration(TimeUnit::Millisecond), true),
            Field::new("c_list", DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))), true),
            Field::new("c_large_list", DataType::LargeList(Arc::new(Field::new("item", DataType::Int32, true))), true),
            Field::new("c_fsl", DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Int32, true)), 2), true),
            Field::new("c_struct", DataType::Struct(struct_fields), true),
            Field::new("c_map", DataType::Map(map_field, false), true),
        ]));

        let rb = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int8Array::from(vec![Some(-8), None, Some(8)])) as ArrayRef,
                Arc::new(Int16Array::from(vec![Some(-16), None, Some(16)])) as ArrayRef,
                Arc::new(Int32Array::from(vec![Some(-32), None, Some(32)])) as ArrayRef,
                Arc::new(Int64Array::from(vec![Some(-64), None, Some(64)])) as ArrayRef,
                Arc::new(UInt8Array::from(vec![Some(1), None, Some(255)])) as ArrayRef,
                Arc::new(UInt16Array::from(vec![Some(2), None, Some(65535)])) as ArrayRef,
                Arc::new(UInt32Array::from(vec![Some(3), None, Some(1_000_000)])) as ArrayRef,
                Arc::new(UInt64Array::from(vec![Some(4), None, Some(9_000_000_000)])) as ArrayRef,
                Arc::new(Float32Array::from(vec![Some(1.5), None, Some(-2.5)])) as ArrayRef,
                Arc::new(Float64Array::from(vec![Some(3.25), None, Some(-4.75)])) as ArrayRef,
                Arc::new(BooleanArray::from(vec![Some(true), None, Some(false)])) as ArrayRef,
                Arc::new(StringArray::from(vec![Some("short"), None, Some("longer_than_12_bytes_utf8")])) as ArrayRef,
                Arc::new(LargeStringArray::from(vec![Some("lg_a"), None, Some("lg_longer_than_12_bytes")])) as ArrayRef,
                Arc::new(StringViewArray::from(vec![Some("sv_a"), None, Some("sv_longer_than_12_bytes")])) as ArrayRef,
                Arc::new(BinaryArray::from_opt_vec(vec![Some(b"ab".as_slice()), None, Some(b"0123456789abcdef".as_slice())])) as ArrayRef,
                Arc::new(LargeBinaryArray::from_opt_vec(vec![Some(b"lb".as_slice()), None, Some(b"large_binary_payload".as_slice())])) as ArrayRef,
                Arc::new(BinaryViewArray::from_iter(vec![Some(b"bv".as_slice()), None, Some(b"binary_view_payload_123".as_slice())])) as ArrayRef,
                Arc::new(FixedSizeBinaryArray::try_from_sparse_iter_with_size([Some(b"abcd".as_slice()), None, Some(b"wxyz".as_slice())].into_iter(), 4).unwrap()) as ArrayRef,
                Arc::new(uuid_arr) as ArrayRef,
                Arc::new(Decimal32Array::from(vec![Some(1234i32), None, Some(-567i32)]).with_precision_and_scale(4, 2).unwrap()) as ArrayRef,
                Arc::new(Decimal64Array::from(vec![Some(12345678i64), None, Some(-98765i64)]).with_precision_and_scale(9, 2).unwrap()) as ArrayRef,
                Arc::new(Decimal128Array::from(vec![Some(123456789012345i128), None, Some(-420000i128)]).with_precision_and_scale(20, 4).unwrap()) as ArrayRef,
                Arc::new(TimestampSecondArray::from(vec![Some(1_704_067_200), None, Some(1_704_067_260)])) as ArrayRef,
                Arc::new(TimestampMillisecondArray::from(vec![Some(1_704_067_200_123), None, Some(1_704_067_260_456)])) as ArrayRef,
                Arc::new(TimestampMicrosecondArray::from(vec![Some(1_704_067_200_123_456), None, Some(1_704_067_260_000_000)])) as ArrayRef,
                Arc::new(TimestampNanosecondArray::from(vec![Some(1_704_067_200_000_000_123), None, Some(1_704_067_260_000_000_789)])) as ArrayRef,
                Arc::new(TimestampMillisecondArray::from(vec![Some(1_704_067_200_500), None, Some(1_704_067_260_500)]).with_timezone("UTC")) as ArrayRef,
                Arc::new(Date32Array::from(vec![Some(19723), None, Some(19724)])) as ArrayRef,
                Arc::new(Date64Array::from(vec![Some(19723i64 * 86_400_000), None, Some(19724i64 * 86_400_000)])) as ArrayRef,
                Arc::new(Time32SecondArray::from(vec![Some(3661), None, Some(7322)])) as ArrayRef,
                Arc::new(Time64MicrosecondArray::from(vec![Some(1_234_567), None, Some(9_876_543)])) as ArrayRef,
                Arc::new(DurationMillisecondArray::from(vec![Some(1_500), None, Some(3_000)])) as ArrayRef,
                Arc::new(list_utf8) as ArrayRef,
                Arc::new(large_list_i32) as ArrayRef,
                Arc::new(fsl_i32) as ArrayRef,
                Arc::new(struct_arr) as ArrayRef,
                Arc::new(map_arr) as ArrayRef,
            ],
        )
        .unwrap();

        // Also test a sliced batch (offset=1, len=2) to exercise List/Map/Struct/String slicing.
        let rb_sliced = rb.slice(1, 2);

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        tx.send(Ok(rb)).unwrap();
        tx.send(Ok(rb_sliced)).unwrap();
        drop(tx);

        let sql = "SELECT
            c_i8, c_i16, c_i32, c_i64,
            c_u8, c_u16, c_u32, c_u64,
            c_f32, c_f64, c_bool,
            c_utf8, c_large_utf8, c_utf8_view,
            octet_length(c_bin) AS bin_len,
            octet_length(c_large_bin) AS lbin_len,
            octet_length(c_bin_view) AS bv_len,
            octet_length(c_fsb) AS fsb_len,
            CAST(c_uuid AS VARCHAR) AS uuid_str,
            CAST(c_dec32 AS VARCHAR) AS dec32_str,
            CAST(c_dec64 AS VARCHAR) AS dec64_str,
            CAST(c_dec128 AS VARCHAR) AS dec128_str,
            CAST(c_ts_s AS VARCHAR) AS ts_s_str,
            CAST(c_ts_ms AS VARCHAR) AS ts_ms_str,
            CAST(c_ts_us AS VARCHAR) AS ts_us_str,
            CAST(c_ts_ns AS VARCHAR) AS ts_ns_str,
            epoch_ms(CAST(c_ts_tz AS TIMESTAMPTZ)) AS ts_tz_ms,
            CAST(c_date32 AS VARCHAR) AS d32,
            CAST(c_date64 AS VARCHAR) AS d64,
            CAST(c_time32 AS VARCHAR) AS t32,
            CAST(c_time64 AS VARCHAR) AS t64,
            CAST(c_dur AS VARCHAR) AS dur_str,
            c_list,
            c_large_list,
            CAST(c_fsl AS INT[]) AS fsl,
            c_struct.a AS sa,
            c_struct.b AS sb,
            c_map['k1'] AS m_k1,
            c_map['k2'] AS m_k2
        FROM __STREAM__";

        let guard = StreamRegistrationGuard::register_with_cancel(schema, rx, None);
        let (hi, lo) = guard.split_u64();
        let bound_sql = sql.replace(
            "__STREAM__",
            &format!("{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"),
        );
        let rows = query_test_sql_to_json(&exec, &bound_sql).unwrap();
        assert_eq!(rows.len(), 5, "3 full rows + 2 sliced rows");

        // Row 0: all non-null
        assert_eq!(rows[0]["c_i8"], json!(-8));
        assert_eq!(rows[0]["c_i64"], json!(-64));
        assert_eq!(rows[0]["c_u64"], json!(4));
        assert_eq!(rows[0]["c_bool"], json!(true));
        assert_eq!(rows[0]["c_utf8"], json!("short"));
        assert_eq!(rows[0]["c_large_utf8"], json!("lg_a"));
        assert_eq!(rows[0]["c_utf8_view"], json!("sv_a"));
        assert_eq!(rows[0]["bin_len"], json!(2));
        assert_eq!(rows[0]["lbin_len"], json!(2));
        assert_eq!(rows[0]["bv_len"], json!(2));
        assert_eq!(rows[0]["fsb_len"], json!(4));
        assert_eq!(rows[0]["uuid_str"], json!(uuid0.to_string()));
        assert_eq!(rows[0]["dec32_str"], json!("12.34"));
        assert_eq!(rows[0]["dec64_str"], json!("123456.78"));
        assert_eq!(rows[0]["dec128_str"], json!("12345678901.2345"));
        assert_eq!(rows[0]["ts_s_str"], json!("2024-01-01 00:00:00"));
        assert_eq!(rows[0]["ts_ms_str"], json!("2024-01-01 00:00:00.123"));
        assert_eq!(rows[0]["ts_us_str"], json!("2024-01-01 00:00:00.123456"));
        assert_eq!(rows[0]["ts_ns_str"], json!("2024-01-01 00:00:00.000000123"));
        assert_eq!(rows[0]["ts_tz_ms"], json!(1_704_067_200_500i64));
        assert_eq!(rows[0]["d32"], json!("2024-01-01"));
        assert_eq!(rows[0]["d64"], json!("2024-01-01"));
        assert_eq!(rows[0]["t32"], json!("01:01:01"));
        assert_eq!(rows[0]["t64"], json!("00:00:01.234567"));
        assert_eq!(rows[0]["c_list"], json!(["alpha", "beta"]));
        assert_eq!(rows[0]["c_large_list"], json!([10]));
        assert_eq!(rows[0]["fsl"], json!([1, 2]));
        assert_eq!(rows[0]["sa"], json!(7));
        assert_eq!(rows[0]["sb"], json!("s0"));
        assert_eq!(rows[0]["m_k1"], json!(100));

        // Row 1: all NULL
        assert_eq!(rows[1]["c_i32"], Value::Null);
        assert_eq!(rows[1]["c_bool"], Value::Null);
        assert_eq!(rows[1]["c_utf8"], Value::Null);
        assert_eq!(rows[1]["uuid_str"], Value::Null);
        assert_eq!(rows[1]["dec128_str"], Value::Null);
        assert_eq!(rows[1]["c_list"], Value::Null);
        assert_eq!(rows[1]["sa"], Value::Null);
        assert_eq!(rows[1]["m_k1"], Value::Null);

        // Row 2 & Row 4 (same row, once unsliced and once via rb.slice(1, 2)!)
        for idx in [2usize, 4usize] {
            assert_eq!(rows[idx]["c_i32"], json!(32));
            assert_eq!(rows[idx]["c_utf8"], json!("longer_than_12_bytes_utf8"));
            assert_eq!(rows[idx]["c_large_utf8"], json!("lg_longer_than_12_bytes"));
            assert_eq!(rows[idx]["c_utf8_view"], json!("sv_longer_than_12_bytes"));
            assert_eq!(rows[idx]["bin_len"], json!(16));
            assert_eq!(rows[idx]["uuid_str"], json!(uuid2.to_string()));
            assert_eq!(rows[idx]["dec32_str"], json!("-5.67"));
            assert_eq!(rows[idx]["c_list"], json!(["gamma", null]));
            assert_eq!(rows[idx]["c_large_list"], json!([20, 30]));
            assert_eq!(rows[idx]["fsl"], json!([5, 6]));
            assert_eq!(rows[idx]["sa"], json!(9));
            assert_eq!(rows[idx]["sb"], json!("s2_long_heap_string_over_12b"));
            assert_eq!(rows[idx]["m_k2"], json!(200));
        }
        // Row 3 (the NULL row from rb.slice(1, 2))
        assert_eq!(rows[3]["c_utf8"], Value::Null);
        assert_eq!(rows[3]["c_list"], Value::Null);
    }

    #[test]
    fn v26_rc5_byte_budgeted_chunk_slicing_caps_wide_strings_and_preserves_narrow_vectors() {
        // 1. Narrow schema: 2,048 rows of 16-byte strings (32 KiB <= 512 KiB) -> full 2,048 rows.
        let narrow_schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("host", DataType::Utf8, false),
        ]));
        let narrow_rb = RecordBatch::try_new(
            narrow_schema,
            vec![
                Arc::new(Int64Array::from_iter_values(0..2048)) as ArrayRef,
                Arc::new(StringArray::from_iter_values((0..2048).map(|i| format!("host-{i:011}"))))
                    as ArrayRef,
            ],
        )
        .unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&narrow_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            2048
        );

        // 2. Wide `raw_data`: 2,048 rows × 16 KiB strings -> capped to 512 KiB / 16 KiB = 32 rows.
        let wide_schema = Arc::new(Schema::new(vec![
            Field::new("class_uid", DataType::Int32, false),
            Field::new("raw_data", DataType::Utf8, false),
        ]));
        let payload_16k = "X".repeat(16 * 1024);
        let wide_rb = RecordBatch::try_new(
            wide_schema,
            vec![
                Arc::new(Int32Array::from_iter_values(std::iter::repeat(1007).take(256))) as ArrayRef,
                Arc::new(StringArray::from_iter_values(std::iter::repeat(payload_16k.as_str()).take(256)))
                    as ArrayRef,
            ],
        )
        .unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&wide_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            32
        );
        assert_eq!(
            compute_stream_arrow_chunk_len(&wide_rb, 240, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            16
        );

        // 3. Single oversized 1 MiB row still emits 1 row (guaranteed forward progress).
        let huge_schema = Arc::new(Schema::new(vec![Field::new("raw_data", DataType::Utf8, false)]));
        let huge_str = "Z".repeat(1024 * 1024);
        let huge_rb = RecordBatch::try_new(
            huge_schema,
            vec![Arc::new(StringArray::from(vec![huge_str.as_str(), "tiny"])) as ArrayRef],
        )
        .unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&huge_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            1
        );
        assert_eq!(
            compute_stream_arrow_chunk_len(&huge_rb, 1, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            1
        );

        // 4. C++ FFI guard null-pointer safety check (returns clean Err, never crashes).
        let err = safe_vector_assign_string_element_len(std::ptr::null_mut(), 0, b"hi").unwrap_err();
        assert!(err.to_string().contains("null vector"), "got {err}");
        let err = safe_list_vector_reserve(std::ptr::null_mut(), 10).unwrap_err();
        assert!(err.to_string().contains("null vector"), "got {err}");
        let err = safe_data_chunk_set_size(std::ptr::null_mut(), 1).unwrap_err();
        assert!(err.to_string().contains("null chunk"), "got {err}");
    }

    #[test]
    fn v26_rc5_duckdb_oom_under_stream_arrow_never_aborts_process() {
        // Reproduce the exact `path.nano.rs` SIGABRT scenario under tiny `memory_limit='4MB'`
        // and `max_temp_directory_size='4MB'`: stream wide unique 8 KiB strings through
        // `ocsf_stream_arrow` into memory-hungry queries (`GROUP BY raw_data`,
        // `list(DISTINCT raw_data ORDER BY raw_data)`, and `nano_lower(raw_data)`).
        // Every query MUST return either clean `Err` (caught OOM) or bounded `Ok` — ZERO abort!
        let spill_dir = tempfile::tempdir().unwrap();
        let cfg = DuckDbConfig {
            memory_limit: "4MB".to_string(),
            temp_directory: Some(spill_dir.path().to_path_buf()),
            max_temp_directory_size: "4MB".to_string(),
            threads: 2,
            preserve_insertion_order: false,
        };

        let schema = Arc::new(Schema::new(vec![
            Field::new("class_uid", DataType::Int32, false),
            Field::new("device.hostname", DataType::Utf8, false),
            Field::new("raw_data", DataType::Utf8, false),
        ]));

        let make_stream = |schema: Arc<Schema>, total_batches: usize, rows_per_batch: usize| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(2);
            let s = Arc::clone(&schema);
            std::thread::spawn(move || {
                let pad = "A".repeat(8 * 1024);
                for b in 0..total_batches {
                    let mut classes = Vec::with_capacity(rows_per_batch);
                    let mut hosts = Vec::with_capacity(rows_per_batch);
                    let mut raws = Vec::with_capacity(rows_per_batch);
                    for r in 0..rows_per_batch {
                        let id = b * rows_per_batch + r;
                        classes.push(1007i32);
                        hosts.push(format!("host-{}", id % 16));
                        raws.push(format!("row_{id:08}_{pad}"));
                    }
                    let rb = RecordBatch::try_new(
                        Arc::clone(&s),
                        vec![
                            Arc::new(Int32Array::from(classes)) as ArrayRef,
                            Arc::new(StringArray::from(hosts)) as ArrayRef,
                            Arc::new(StringArray::from(raws)) as ArrayRef,
                        ],
                    )
                    .unwrap();
                    if tx.send(Ok(rb)).is_err() {
                        break;
                    }
                }
            });
            rx
        };

        let torture_queries = [
            // 1. High-cardinality GROUP BY on 8 KiB strings (~40 MB > 4 MB RAM + 4 MB spill -> OOM!)
            "SELECT \"raw_data\", COUNT(*) AS c FROM __STREAM__ GROUP BY \"raw_data\"",
            // 2. Unbounded list(DISTINCT raw_data ORDER BY raw_data) (~40 MB -> OOM!)
            "SELECT \"class_uid\", list(DISTINCT \"raw_data\" ORDER BY \"raw_data\") AS v FROM __STREAM__ GROUP BY \"class_uid\"",
            // 3. `NanoLowerUdf` on wide strings into high-cardinality GROUP BY (~40 MB -> OOM!)
            "SELECT nano_lower(\"raw_data\") AS lr, COUNT(*) AS c FROM __STREAM__ GROUP BY lr",
            // 4. Production query shape with bounded `min(DISTINCT ..., 100)` (~40 MB -> OOM or clean bounded Ok!)
            "SELECT \"class_uid\", COALESCE(min(DISTINCT NULLIF(LEFT(\"raw_data\", 2048), ''), 100) FILTER (WHERE NULLIF(LEFT(\"raw_data\", 2048), '') IS NOT NULL), CAST([] AS VARCHAR[])) AS v, COUNT(DISTINCT \"device.hostname\") AS dc_h, COUNT(*) AS c FROM __STREAM__ GROUP BY \"class_uid\"",
        ];

        for (idx, sql_tmpl) in torture_queries.iter().enumerate() {
            let exec = DuckDbExecutor::open(cfg.clone()).unwrap();
            // 50 batches × 128 rows × 8 KiB ≈ 50 MiB >> 4 MB memory + 4 MB spill
            let rx = make_stream(Arc::clone(&schema), 50, 128);
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
            let (hi, lo) = guard.split_u64();
            let sql = sql_tmpl.replace(
                "__STREAM__",
                &format!("{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"),
            );
            let outcome = query_test_sql_to_json(&exec, &sql);
            if idx < 3 {
                // Queries 1..3 MUST exceed 4MB RAM + 4MB spill and return a clean Rust Err (never SIGABRT!).
                let err = outcome.expect_err(&format!(
                    "torture query #{idx} should hit OOM/temp-dir cap cleanly instead of fitting in 4MB"
                ));
                let msg = err.to_string().to_ascii_lowercase();
                assert!(
                    msg.contains("out of memory")
                        || msg.contains("temp")
                        || msg.contains("memory")
                        || msg.contains("alloc")
                        || msg.contains("duckdb"),
                    "torture query #{idx} returned unexpected error: {err}"
                );
            } else {
                // Query 4 may either hit temp-dir cap cleanly (`Err`) or succeed with <= 100 items (`Ok`).
                if let Ok(rows) = outcome {
                    assert_eq!(rows.len(), 1);
                    let arr = rows[0]["v"].as_array().unwrap();
                    assert!(arr.len() <= 100);
                }
            }
        }

        // 5. Direct C++ `try/catch` guard verification: trigger `duckdb::OutOfMemoryException`
        // inside `duckdb_vector_assign_string_element_len` (StreamArrowVTab) and inside
        // `duckdb_list_vector_reserve` under a 2 MB `memory_limit` with zero spill.
        // Without `csrc/duckdb_capi_guard.cpp`, either call immediately aborts the process with
        // `fatal runtime error: Rust cannot catch foreign exceptions, aborting`.
        let tight_cfg = DuckDbConfig {
            memory_limit: "2MB".to_string(),
            temp_directory: Some(spill_dir.path().to_path_buf()),
            max_temp_directory_size: "1MB".to_string(),
            threads: 1,
            preserve_insertion_order: false,
        };
        {
            let exec = DuckDbExecutor::open(tight_cfg.clone()).unwrap();
            let s = Arc::new(Schema::new(vec![Field::new("huge", DataType::Utf8, false)]));
            let big = "W".repeat(4 * 1024 * 1024);
            let rb = RecordBatch::try_new(
                Arc::clone(&s),
                vec![Arc::new(StringArray::from(vec![big.as_str()])) as ArrayRef],
            )
            .unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            tx.send(Ok(rb)).unwrap();
            drop(tx);
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&s), rx, None);
            let (hi, lo) = guard.split_u64();
            let sql = format!(
                "SELECT length(\"huge\") FROM {STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"
            );
            let err = query_test_sql_to_json(&exec, &sql)
                .expect_err("4 MiB string on 2 MB DuckDB must fail cleanly via C++ guard");
            let msg = err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("duckdb_vector_assign_string_element_len")
                    || msg.contains("out of memory")
                    || msg.contains("memory"),
                "expected guarded OOM error, got: {err}"
            );
        }
        {
            // Direct `NanoLowerUdf` OOM guard test: `repeat('A', 4_000_000)` -> `nano_lower(...)`
            // on a 2 MB DuckDB connection catches OOM inside `NanoLowerUdf` cleanly.
            let exec = DuckDbExecutor::open(tight_cfg).unwrap();
            let res = query_test_sql_to_json(
                &exec,
                "SELECT length(nano_lower(repeat('A', 4000000)))",
            );
            if let Err(err) = res {
                let msg = err.to_string().to_ascii_lowercase();
                assert!(
                    msg.contains("out of memory")
                        || msg.contains("memory")
                        || msg.contains("duckdb_vector_assign_string_element_len"),
                    "unexpected NanoLowerUdf OOM error: {err}"
                );
            }
        }
    }

    #[test]
    fn v26_rc5_nano_lower_and_regex_vscalar_parity() {
        let conn = Connection::open_in_memory().unwrap();
        register_nano_parity_udfs(&conn).unwrap();

        let sql = "WITH t(idx, s) AS (
            VALUES
                (0, 'Hello WORLD'),
                (1, 'already_lower_1234567890_over_12_bytes'),
                (2, 'UPPER_OVER_12_BYTES_STRING_HEAP_TEST'),
                (3, ''),
                (4, NULL),
                (5, 'İSTANBUL'),
                (6, 'ΟΔΥΣΣΕΥΣ')
        )
        SELECT idx, nano_lower(s) AS low FROM t ORDER BY idx";
        let mut stmt = conn.prepare(sql).unwrap();
        let rows: Vec<(i32, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();

        assert_eq!(
            rows,
            vec![
                (0, Some("hello world".to_string())),
                (1, Some("already_lower_1234567890_over_12_bytes".to_string())),
                (2, Some("upper_over_12_bytes_string_heap_test".to_string())),
                (3, Some(String::new())),
                (4, None),
                (5, Some("İSTANBUL".to_lowercase())),
                (6, Some("ΟΔΥΣΣΕΥΣ".to_lowercase())),
            ]
        );
        // Confirm Turkish İ -> "i\u{307}" and Greek final Σ -> 'ς' (exact Rust `str::to_lowercase`!).
        assert_eq!(rows[5].1.as_deref(), Some("i\u{307}stanbul"));
        assert_eq!(rows[6].1.as_deref(), Some("οδυσσευς"));

        // Verify `nano_regex` parity (NULLs -> false, Unicode \w, case-insensitive).
        let rsql = "WITH t(idx, txt, pat, ci) AS (
            VALUES
                (0, 'Admin_42', '^admin_\\d+$', true),
                (1, 'Admin_42', '^admin_\\d+$', false),
                (2, NULL, '.*', true),
                (3, 'abc', NULL, true),
                (4, 'café', '^\\w+$', false),
                (5, 'AbC', 'abc', NULL)
        )
        SELECT idx, nano_regex(txt, pat, ci) FROM t ORDER BY idx";
        let mut rstmt = conn.prepare(rsql).unwrap();
        let rrows: Vec<(i32, bool)> = rstmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            rrows,
            vec![
                (0, true),
                (1, false),
                (2, false),
                (3, false),
                (4, true),
                (5, false),
            ]
        );
    }

    #[test]
    fn v26_rc5_values_and_list_parity_duplicates_nulls_empty_and_caps() {
        let mut col_types = HashMap::new();
        col_types.insert("grp".to_string(), DataType::Utf8);
        col_types.insert("val".to_string(), DataType::Utf8);
        col_types.insert("host".to_string(), DataType::Utf8);
        col_types.insert("flag".to_string(), DataType::Int64);

        let val_sql = agg_func_to_duckdb_sql(&AggFunc::Values("val".into()), &col_types);
        let list_sql = agg_func_to_duckdb_sql(&AggFunc::List("val".into()), &col_types);
        let eval_val_sql = agg_func_to_duckdb_sql(
            &AggFunc::EvalArg {
                kind: EvalAggKind::Values,
                expr: Box::new(EvalExpr::FuncCall {
                    name: "lower".into(),
                    args: vec![EvalExpr::Field("val".into())],
                }),
            },
            &col_types,
        );
        let filt_val_sql = agg_func_to_duckdb_sql(
            &AggFunc::Filtered {
                inner: Box::new(AggFunc::Values("val".into())),
                filter: Box::new(FilterExpr::Compare {
                    field: "flag".into(),
                    op: CmpOp::Eq,
                    value: "1".into(),
                }),
            },
            &col_types,
        );
        assert!(
            val_sql.contains("min(DISTINCT "),
            "AggFunc::Values must use bounded min(DISTINCT ..., 100), got: {val_sql}"
        );
        assert!(
            eval_val_sql.contains("min(DISTINCT "),
            "EvalAggKind::Values must use bounded min(DISTINCT ..., 100), got: {eval_val_sql}"
        );

        let schema = Arc::new(Schema::new(vec![
            Field::new("grp", DataType::Utf8, false),
            Field::new("val", DataType::Utf8, true),
            Field::new("host", DataType::Utf8, true),
            Field::new("flag", DataType::Int64, false),
        ]));

        let mut grps = Vec::new();
        let mut vals: Vec<Option<String>> = Vec::new();
        let mut hosts: Vec<Option<String>> = Vec::new();
        let mut flags = Vec::new();

        // Group "dups": 'a' repeated 150 times + 'c', 'b', NULL, '' -> values() MUST be ["a", "b", "c"]!
        // (Proves duplicates repeating >100 times do NOT crowd out distinct values!)
        for i in 0..150 {
            grps.push("dups".to_string());
            vals.push(Some("a".to_string()));
            hosts.push(Some(format!("h{}", i % 3)));
            flags.push(if i == 0 { 1 } else { 0 });
        }
        for (v, f) in [(Some("c"), 1), (None, 1), (Some(""), 1), (Some("b"), 0)] {
            grps.push("dups".to_string());
            vals.push(v.map(str::to_string));
            hosts.push(Some("h0".to_string()));
            flags.push(f);
        }

        // Group "empty_only": only NULL and "" -> values() & list() MUST be [] (non-NULL empty array)!
        for v in [None, Some(""), None] {
            grps.push("empty_only".to_string());
            vals.push(v.map(str::to_string));
            hosts.push(None);
            flags.push(1);
        }

        // Group "many": 150 distinct values v000..v149 inserted in reverse order ->
        // values() MUST return sorted smallest 100 (v000..v099); list() MUST cap at 100 items!
        for i in (0..150).rev() {
            grps.push("many".to_string());
            vals.push(Some(format!("V{i:03}")));
            hosts.push(Some(format!("m{}", i % 5)));
            flags.push(if i < 5 { 1 } else { 0 });
        }

        // Group "long": string of length 3000 -> MUST be truncated to exactly 2048 chars!
        grps.push("long".to_string());
        vals.push(Some("L".repeat(3000)));
        hosts.push(Some("hl".to_string()));
        flags.push(1);

        let rb = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(StringArray::from(grps)) as ArrayRef,
                Arc::new(StringArray::from(vals)) as ArrayRef,
                Arc::new(StringArray::from(hosts)) as ArrayRef,
                Arc::new(Int64Array::from(flags)) as ArrayRef,
            ],
        )
        .unwrap();

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        tx.send(Ok(rb)).unwrap();
        drop(tx);
        let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
        let (hi, lo) = guard.split_u64();

        let sql = format!(
            "SELECT \"grp\", {val_sql} AS vals, {list_sql} AS lst, {eval_val_sql} AS eval_vals, \
             {filt_val_sql} AS filt_vals, COUNT(DISTINCT NULLIF(\"host\", '')) AS dc_h, COUNT(*) AS cnt \
             FROM {STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT)) \
             GROUP BY \"grp\" ORDER BY \"grp\""
        );
        let rows = query_test_sql_to_json(&exec, &sql).unwrap();
        assert_eq!(rows.len(), 4);

        // 0: "dups"
        assert_eq!(rows[0]["grp"], json!("dups"));
        assert_eq!(rows[0]["vals"], json!(["a", "b", "c"]));
        assert_eq!(rows[0]["eval_vals"], json!(["a", "b", "c"]));
        assert_eq!(rows[0]["filt_vals"], json!(["a", "c"]));
        assert_eq!(rows[0]["lst"].as_array().unwrap().len(), 100);
        assert_eq!(rows[0]["dc_h"], json!(3));
        assert_eq!(rows[0]["cnt"], json!(154));

        // 1: "empty_only"
        assert_eq!(rows[1]["grp"], json!("empty_only"));
        assert_eq!(rows[1]["vals"], json!([]));
        assert_eq!(rows[1]["lst"], json!([]));
        assert_eq!(rows[1]["eval_vals"], json!([]));
        assert_eq!(rows[1]["filt_vals"], json!([]));
        assert_eq!(rows[1]["dc_h"], json!(0));

        // 2: "long"
        assert_eq!(rows[2]["grp"], json!("long"));
        let long_vals = rows[2]["vals"].as_array().unwrap();
        assert_eq!(long_vals.len(), 1);
        assert_eq!(long_vals[0].as_str().unwrap().len(), 2048);
        let long_lst = rows[2]["lst"].as_array().unwrap();
        assert_eq!(long_lst.len(), 1);
        assert_eq!(long_lst[0].as_str().unwrap().len(), 2048);

        // 3: "many"
        assert_eq!(rows[3]["grp"], json!("many"));
        let expected_vals: Vec<Value> = (0..100).map(|i| json!(format!("V{i:03}"))).collect();
        let expected_eval_vals: Vec<Value> = (0..100).map(|i| json!(format!("v{i:03}"))).collect();
        let expected_filt_vals: Vec<Value> = (0..5).map(|i| json!(format!("V{i:03}"))).collect();
        assert_eq!(rows[3]["vals"], Value::Array(expected_vals));
        assert_eq!(rows[3]["eval_vals"], Value::Array(expected_eval_vals));
        assert_eq!(rows[3]["filt_vals"], Value::Array(expected_filt_vals));
        assert_eq!(rows[3]["lst"].as_array().unwrap().len(), 100);
        assert_eq!(rows[3]["dc_h"], json!(5));

        // Empty input table (0 rows) with ungrouped values() -> single row with `[]`.
        let (tx_empty, rx_empty) = std::sync::mpsc::sync_channel(1);
        drop(tx_empty);
        let guard_empty =
            StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx_empty, None);
        let (ehi, elo) = guard_empty.split_u64();
        let empty_sql = format!(
            "SELECT {val_sql} AS vals, {list_sql} AS lst \
             FROM {STREAM_ARROW_VTAB_NAME}(CAST({ehi} AS UBIGINT), CAST({elo} AS UBIGINT))"
        );
        let empty_rows = query_test_sql_to_json(&exec, &empty_sql).unwrap();
        assert_eq!(empty_rows.len(), 1);
        assert_eq!(empty_rows[0]["vals"], json!([]));
        assert_eq!(empty_rows[0]["lst"], json!([]));
    }

    #[test]
    fn v26_rc5_dictionary_array_respects_stream_arrow_chunk_max_bytes() {
        use crate::arrow::array::{BinaryArray, DictionaryArray};
        use crate::arrow::datatypes::{Int32Type, Int8Type, UInt16Type};

        // 1. Wide Dictionary<Int32, Utf8>: 256 rows referencing a 16 KiB string value ->
        // 512 KiB / 16 KiB = 32 rows/chunk (instead of blindly emitting all 256 rows!).
        let payload_16k = "D".repeat(16 * 1024);
        let dict_vals = Arc::new(StringArray::from(vec![payload_16k.as_str(), "short"])) as ArrayRef;
        let dict_keys = Int32Array::from_iter_values(std::iter::repeat(0i32).take(256));
        let dict_arr = DictionaryArray::<Int32Type>::try_new(dict_keys, Arc::clone(&dict_vals)).unwrap();
        let dict_schema = Arc::new(Schema::new(vec![Field::new(
            "raw_data",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            true,
        )]));
        let dict_rb = RecordBatch::try_new(
            Arc::clone(&dict_schema),
            vec![Arc::new(dict_arr) as ArrayRef],
        )
        .unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&dict_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            32
        );
        // Sliced DictionaryArray keeps accurate byte accounting.
        let dict_sliced = dict_rb.slice(10, 100);
        assert_eq!(
            compute_stream_arrow_chunk_len(&dict_sliced, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            32
        );

        // 2. Alternating NULL / 16 KiB keys across 256 rows -> 32 non-null rows fit in 64 rows
        // (rows 0..64 have 32 non-null × 16 KiB = 512 KiB; row 64 is NULL so 65 rows also fit!).
        let nullable_keys = Int8Array::from_iter((0..256).map(|i| if i % 2 == 0 { None } else { Some(0i8) }));
        let nullable_dict =
            DictionaryArray::<Int8Type>::try_new(nullable_keys, Arc::clone(&dict_vals)).unwrap();
        let nullable_schema = Arc::new(Schema::new(vec![Field::new(
            "raw_data",
            DataType::Dictionary(Box::new(DataType::Int8), Box::new(DataType::Utf8)),
            true,
        )]));
        let nullable_rb = RecordBatch::try_new(
            Arc::clone(&nullable_schema),
            vec![Arc::new(nullable_dict) as ArrayRef],
        )
        .unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&nullable_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            65
        );

        // 3. UInt16 keys over Binary values (8 KiB each) -> 512 KiB / 8 KiB = 64 rows.
        let bin_8k = vec![0xABu8; 8 * 1024];
        let bin_vals = Arc::new(BinaryArray::from_opt_vec(vec![Some(bin_8k.as_slice())])) as ArrayRef;
        let bin_keys = UInt16Array::from_iter_values(std::iter::repeat(0u16).take(200));
        let bin_dict = DictionaryArray::<UInt16Type>::try_new(bin_keys, bin_vals).unwrap();
        let bin_schema = Arc::new(Schema::new(vec![Field::new(
            "blob_col",
            DataType::Dictionary(Box::new(DataType::UInt16), Box::new(DataType::Binary)),
            true,
        )]));
        let bin_rb = RecordBatch::try_new(bin_schema, vec![Arc::new(bin_dict) as ArrayRef]).unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&bin_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            64
        );

        // 4. Empty dictionary values with all-null keys -> 0 varlen bytes (never panics).
        let empty_vals = Arc::new(StringArray::from(Vec::<&str>::new())) as ArrayRef;
        let all_null_keys = Int32Array::from(vec![None, None, None]);
        let empty_dict = DictionaryArray::<Int32Type>::try_new(all_null_keys, empty_vals).unwrap();
        assert_eq!(array_slice_varlen_bytes(&empty_dict, 0, 3), 0);

        // 5. Primitive dictionary values -> fast path returns 0 bytes -> full 2,048 rows.
        let prim_vals = Arc::new(Int64Array::from(vec![10, 20, 30])) as ArrayRef;
        let prim_keys = Int32Array::from_iter_values((0..2048).map(|i| i % 3));
        let prim_dict = DictionaryArray::<Int32Type>::try_new(prim_keys, prim_vals).unwrap();
        let prim_schema = Arc::new(Schema::new(vec![Field::new(
            "num_dict",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Int64)),
            false,
        )]));
        let prim_rb =
            RecordBatch::try_new(prim_schema, vec![Arc::new(prim_dict) as ArrayRef]).unwrap();
        assert_eq!(
            compute_stream_arrow_chunk_len(&prim_rb, 0, 2048, STREAM_ARROW_CHUNK_MAX_BYTES),
            2048
        );

        // 6. End-to-end stream of a nullable DictionaryArray through `ocsf_stream_arrow`.
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let small_dict_rb = nullable_rb.slice(0, 4); // [NULL, 16KiB, NULL, 16KiB]
        tx.send(Ok(small_dict_rb)).unwrap();
        drop(tx);
        let guard = StreamRegistrationGuard::register_with_cancel(nullable_schema, rx, None);
        let (hi, lo) = guard.split_u64();
        let sql = format!(
            "SELECT COUNT(*) AS total, COUNT(raw_data) AS non_null, MAX(length(raw_data)) AS max_len \
             FROM {STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"
        );
        let rows = query_test_sql_to_json(&exec, &sql).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["total"], json!(4));
        assert_eq!(rows[0]["non_null"], json!(2));
        assert_eq!(rows[0]["max_len"], json!(16 * 1024));
    }

    #[test]
    fn v26_rc5_fixed_size_binary_16_uuid_vs_blob_top_level_and_nested() {
        use crate::arrow::array::{FixedSizeBinaryArray, FixedSizeListArray, MapArray, StructArray};
        use crate::arrow::buffer::{NullBuffer, OffsetBuffer, ScalarBuffer};
        use crate::arrow::datatypes::Fields;

        let u0 = uuid::Uuid::from_u128(0x11223344_5566_7788_99aa_bbccddeeff00);
        let u1 = uuid::Uuid::from_u128(0xfedcba98_7654_3210_0123_456789abcdef);
        let raw0 = [0x01u8; 16];
        let raw1 = [0xFEu8; 16];

        let uuid_meta = || {
            HashMap::from([(
                "ARROW:extension:name".to_string(),
                DUCKDB_UUID_EXTENSION_NAME.to_string(),
            )])
        };

        let top_uuid_field =
            Field::new("top_uuid", DataType::FixedSizeBinary(16), true).with_metadata(uuid_meta());
        let top_blob_field = Field::new("top_blob16", DataType::FixedSizeBinary(16), true);

        let top_uuid_arr = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            [Some(u0.as_bytes().as_slice()), None, Some(u1.as_bytes().as_slice())].into_iter(),
            16,
        )
        .unwrap();
        let top_blob_arr = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            [Some(raw0.as_slice()), None, Some(raw1.as_slice())].into_iter(),
            16,
        )
        .unwrap();

        // Struct containing BOTH an `arrow.uuid` FixedSizeBinary(16) and a plain FixedSizeBinary(16).
        let struct_fields = Fields::from(vec![
            Field::new("u", DataType::FixedSizeBinary(16), true).with_metadata(uuid_meta()),
            Field::new("b", DataType::FixedSizeBinary(16), true),
        ]);
        let struct_arr = StructArray::try_new(
            struct_fields.clone(),
            vec![
                Arc::new(top_uuid_arr.clone()) as ArrayRef,
                Arc::new(top_blob_arr.clone()) as ArrayRef,
            ],
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        // List of `arrow.uuid` FixedSizeBinary(16).
        let list_uuid_child =
            Arc::new(Field::new("item", DataType::FixedSizeBinary(16), true).with_metadata(uuid_meta()));
        let list_uuid_vals = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            [Some(u0.as_bytes().as_slice()), Some(u1.as_bytes().as_slice())].into_iter(),
            16,
        )
        .unwrap();
        let list_uuid_arr = ListArray::try_new(
            Arc::clone(&list_uuid_child),
            OffsetBuffer::new(ScalarBuffer::from(vec![0i32, 1, 1, 2])),
            Arc::new(list_uuid_vals),
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        // FixedSizeList(2) of `arrow.uuid` FixedSizeBinary(16).
        let fsl_uuid_child =
            Arc::new(Field::new("item", DataType::FixedSizeBinary(16), true).with_metadata(uuid_meta()));
        let fsl_uuid_vals = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            [
                Some(u0.as_bytes().as_slice()),
                Some(u1.as_bytes().as_slice()),
                None,
                None,
                Some(u1.as_bytes().as_slice()),
                Some(u0.as_bytes().as_slice()),
            ]
            .into_iter(),
            16,
        )
        .unwrap();
        let fsl_uuid_arr = FixedSizeListArray::try_new(
            Arc::clone(&fsl_uuid_child),
            2,
            Arc::new(fsl_uuid_vals),
            Some(NullBuffer::from(vec![true, false, true])),
        )
        .unwrap();

        // Map<Utf8, UUID>.
        let map_kv_fields = Fields::from(vec![
            Field::new("keys", DataType::Utf8, false),
            Field::new("values", DataType::FixedSizeBinary(16), true).with_metadata(uuid_meta()),
        ]);
        let map_entries = StructArray::try_new(
            map_kv_fields.clone(),
            vec![
                Arc::new(StringArray::from(vec!["k0", "k2"])) as ArrayRef,
                Arc::new(
                    FixedSizeBinaryArray::try_from_sparse_iter_with_size(
                        [Some(u0.as_bytes().as_slice()), Some(u1.as_bytes().as_slice())].into_iter(),
                        16,
                    )
                    .unwrap(),
                ) as ArrayRef,
            ],
            None,
        )
        .unwrap();
        let map_entries_field =
            Arc::new(Field::new("entries", DataType::Struct(map_kv_fields), false));
        let map_uuid_arr = MapArray::try_new(
            Arc::clone(&map_entries_field),
            OffsetBuffer::new(ScalarBuffer::from(vec![0i32, 1, 1, 2])),
            map_entries,
            Some(NullBuffer::from(vec![true, false, true])),
            false,
        )
        .unwrap();

        let schema = Arc::new(Schema::new(vec![
            top_uuid_field,
            top_blob_field,
            Field::new("st", DataType::Struct(struct_fields), true),
            Field::new("lst_u", DataType::List(list_uuid_child), true),
            Field::new("fsl_u", DataType::FixedSizeList(fsl_uuid_child, 2), true),
            Field::new("map_u", DataType::Map(map_entries_field, false), true),
        ]));
        let rb = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(top_uuid_arr) as ArrayRef,
                Arc::new(top_blob_arr) as ArrayRef,
                Arc::new(struct_arr) as ArrayRef,
                Arc::new(list_uuid_arr) as ArrayRef,
                Arc::new(fsl_uuid_arr) as ArrayRef,
                Arc::new(map_uuid_arr) as ArrayRef,
            ],
        )
        .unwrap();

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        tx.send(Ok(rb.clone())).unwrap();
        tx.send(Ok(rb.slice(1, 2))).unwrap();
        drop(tx);

        let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
        let (hi, lo) = guard.split_u64();
        let sql = format!(
            "SELECT
                typeof(top_uuid) AS tu_ty,
                CAST(top_uuid AS VARCHAR) AS tu_val,
                typeof(top_blob16) AS tb_ty,
                octet_length(top_blob16) AS tb_len,
                hex(top_blob16) AS tb_hex,
                typeof(st.u) AS su_ty,
                CAST(st.u AS VARCHAR) AS su_val,
                typeof(st.b) AS sb_ty,
                hex(st.b) AS sb_hex,
                typeof(lst_u) AS lu_ty,
                CAST(lst_u[1] AS VARCHAR) AS lu_first,
                typeof(fsl_u) AS fu_ty,
                CAST(fsl_u[1] AS VARCHAR) AS fu_first,
                CAST(map_u['k0'] AS VARCHAR) AS mu_k0,
                CAST(map_u['k2'] AS VARCHAR) AS mu_k2
             FROM {STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"
        );
        let rows = query_test_sql_to_json(&exec, &sql).unwrap();
        assert_eq!(rows.len(), 5);

        // Row 0: non-null UUID vs BLOB distinctions across top-level + Struct + List + FSL + Map.
        assert_eq!(rows[0]["tu_ty"], json!("UUID"));
        assert_eq!(rows[0]["tu_val"], json!(u0.to_string()));
        assert_eq!(rows[0]["tb_ty"], json!("BLOB"));
        assert_eq!(rows[0]["tb_len"], json!(16));
        assert_eq!(rows[0]["tb_hex"], json!("01".repeat(16)));
        assert_eq!(rows[0]["su_ty"], json!("UUID"));
        assert_eq!(rows[0]["su_val"], json!(u0.to_string()));
        assert_eq!(rows[0]["sb_ty"], json!("BLOB"));
        assert_eq!(rows[0]["sb_hex"], json!("01".repeat(16)));
        assert_eq!(rows[0]["lu_ty"], json!("UUID[]"));
        assert_eq!(rows[0]["lu_first"], json!(u0.to_string()));
        assert_eq!(rows[0]["fu_ty"], json!("UUID[2]"));
        assert_eq!(rows[0]["fu_first"], json!(u0.to_string()));
        assert_eq!(rows[0]["mu_k0"], json!(u0.to_string()));

        // Row 1 & 3: NULL rows.
        for idx in [1usize, 3usize] {
            assert_eq!(rows[idx]["tu_val"], Value::Null);
            assert_eq!(rows[idx]["tb_hex"], Value::Null);
            assert_eq!(rows[idx]["su_val"], Value::Null);
            assert_eq!(rows[idx]["lu_first"], Value::Null);
            assert_eq!(rows[idx]["fu_first"], Value::Null);
        }

        // Row 2 & 4 (unsliced + sliced): second UUID and raw 16-byte BLOB.
        for idx in [2usize, 4usize] {
            assert_eq!(rows[idx]["tu_val"], json!(u1.to_string()));
            assert_eq!(rows[idx]["tb_hex"], json!("FE".repeat(16)));
            assert_eq!(rows[idx]["su_val"], json!(u1.to_string()));
            assert_eq!(rows[idx]["sb_hex"], json!("FE".repeat(16)));
            assert_eq!(rows[idx]["lu_first"], json!(u1.to_string()));
            assert_eq!(rows[idx]["fu_first"], json!(u1.to_string()));
            assert_eq!(rows[idx]["mu_k2"], json!(u1.to_string()));
        }

        // Defensive FixedSizeList bound check: mismatched bound width returns clean Err.
        let fsl_lt = LogicalTypeHandle::array(&LogicalTypeHandle::from(LogicalTypeId::Integer), 2);
        let mut fsl_chunk = DataChunkHandle::new(&[fsl_lt]);
        let wrong_width_schema = Schema::new(vec![Field::new(
            "a",
            DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Int32, true)), 3),
            true,
        )]);
        let fsl_rb = RecordBatch::try_new(
            Arc::new(Schema::new(vec![Field::new(
                "a",
                DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Int32, true)), 2),
                true,
            )])),
            vec![Arc::new(
                FixedSizeListArray::try_new(
                    Arc::new(Field::new("item", DataType::Int32, true)),
                    2,
                    Arc::new(Int32Array::from(vec![1, 2])),
                    None,
                )
                .unwrap(),
            ) as ArrayRef],
        )
        .unwrap();
        let err =
            record_batch_to_duckdb_data_chunk_safe(&fsl_rb, &wrong_width_schema, &mut fsl_chunk)
                .unwrap_err();
        assert!(err.to_string().contains("width"), "unexpected error: {err}");
    }

    #[test]
    fn v26_rc5_capi_guard_empty_slice_dangling_ptr_and_child_vector_guards() {
        // 1. Rust `&[]` has a non-null dangling pointer (`0x1`). Verify the C++ guard normalizes
        // `str_len == 0` to `""` and writes a valid empty VARCHAR element into a DuckDB vector.
        let empty: &[u8] = &[];
        assert!(empty.is_empty());
        assert_eq!(
            empty.as_ptr(),
            std::ptr::NonNull::<u8>::dangling().as_ptr(),
            "empty Rust slice must have NonNull::dangling() pointer"
        );
        let chunk = DataChunkHandle::new(&[LogicalTypeHandle::from(LogicalTypeId::Varchar)]);
        let vec_ptr = unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(chunk.get_ptr(), 0) };
        assert!(!vec_ptr.is_null());
        safe_vector_assign_string_element_len(vec_ptr, 0, empty).unwrap();
        safe_vector_assign_string_element_len(vec_ptr, 1, b"over_twelve_bytes_heap_str").unwrap();
        safe_data_chunk_set_size(chunk.get_ptr(), 2).unwrap();

        let flat = chunk.flat_vector(0);
        let mut raw0 = unsafe { flat.as_mut_ptr::<duckdb::ffi::duckdb_string_t>().read() };
        let mut ds0 = duckdb::types::DuckString::new(&mut raw0);
        assert_eq!(ds0.as_str(), "");
        let mut raw1 = unsafe { flat.as_mut_ptr::<duckdb::ffi::duckdb_string_t>().add(1).read() };
        let mut ds1 = duckdb::types::DuckString::new(&mut raw1);
        assert_eq!(ds1.as_str(), "over_twelve_bytes_heap_str");

        // 2. `safe_struct_vector_get_child`: valid indices succeed, out-of-bounds index catches
        // DuckDB's C++ `InternalException` cleanly (never aborts!), null vector returns Err.
        let struct_lt = LogicalTypeHandle::struct_type(&[
            ("a", LogicalTypeHandle::from(LogicalTypeId::Integer)),
            ("b", LogicalTypeHandle::from(LogicalTypeId::Varchar)),
        ]);
        let struct_chunk = DataChunkHandle::new(&[struct_lt]);
        let struct_vec =
            unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(struct_chunk.get_ptr(), 0) };
        assert!(!safe_struct_vector_get_child(struct_vec, 0).unwrap().is_null());
        assert!(!safe_struct_vector_get_child(struct_vec, 1).unwrap().is_null());
        let oob_err = safe_struct_vector_get_child(struct_vec, 99).unwrap_err();
        assert!(
            oob_err.to_string().contains("duckdb_struct_vector_get_child"),
            "expected guarded struct child OOB error, got: {oob_err}"
        );
        let null_err = safe_struct_vector_get_child(std::ptr::null_mut(), 0).unwrap_err();
        assert!(null_err.to_string().contains("null vector"), "got: {null_err}");

        // 3. `safe_list_vector_get_child` & `safe_array_vector_get_child`: valid + null vector checks.
        let list_chunk = DataChunkHandle::new(&[LogicalTypeHandle::list(&LogicalTypeHandle::from(
            LogicalTypeId::Integer,
        ))]);
        let list_vec =
            unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(list_chunk.get_ptr(), 0) };
        assert!(!safe_list_vector_get_child(list_vec).unwrap().is_null());
        let list_null_err = safe_list_vector_get_child(std::ptr::null_mut()).unwrap_err();
        assert!(list_null_err.to_string().contains("null vector"), "got: {list_null_err}");

        let arr_chunk = DataChunkHandle::new(&[LogicalTypeHandle::array(
            &LogicalTypeHandle::from(LogicalTypeId::Integer),
            2,
        )]);
        let arr_vec = unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(arr_chunk.get_ptr(), 0) };
        assert!(!safe_array_vector_get_child(arr_vec).unwrap().is_null());
        let arr_null_err = safe_array_vector_get_child(std::ptr::null_mut()).unwrap_err();
        assert!(arr_null_err.to_string().contains("null vector"), "got: {arr_null_err}");
    }

    #[test]
    fn v26_rc5_vscalar_output_vector_ptr_layout_guard_and_nano_lower_parity() {
        // 1. Dummy non-pointer-sized `WritableVector` implementations (0-byte ZST and 16-byte struct)
        // MUST fail cleanly on layout check BEFORE reading any bytes.
        struct ZstWritableVector;
        impl WritableVector for ZstWritableVector {
            fn flat_vector(&mut self) -> duckdb::core::FlatVector<'_> {
                unreachable!("layout check must reject ZST before calling flat_vector")
            }
            fn list_vector(&mut self) -> duckdb::core::ListVector<'_> {
                unreachable!()
            }
            fn array_vector(&mut self) -> duckdb::core::ArrayVector<'_> {
                unreachable!()
            }
            fn struct_vector(&mut self) -> duckdb::core::StructVector<'_> {
                unreachable!()
            }
        }
        #[allow(dead_code)]
        struct WideWritableVector([u64; 2]);
        impl WritableVector for WideWritableVector {
            fn flat_vector(&mut self) -> duckdb::core::FlatVector<'_> {
                unreachable!("layout check must reject 16-byte struct before calling flat_vector")
            }
            fn list_vector(&mut self) -> duckdb::core::ListVector<'_> {
                unreachable!()
            }
            fn array_vector(&mut self) -> duckdb::core::ArrayVector<'_> {
                unreachable!()
            }
            fn struct_vector(&mut self) -> duckdb::core::StructVector<'_> {
                unreachable!()
            }
        }

        let mut zst = ZstWritableVector;
        let zst_err = unsafe { vscalar_output_vector_ptr(&mut zst) }.unwrap_err();
        assert!(
            zst_err.to_string().contains("layout mismatch"),
            "expected layout mismatch for ZST, got: {zst_err}"
        );

        let mut wide = WideWritableVector([0, 0]);
        let wide_err = unsafe { vscalar_output_vector_ptr(&mut wide) }.unwrap_err();
        assert!(
            wide_err.to_string().contains("layout mismatch"),
            "expected layout mismatch for wide struct, got: {wide_err}"
        );

        // 2. Real `duckdb_vector` implementing `WritableVector` succeeds and round-trips exact ptr.
        let chunk = DataChunkHandle::new(&[LogicalTypeHandle::from(LogicalTypeId::Varchar)]);
        let mut raw_vec = unsafe { duckdb::ffi::duckdb_data_chunk_get_vector(chunk.get_ptr(), 0) };
        let recovered = unsafe { vscalar_output_vector_ptr(&mut raw_vec) }.unwrap();
        assert_eq!(recovered, raw_vec);

        // 3. `NanoLowerUdf` end-to-end parity across empty, ASCII, long heap, NULL, and Unicode.
        let conn = Connection::open_in_memory().unwrap();
        register_nano_parity_udfs(&conn).unwrap();
        let cases = [
            Some(""),
            Some("abc"),
            Some("ABC_DEF_GHI_JKL_MNO"),
            Some("already_lower_over_twelve_bytes"),
            None,
            Some("İSTANBUL"),
            Some("ΟΔΥΣΣΕΥΣ"),
            Some("GROẞE_STRASSE"),
        ];
        for case in cases {
            let actual: Option<String> = conn
                .query_row("SELECT nano_lower(?)", duckdb::params![case], |r| r.get(0))
                .unwrap();
            assert_eq!(actual, case.map(str::to_lowercase));
        }
    }

    #[test]
    fn fable_p2_10_gear2_result_byte_cap_preserves_proportional_row_budget() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let plan = parse_and_optimize("* | table payload").unwrap();

        // 1. Oversized first Arrow batch (~426 KiB) against a 128 KiB `result_byte_cap`:
        // Arrow stops near `byte_cap / 3` (~42.6 KiB) instead of filling all 128 KiB, so
        // `row_map_cap = (byte_cap - arrow_bytes) / 2` retains ~42.6 KiB (~120+ rows, NOT 1 row!).
        let cap_small = 128 * 1024usize;
        exec.set_result_byte_cap(cap_small);
        let batches_small: Vec<RecordBatch> = (0..4usize)
            .map(|b| {
                build_arrow_batch(vec![(
                    "payload".into(),
                    ColumnBuffer::Utf8(
                        (0..500usize)
                            .map(|i| format!("row-{:04}-{}", b * 500 + i, "x".repeat(200)))
                            .collect(),
                    ),
                )])
                .unwrap()
            })
            .collect();
        let schema_small = batches_small[0].schema();
        let res_small = exec
            .execute_plan_over_batches(&plan, schema_small.as_ref(), batches_small, 2_000)
            .unwrap();
        assert!(res_small.truncated, "expected truncated=true when tripping 128 KiB byte_cap");
        assert!(
            res_small.rows.len() >= 50 && res_small.rows.len() < 2_000,
            "expected healthy proportional row count (not ~1 row), got {}",
            res_small.rows.len()
        );
        let small_arrow_bytes: usize = res_small
            .arrow_batches
            .iter()
            .map(RecordBatch::get_array_memory_size)
            .sum();
        let small_row_bytes: usize = res_small.rows.iter().map(estimate_row_map_bytes).sum();
        assert!(
            small_arrow_bytes + 2 * small_row_bytes <= cap_small,
            "dual materialization exceeded byte_cap: arrow={small_arrow_bytes}, rows={small_row_bytes}, cap={cap_small}"
        );

        // 2. Multi-batch stream (~850 KiB across multiple 2,048-row DuckDB chunks) against a
        // 1 MiB `result_byte_cap` (`arrow_byte_cap = ~341 KiB`): stops on batch 2 while keeping
        // hundreds/thousands of rows within budget.
        let cap_multi = 1024 * 1024usize;
        exec.set_result_byte_cap(cap_multi);
        let batches_multi: Vec<RecordBatch> = (0..8usize)
            .map(|b| {
                build_arrow_batch(vec![(
                    "payload".into(),
                    ColumnBuffer::Utf8(
                        (0..1_000usize)
                            .map(|i| format!("row-{:05}-{}", b * 1_000 + i, "y".repeat(100)))
                            .collect(),
                    ),
                )])
                .unwrap()
            })
            .collect();
        let schema_multi = batches_multi[0].schema();
        let res_multi = exec
            .execute_plan_over_batches(&plan, schema_multi.as_ref(), batches_multi, 8_000)
            .unwrap();
        assert!(res_multi.truncated, "expected truncated=true when tripping 1 MiB byte_cap");
        assert!(
            res_multi.rows.len() >= 500 && res_multi.rows.len() < 8_000,
            "expected healthy multi-batch row count (not ~1 row), got {}",
            res_multi.rows.len()
        );
        let multi_arrow_bytes: usize = res_multi
            .arrow_batches
            .iter()
            .map(RecordBatch::get_array_memory_size)
            .sum();
        let multi_row_bytes: usize = res_multi.rows.iter().map(estimate_row_map_bytes).sum();
        assert!(
            multi_arrow_bytes + 2 * multi_row_bytes <= cap_multi,
            "multi-batch dual materialization exceeded byte_cap: arrow={multi_arrow_bytes}, rows={multi_row_bytes}, cap={cap_multi}"
        );
    }

    #[test]
    fn lazy_stream_materialization_keeps_head_before_eventstats_bounded() {
        use crate::query::npl::parse_npl;
        let input_cols = vec![
            "event_time_ms".to_string(),
            "severity_id".to_string(),
            "metadata.log_source".to_string(),
        ];
        let mut input_types = HashMap::new();
        input_types.insert("event_time_ms".to_string(), DataType::Int64);
        input_types.insert("severity_id".to_string(), DataType::Int64);
        input_types.insert("metadata.log_source".to_string(), DataType::Utf8);
        let empty_arr = HashSet::new();
        let empty_right = BTreeMap::new();

        // 1. `* | head 1000 | eventstats count as total | head 20` MUST upgrade `_s0`
        //    (`LIMIT 1000`) to `AS MATERIALIZED` instead of eagerly draining `_stream_src`!
        let head_then_ev = parse_npl(
            "* | head 1000 | eventstats avg(severity_id) as avg_sev, count as total | head 20",
        )
        .unwrap();
        let (sql_bounded, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
            "ocsf_stream_arrow(1)",
            &input_cols,
            &input_types,
            &empty_arr,
            &head_then_ev.stages,
            &empty_right,
        )
        .unwrap();
        assert!(
            !sql_bounded.contains("\"_stream_src\" AS MATERIALIZED"),
            "head-before-eventstats must NOT eagerly materialize _stream_src: {sql_bounded}"
        );
        assert!(
            sql_bounded.contains("\"_s0\" AS MATERIALIZED (SELECT * FROM ocsf_stream_arrow(1) LIMIT 1000)"),
            "expected _s0 LIMIT 1000 CTE to be lazily materialized right before eventstats: {sql_bounded}"
        );

        // 2. `* | eventstats count as total` (no preceding stage) MUST still materialize
        //    `_stream_src` once so the self-join never scans the one-shot Arrow stream twice!
        let direct_ev = parse_npl("* | eventstats count as total").unwrap();
        let (sql_direct, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
            "ocsf_stream_arrow(2)",
            &input_cols,
            &input_types,
            &empty_arr,
            &direct_ev.stages,
            &empty_right,
        )
        .unwrap();
        assert!(
            sql_direct.contains("\"_stream_src\" AS MATERIALIZED (SELECT * FROM ocsf_stream_arrow(2))"),
            "direct eventstats must still materialize _stream_src: {sql_direct}"
        );

        // 3. Multi-DISTINCT `values(a), values(b)` stats MUST stream single-pass via 2-stage
        //    per-branch `UNION ALL` + spillable `ROW_NUMBER() <= 100` WITHOUT materializing raw
        //    input rows into `"_stream_src" AS MATERIALIZED` (`rc.15`).
        let multi_vals = parse_npl(
            "* | head 100 | stats values(severity_id) as sevs, values(metadata.log_source) as srcs",
        )
        .unwrap();
        let (sql_vals, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
            "ocsf_stream_arrow(3)",
            &input_cols,
            &input_types,
            &empty_arr,
            &multi_vals.stages,
            &empty_right,
        )
        .unwrap();
        assert!(
            !sql_vals.contains("\"_stream_src\" AS MATERIALIZED")
                && !sql_vals.contains("\"_s0\" AS MATERIALIZED"),
            "multi-values stats must NOT materialize raw rows into _stream_src/_s0: {sql_vals}"
        );
        assert!(
            sql_vals.contains("UNION ALL") && sql_vals.contains("ROW_NUMBER()"),
            "multi-values stats must use 2-stage spillable UNION ALL + ROW_NUMBER(): {sql_vals}"
        );
    }

    #[test]
    fn rc12_large_wide_class_1005_cold_parquet_export_spills_cleanly_and_improves_zstd_size() {
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use serde_json::json;

        // Build a large wide `class_uid=1005` (Module Activity) L2 segment crossing the
        // `COLD_PARQUET_CHECKPOINT_ROWS` (16,384) threshold (`75,000` rows × ~1.15 KiB raw JSON ≈
        // ~86 MB raw) that previously hit DuckDB OOM under hardcoded in-memory `256MB`.
        const TOTAL_ROWS: usize = 75_000;
        let base_ms = 1_765_000_000_000i64;
        let pad_path = "C:\\Windows\\System32\\DriverStore\\FileRepository\\module_payload_segment_test\\";
        let pad_cmd = "C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule --audit-token=0123456789abcdef0123456789abcdef";
        let pad_raw = "EventRecordID=1005000001 ImageLoaded=ntdll.dll Signed=true Signature=Microsoft Windows Publisher Hashes=SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,MD5=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ProcessGuid={11111111-2222-3333-4444-555555555555} ExtraAuditContext=rc12_cold_parquet_spill_verification_payload_0123456789abcdefghijklmnopqrstuvwxyz";

        let mut recs = Vec::with_capacity(TOTAL_ROWS);
        let mut total_raw_wire_bytes = 0usize;
        for i in 0..TOTAL_ROWS {
            let ts = base_ms + (i as i64) * 10;
            let host_idx = i % 64;
            let mod_idx = i % 128;
            let payload = json!({
                "class_uid": 1005,
                "class_name": "Module Activity",
                "category_uid": 1,
                "category_name": "System Activity",
                "activity_id": 1,
                "activity_name": "Load",
                "severity_id": 1,
                "status_id": 1,
                "time": ts,
                "type_uid": 100501,
                "metadata": {
                    "version": "1.1.0",
                    "product": { "name": "Sysmon", "vendor_name": "Microsoft", "version": "15.14" },
                    "log_name": "Microsoft-Windows-Sysmon/Operational",
                    "log_source": "windows_sysmon",
                    "original_time": "2026-01-15T12:00:00.000Z"
                },
                "device": {
                    "hostname": format!("wks-mod-{host_idx:03}"),
                    "ip": format!("10.20.{}.{}", host_idx / 16, (host_idx % 16) + 1),
                    "os": { "name": "Windows 11 Enterprise", "type": "Windows", "version": "10.0.22631" },
                    "domain": "corp.internal"
                },
                "actor": {
                    "process": {
                        "name": "svchost.exe",
                        "pid": 1000 + (i % 500),
                        "cmd_line": pad_cmd,
                        "uid": format!("proc-guid-{:08x}", i % 4096),
                        "file": { "path": "C:\\Windows\\System32\\svchost.exe", "name": "svchost.exe" }
                    },
                    "user": { "name": format!("svc_user_{}", i % 32), "domain": "CORP" }
                },
                "module": {
                    "base_address": format!("0x7ff8{:08x}", i % 8192),
                    "load_type": "Dynamic",
                    "start_address": format!("0x7ff8{:08x}", (i + 1) % 8192),
                    "file": {
                        "name": format!("mod_{mod_idx:03}.dll"),
                        "path": format!("{pad_path}mod_{mod_idx:03}.dll"),
                        "size": 65536 + (i % 4096),
                        "signature": { "state": "Valid", "signer": "Microsoft Windows" }
                    }
                },
                "message": format!("Image loaded mod_{mod_idx:03}.dll by svchost.exe on wks-mod-{host_idx:03} seq={i}"),
                "raw_data": format!("{pad_raw} seq={i}")
            });
            let wb = 1150;
            total_raw_wire_bytes += wb;
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 1005, 1, (i + 1) as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1005,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 7,
                source_type: "windows_sysmon".to_string(),
                payload,
                wire_bytes: wb,
                matched_rule_ids: Vec::new(),
            });
        }
        assert!(total_raw_wire_bytes >= 80 * 1024 * 1024);

        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "rc12_wide_1005_l2".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_len = seg_bytes.len();
        let seg = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();

        // 1. Export the full 75,000-row (~86 MB raw) wide `1005` segment under a VERY tight
        //    `64MB` DuckDB memory limit (proving file-backed `export.duckdb` + periodic
        //    `CHECKPOINT;` eliminates in-memory OOM!).
        let scratch_dir = std::env::temp_dir().join(format!(
            "rc12_pq_export_1005_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&scratch_dir).unwrap();
        let pq_z6 = export_segment_to_parquet_bytes_with_options(
            &seg,
            &scratch_dir,
            Some("64MB"),
            DEFAULT_COLD_PARQUET_ZSTD_LEVEL,
        )
        .expect("75k-row wide class_uid=1005 segment must export cleanly under 64MB via file-backed spill");

        let pq_z6_path = scratch_dir.join("verify_z6.parquet");
        std::fs::write(&pq_z6_path, &pq_z6).unwrap();
        let reader = SerializedFileReader::new(std::fs::File::open(&pq_z6_path).unwrap()).unwrap();
        let meta = reader.metadata();
        assert_eq!(meta.file_metadata().num_rows(), TOTAL_ROWS as i64);
        let kv = meta
            .file_metadata()
            .key_value_metadata()
            .expect("Parquet KV_METADATA must be written");
        assert!(
            kv.iter().any(|e| {
                e.key == COLD_PARQUET_PROMOTED_COMPLETE_META_KEY && e.value.as_deref() == Some("1")
            }),
            "expected nano_promoted_complete=1 in Parquet KV_METADATA, got {kv:?}"
        );

        // Verify `_ocsf_json` schema contract stays 100% intact (external Athena/BigQuery parity).
        let parquet_fields: Vec<&str> = meta
            .file_metadata()
            .schema_descr()
            .columns()
            .iter()
            .map(|c| c.name())
            .collect();
        assert!(parquet_fields.contains(&"_ocsf_json"));
        assert!(parquet_fields.contains(&"module.file.name"));
        assert!(parquet_fields.contains(&"device.hostname"));

        // 2. Measure before (Zstd level 3) vs after (Zstd level 6) Parquet size on the same segment!
        let pq_z3 = export_segment_to_parquet_bytes_with_options(
            &seg,
            &scratch_dir,
            Some("64MB"),
            3,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&scratch_dir);
        eprintln!(
            "RC12_PARQUET_SIZE_BENCH: rows={} raw_wire_mb={:.2} seg_bytes={} ({:.1} B/row) pq_zstd3_bytes={} ({:.1} B/row) pq_zstd6_bytes={} ({:.1} B/row) reduction_pct={:.2}%",
            TOTAL_ROWS,
            total_raw_wire_bytes as f64 / (1024.0 * 1024.0),
            seg_len,
            seg_len as f64 / TOTAL_ROWS as f64,
            pq_z3.len(),
            pq_z3.len() as f64 / TOTAL_ROWS as f64,
            pq_z6.len(),
            pq_z6.len() as f64 / TOTAL_ROWS as f64,
            (1.0 - (pq_z6.len() as f64 / pq_z3.len() as f64)) * 100.0
        );
        assert!(
            pq_z6.len() <= pq_z3.len(),
            "Zstd level 6 ({} B) must be <= Zstd level 3 ({} B)",
            pq_z6.len(),
            pq_z3.len()
        );
    }

    #[test]
    fn rc12_review_promoted_complete_metadata_fails_closed_on_collision_json_meta_and_records_arrays() {
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use serde_json::json;

        let scratch_dir = std::env::temp_dir().join(format!(
            "rc12_review_p0_1_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&scratch_dir).unwrap();
        let base_ms = 1_765_500_000_000i64;

        let export_and_read_kv = |seg_id: &str, payload: serde_json::Value| -> HashMap<String, String> {
            let rec = OcsfRecord {
                id: mint_uuidv8(base_ms, 3002, 1, 1),
                event_time_ms: base_ms,
                ingest_time_ms: base_ms + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            };
            let (seg_bytes, _) = SegmentWriter::write_to_vec(
                vec![rec],
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let seg =
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
            let pq = export_segment_to_parquet_bytes(&seg, &scratch_dir).unwrap();
            let p = scratch_dir.join(format!("{seg_id}.parquet"));
            std::fs::write(&p, &pq).unwrap();
            let rdr = SerializedFileReader::new(std::fs::File::open(&p).unwrap()).unwrap();
            rdr.metadata()
                .file_metadata()
                .key_value_metadata()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|kv| kv.value.map(|v| (kv.key, v)))
                .collect()
        };

        // 1. Case-folded collision (`foo` + `Foo`): MUST fail closed to `nano_promoted_complete="0"`.
        let kv_collision = export_and_read_kv(
            "seg_case_collision",
            json!({
                "class_uid": 3002,
                "time": base_ms,
                "foo": "a",
                "Foo": "b"
            }),
        );
        assert_eq!(
            kv_collision
                .get(COLD_PARQUET_PROMOTED_COMPLETE_META_KEY)
                .map(String::as_str),
            Some("0"),
            "case-folded column collision must mark nano_promoted_complete=0"
        );

        // 2. Non-empty `_json_meta` (explicit null / empty object): MUST fail closed to `"0"`.
        let kv_jmeta = export_and_read_kv(
            "seg_json_meta",
            json!({
                "class_uid": 3002,
                "time": base_ms,
                "actor": { "user": { "name": "alice" } },
                "empty_obj": {}
            }),
        );
        assert_eq!(
            kv_jmeta
                .get(COLD_PARQUET_PROMOTED_COMPLETE_META_KEY)
                .map(String::as_str),
            Some("0"),
            "presence of _json_meta must mark nano_promoted_complete=0"
        );

        // 3. Clean segment with custom array root `user.groups`: marks `"1"` AND records `"user.groups"`.
        let kv_arrays = export_and_read_kv(
            "seg_custom_array",
            json!({
                "class_uid": 3002,
                "time": base_ms,
                "user": {
                    "name": "alice",
                    "groups": [{ "name": "admins" }]
                }
            }),
        );
        assert_eq!(
            kv_arrays
                .get(COLD_PARQUET_PROMOTED_COMPLETE_META_KEY)
                .map(String::as_str),
            Some("1")
        );
        let arr_json = kv_arrays
            .get(COLD_PARQUET_ARRAY_PATHS_META_KEY)
            .expect("nano_array_paths must be recorded when nano_promoted_complete=1");
        let parsed_arrs: Vec<String> = serde_json::from_str(arr_json).unwrap();
        assert!(
            parsed_arrs.iter().any(|p| p == "user.groups"),
            "expected user.groups in nano_array_paths, got {parsed_arrs:?}"
        );

        let _ = std::fs::remove_dir_all(&scratch_dir);
    }

    #[test]
    fn rc15_spillable_multi_dc_values_single_pass_parity_and_edge_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let exec = DuckDbExecutor::open(DuckDbConfig {
            memory_limit: "64MB".into(),
            temp_directory: Some(tmp.path().join("spill_parity")),
            max_temp_directory_size: "512MB".into(),
            threads: 4,
            preserve_insertion_order: false,
        })
        .unwrap();

        let schema = Arc::new(Schema::new(vec![
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("src_endpoint.ip", DataType::Utf8, true),
            Field::new("dst_endpoint.ip", DataType::Utf8, true),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("dst_endpoint.port", DataType::Int64, true),
            Field::new("raw_data", DataType::Utf8, true),
            Field::new("_all_text_leaves", DataType::Utf8, true),
            Field::new("__arr__enrichments", DataType::Utf8, true),
        ]));
        let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        let input_types: HashMap<String, DataType> = schema
            .fields()
            .iter()
            .map(|f| (f.name().clone(), f.data_type().clone()))
            .collect();

        // Build adversarial dataset exercising:
        // - high-dup values ('80' repeated 150x so duplicates never crowd out distinct values)
        // - >100 distinct values (ports 1..=130 -> lexicographically smallest 100 sorted ascending!)
        // - empty/NULL-only group ("10.0.0.empty" -> MUST NOT vanish, emits ports=[], uniq_dst=0!)
        // - >2048-char distinct strings sharing identical 2048-char prefix (dc=2, values=1 truncated!)
        // - actual NULL group key (`None` in `src_endpoint.ip`, count=6 so it passes `where count >= 5`)
        // - array (`__arr__enrichments`) and keyword (`_all_text_leaves`) fields for `count(eval(...))`
        let base_ts = 1_765_000_000_000i64;
        let mut ts = Vec::new();
        let mut src = Vec::new();
        let mut dst = Vec::new();
        let mut cls = Vec::new();
        let mut port = Vec::new();
        let mut raw = Vec::new();
        let mut text_leaves = Vec::new();
        let mut arr_enr = Vec::new();

        // Group "10.0.0.1": 150x port=80 + ports 1..=130 + NULL port + 3 classes + 40 dst IPs
        for i in 0..150i64 {
            ts.push(base_ts + i);
            src.push(Some("10.0.0.1".to_string()));
            dst.push(Some(format!("172.16.0.{}", i % 40)));
            cls.push([4001, 4002, 4003][(i as usize) % 3]);
            port.push(Some(80));
            raw.push(Some("short".to_string()));
            text_leaves.push(Some(if i < 5 {
                r#"["needle_hit","normal"]"#.to_string()
            } else {
                r#"["normal"]"#.to_string()
            }));
            arr_enr.push(Some(if i < 7 {
                r#"[{"name":"ioc_match"}]"#.to_string()
            } else {
                r#"[{"name":"benign"}]"#.to_string()
            }));
        }
        for p in (1..=130i64).rev() {
            ts.push(base_ts + 200 + p);
            src.push(Some("10.0.0.1".to_string()));
            dst.push(Some(format!("172.16.0.{}", p % 40)));
            cls.push(4001);
            port.push(Some(p));
            raw.push(Some(format!("payload-{p:03}")));
            text_leaves.push(Some(r#"["normal"]"#.to_string()));
            arr_enr.push(None);
        }
        // NULL port + empty dst_ip on "10.0.0.1"
        ts.push(base_ts + 999);
        src.push(Some("10.0.0.1".to_string()));
        dst.push(Some(String::new()));
        cls.push(1007);
        port.push(None);
        raw.push(None);
        text_leaves.push(None);
        arr_enr.push(None);

        // Group "10.0.0.empty": 6 rows with ONLY NULL/empty dst_ip and NULL port
        for i in 0..6i64 {
            ts.push(base_ts + 1000 + i);
            src.push(Some("10.0.0.empty".to_string()));
            dst.push(if i % 2 == 0 { None } else { Some(String::new()) });
            cls.push(3002);
            port.push(None);
            raw.push(Some(String::new()));
            text_leaves.push(None);
            arr_enr.push(None);
        }

        // Group "10.0.0.long": 2 distinct 2100-char strings sharing the same 2048-char prefix
        let prefix_2048 = "Z".repeat(2048);
        for suffix in ["AAA", "BBB"] {
            ts.push(base_ts + 2000);
            src.push(Some("10.0.0.long".to_string()));
            dst.push(Some("1.1.1.1".to_string()));
            cls.push(4001);
            port.push(Some(443));
            raw.push(Some(format!("{prefix_2048}{suffix}")));
            text_leaves.push(None);
            arr_enr.push(None);
        }

        // Actual NULL group key (`src_endpoint.ip = NULL`): 6 rows with 2 dst IPs & 2 ports
        for i in 0..6i64 {
            ts.push(base_ts + 3000 + i);
            src.push(None);
            dst.push(Some(format!("198.51.100.{}", i % 2)));
            cls.push(4002);
            port.push(Some(if i % 2 == 0 { 53 } else { 443 }));
            raw.push(Some("null_src_row".to_string()));
            text_leaves.push(Some(r#"["needle_hit"]"#.to_string()));
            arr_enr.push(Some(r#"[{"name":"ioc_match"}]"#.to_string()));
        }

        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(ts)) as ArrayRef,
                Arc::new(StringArray::from(src)) as ArrayRef,
                Arc::new(StringArray::from(dst)) as ArrayRef,
                Arc::new(Int64Array::from(cls)) as ArrayRef,
                Arc::new(Int64Array::from(port)) as ArrayRef,
                Arc::new(StringArray::from(raw)) as ArrayRef,
                Arc::new(StringArray::from(text_leaves)) as ArrayRef,
                Arc::new(StringArray::from(arr_enr)) as ArrayRef,
            ],
        )
        .unwrap();

        let run_streaming = |query: &str, rb: RecordBatch| -> (String, String, usize, Vec<Value>) {
            let plan = parse_and_optimize(query).unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            tx.send(Ok(rb.clone())).unwrap();
            drop(tx);
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
            let (hi, lo) = guard.split_u64();
            let stream_rel = format!(
                "{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))"
            );
            let (sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
                &stream_rel,
                &input_cols,
                &input_types,
                &HashSet::new(),
                &plan.stages,
                &BTreeMap::new(),
            )
            .unwrap();
            // Run `EXPLAIN ANALYZE` on a fresh stream so `PhysicalCTE` resolves pipeline selection
            // (plain `EXPLAIN` prints `PIPELINE_DEPENDENT` before `BuildPipelines()` runs!) AND
            // verifies both `OCSF_STREAM_ARROW` scan count and `STREAMING_FANOUT` / no `arg_min`.
            let (atx, arx) = std::sync::mpsc::sync_channel(2);
            atx.send(Ok(rb)).unwrap();
            drop(atx);
            let aguard =
                StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), arx, None);
            let (ahi, alo) = aguard.split_u64();
            let a_rel = format!(
                "{STREAM_ARROW_VTAB_NAME}(CAST({ahi} AS UBIGINT), CAST({alo} AS UBIGINT))"
            );
            let (a_sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
                &a_rel,
                &input_cols,
                &input_types,
                &HashSet::new(),
                &plan.stages,
                &BTreeMap::new(),
            )
            .unwrap();
            let explain_sql = format!("EXPLAIN ANALYZE {a_sql}");
            let mut estmt = exec.conn.prepare(&explain_sql).unwrap();
            let mut erows = estmt.query([]).unwrap();
            let mut plan_txt = String::new();
            while let Some(r) = erows.next().unwrap() {
                let s: String = r.get(1).unwrap();
                plan_txt.push_str(&s);
            }
            let scans = plan_txt.matches("OCSF_STREAM_ARROW").count();
            let rows = query_test_sql_to_json(&exec, &sql).unwrap();
            (sql, plan_txt, scans, rows)
        };

        // 1. Exact m04 query shape: grouped multi-dc + values + min/max + where + sort + head
        let m04_q = "* | stats count, dc(dst_endpoint.ip) as uniq_dst, dc(class_uid) as uniq_classes, values(dst_endpoint.port) as ports, min(event_time_ms) as first_seen, max(event_time_ms) as last_seen by src_endpoint.ip | where count >= 5 | sort -uniq_dst, -count | head 50";
        let (sql_m04, plan_m04, scans_m04, rows_m04) = run_streaming(m04_q, batch.clone());
        assert!(
            !sql_m04.contains("\"_stream_src\" AS MATERIALIZED"),
            "m04 must NOT emit _stream_src AS MATERIALIZED: {sql_m04}"
        );
        assert!(
            sql_m04.contains("UNION ALL") && sql_m04.contains("ROW_NUMBER()"),
            "m04 must use 2-stage spillable UNION ALL + ROW_NUMBER(): {sql_m04}"
        );
        assert_eq!(scans_m04, 1, "m04 must scan ocsf_stream_arrow exactly once");
        assert!(
            plan_m04.contains("STREAMING_FANOUT") && plan_m04.contains("Chunk Storage: NONE"),
            "m04 narrow prep CTE must run in STREAMING_FANOUT with Chunk Storage: NONE:\n{plan_m04}"
        );
        assert!(
            !plan_m04.contains("arg_min") && plan_m04.contains("Window"),
            "m04 must keep spillable PhysicalWindow and NOT trigger TopNWindowElimination into arg_min_nulls_last:\n{plan_m04}"
        );
        assert_eq!(rows_m04.len(), 3, "expected 10.0.0.1, NULL src, and 10.0.0.empty (all count >= 5)");

        // Row 0: "10.0.0.1" (count=281, uniq_dst=40, uniq_classes=4, ports=smallest 100 lex strings of "1".."130")
        assert_eq!(rows_m04[0]["src_endpoint.ip"], json!("10.0.0.1"));
        assert_eq!(rows_m04[0]["count"], json!(281));
        assert_eq!(rows_m04[0]["uniq_dst"], json!(40));
        assert_eq!(rows_m04[0]["uniq_classes"], json!(4));
        assert_eq!(rows_m04[0]["first_seen"], json!(base_ts));
        assert_eq!(rows_m04[0]["last_seen"], json!(base_ts + 999));
        let mut expected_ports: Vec<String> = (1..=130).map(|p| p.to_string()).collect();
        expected_ports.sort();
        expected_ports.truncate(100);
        let got_ports: Vec<String> = rows_m04[0]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(got_ports, expected_ports);

        // Row 1: actual NULL group key (`src_endpoint.ip = null`, count=6, uniq_dst=2, ports=["443","53"])
        assert_eq!(rows_m04[1]["src_endpoint.ip"], Value::Null);
        assert_eq!(rows_m04[1]["count"], json!(6));
        assert_eq!(rows_m04[1]["uniq_dst"], json!(2));
        assert_eq!(rows_m04[1]["uniq_classes"], json!(1));
        assert_eq!(rows_m04[1]["ports"], json!(["443", "53"]));

        // Row 2: "10.0.0.empty" (MUST survive even though ALL dst_ip & port values are NULL/empty!)
        assert_eq!(rows_m04[2]["src_endpoint.ip"], json!("10.0.0.empty"));
        assert_eq!(rows_m04[2]["count"], json!(6));
        assert_eq!(rows_m04[2]["uniq_dst"], json!(0));
        assert_eq!(rows_m04[2]["uniq_classes"], json!(1));
        assert_eq!(rows_m04[2]["ports"], json!([]));

        // 1b. Preceded by a `where` CTE (`* | where ... | stats ... | sort ... | head 50`):
        //     local `WITH "{pfx}prep" AS MATERIALIZED (...)` MUST prevent `CTEInlining` from
        //     duplicating `ocsf_stream_arrow` (`scans == 1`) AND still stream via `STREAMING_FANOUT`!
        let where_m04_q = "* | where class_uid != 0 | stats count, dc(dst_endpoint.ip) as uniq_dst, dc(class_uid) as uniq_classes, values(dst_endpoint.port) as ports by src_endpoint.ip | sort -uniq_dst, -count | head 50";
        let (_, plan_wm04, scans_wm04, rows_wm04) = run_streaming(where_m04_q, batch.clone());
        assert_eq!(
            scans_wm04, 1,
            "where + multi-dc/values + head MUST scan ocsf_stream_arrow exactly once:\n{plan_wm04}"
        );
        assert!(
            plan_wm04.contains("STREAMING_FANOUT"),
            "where + multi-dc/values prep CTE must stay in STREAMING_FANOUT:\n{plan_wm04}"
        );
        assert_eq!(rows_wm04.len(), 4);

        // 2. Same-column `dc(raw_data)` + `values(raw_data)` on 2100-char strings sharing 2048 prefix:
        //    `dc` MUST remain exact (2) while `values` truncates to 2048 chars (1 deduplicated item)!
        let same_col_q = "* | stats count, dc(raw_data) as dc_raw, values(raw_data) as vals_raw, values(src_endpoint.ip) as self_ips by src_endpoint.ip | sort src_endpoint.ip";
        let (sql_same, _, scans_same, rows_same) = run_streaming(same_col_q, batch.clone());
        assert!(!sql_same.contains("\"_stream_src\" AS MATERIALIZED"));
        assert_eq!(scans_same, 1);
        let long_row = rows_same
            .iter()
            .find(|r| r["src_endpoint.ip"] == json!("10.0.0.long"))
            .unwrap();
        assert_eq!(long_row["count"], json!(2));
        assert_eq!(long_row["dc_raw"], json!(2), "dc(raw_data) must NOT truncate at 2048");
        let long_vals = long_row["vals_raw"].as_array().unwrap();
        assert_eq!(long_vals.len(), 1);
        assert_eq!(long_vals[0].as_str().unwrap().len(), 2048);
        assert_eq!(long_row["self_ips"], json!(["10.0.0.long"]));
        let null_row = rows_same
            .iter()
            .find(|r| r["src_endpoint.ip"].is_null())
            .unwrap();
        assert_eq!(null_row["self_ips"], json!([]), "values(NULL by-col) must be empty");

        // 3. Single `values()` only (no `dc()`): must ALSO use 2-stage spillable ROW_NUMBER()!
        let single_val_q = "* | stats count, values(dst_endpoint.port) as ports by src_endpoint.ip | sort src_endpoint.ip";
        let (sql_sv, _, scans_sv, rows_sv) = run_streaming(single_val_q, batch.clone());
        assert!(
            sql_sv.contains("_dc_stage1") && sql_sv.contains("ROW_NUMBER()") && !sql_sv.contains("min(DISTINCT"),
            "single values() must use 2-stage spillable ROW_NUMBER(): {sql_sv}"
        );
        assert_eq!(scans_sv, 1);
        assert_eq!(rows_sv.len(), 4);
        assert_eq!(rows_sv[1]["src_endpoint.ip"], json!("10.0.0.empty"));
        assert_eq!(rows_sv[1]["ports"], json!([]));

        // 4. Multi-`values()` (two independent `values()` targets): scans=1 and exact!
        let two_vals_q = "* | stats count, values(dst_endpoint.port) as ports, values(class_uid) as classes by src_endpoint.ip | sort src_endpoint.ip";
        let (sql_2v, _, scans_2v, rows_2v) = run_streaming(two_vals_q, batch.clone());
        assert!(!sql_2v.contains("\"_stream_src\" AS MATERIALIZED"));
        assert_eq!(scans_2v, 1, "two values() targets must scan ocsf_stream_arrow once");
        assert_eq!(rows_2v[0]["classes"], json!(["1007", "4001", "4002", "4003"]));
        assert_eq!(rows_2v[1]["ports"], json!([]));
        assert_eq!(rows_2v[1]["classes"], json!(["3002"]));

        // 5. Timechart with `dc()` + `values()` AND pre-existing stale `_time_bucket_ms` column (P0 #3)!
        let tc_q = "* | eval _time_bucket_ms = 0 | timechart span=1h count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes";
        let (sql_tc, _, scans_tc, rows_tc) = run_streaming(tc_q, batch.clone());
        assert!(!sql_tc.contains("\"_stream_src\" AS MATERIALIZED"));
        assert!(sql_tc.contains("UNION ALL") && sql_tc.contains("ROW_NUMBER()"));
        assert_eq!(scans_tc, 1);
        assert_eq!(rows_tc.len(), 1);
        let expected_bucket = (base_ts / 3_600_000) * 3_600_000;
        assert_eq!(
            rows_tc[0]["_time_bucket_ms"],
            json!(expected_bucket),
            "timechart must recompute _time_bucket_ms even if prev_rel carries stale _time_bucket_ms=0"
        );
        assert_eq!(rows_tc[0]["count"], json!(295));
        assert_eq!(rows_tc[0]["udst"], json!(43));
        assert_eq!(rows_tc[0]["classes"], json!(["1007", "3002", "4001", "4002", "4003"]));

        // 5b. Stale `_time_bucket_ms` on 1-stage fallback (`median`) must ALSO recompute bucket!
        let tc_1stage_q = "* | eval _time_bucket_ms = 0 | timechart span=1h count, median(dst_endpoint.port) as p50";
        let (_, _, scans_tc1, rows_tc1) = run_streaming(tc_1stage_q, batch.clone());
        assert_eq!(scans_tc1, 1);
        assert_eq!(rows_tc1[0]["_time_bucket_ms"], json!(expected_bucket));

        // 6. Global + grouped multi-dc + values on populated AND empty 0-row stream!
        let global_q = "* | stats count, dc(dst_endpoint.ip) as udst, values(class_uid) as classes";
        let (sql_g, _, scans_g, rows_g) = run_streaming(global_q, batch.clone());
        assert!(!sql_g.contains("\"_stream_src\" AS MATERIALIZED"));
        assert_eq!(scans_g, 1);
        assert_eq!(rows_g.len(), 1);
        assert_eq!(rows_g[0]["count"], json!(295));
        assert_eq!(rows_g[0]["udst"], json!(43));
        assert_eq!(rows_g[0]["classes"], json!(["1007", "3002", "4001", "4002", "4003"]));

        let empty_batch = RecordBatch::new_empty(Arc::clone(&schema));
        let (_, _, scans_empty_g, rows_empty_g) = run_streaming(global_q, empty_batch.clone());
        assert_eq!(scans_empty_g, 1);
        assert_eq!(rows_empty_g.len(), 1);
        assert_eq!(rows_empty_g[0]["count"], json!(0));
        assert_eq!(rows_empty_g[0]["udst"], json!(0));
        assert_eq!(rows_empty_g[0]["classes"], json!([]));

        let (_, _, scans_empty_grp, rows_empty_grp) = run_streaming(m04_q, empty_batch);
        assert_eq!(scans_empty_grp, 1);
        assert_eq!(rows_empty_grp.len(), 0, "grouped 0-row stream must emit 0 groups");

        // 7. Internal prefix collision safety (P0 #1): user-defined columns matching `__nano_s2_*`
        //    and `__evagg_0` MUST NOT collide in `stats` or `eventstats`!
        let collide_stats_q = "* | eval __nano_s2_b = 99, __nano_s2_dc_0 = 'fake', __nano_s2_rn = 1000, __nano_s2_in_0 = 777 | stats count, dc(dst_endpoint.ip) as uniq_dst, values(class_uid) as classes by __nano_s2_b, __nano_s2_dc_0";
        let (_, _, scans_col, rows_col) = run_streaming(collide_stats_q, batch.clone());
        assert_eq!(scans_col, 1);
        assert_eq!(rows_col.len(), 1);
        assert_eq!(rows_col[0]["__nano_s2_b"].as_f64(), Some(99.0));
        assert_eq!(rows_col[0]["__nano_s2_dc_0"], json!("fake"));
        assert_eq!(rows_col[0]["count"], json!(295));
        assert_eq!(rows_col[0]["uniq_dst"], json!(43));

        let collide_ev_q = "* | eval __evagg_0 = 'keep', __nano_s2_evagg_0 = 'keep2' | eventstats dc(dst_endpoint.ip) as udst, values(class_uid) as classes by src_endpoint.ip | sort src_endpoint.ip | head 5";
        let (_, _, scans_ev, rows_ev) = run_streaming(collide_ev_q, batch.clone());
        assert_eq!(scans_ev, 1);
        assert_eq!(rows_ev.len(), 5);
        assert_eq!(rows_ev[0]["src_endpoint.ip"], json!("10.0.0.1"));
        assert_eq!(rows_ev[0]["__evagg_0"], json!("keep"));
        assert_eq!(rows_ev[0]["__nano_s2_evagg_0"], json!("keep2"));
        assert_eq!(rows_ev[0]["udst"], json!(40));

        // 8. `CountEval` referencing array (`enrichments[].name="ioc_match"`) AND keyword
        //    (`"needle_hit"`) alongside multi-`dc`/`values` (P0 #2)!
        let count_eval_q = "* | stats count, count(eval(enrichments[].name=\"ioc_match\")) as ioc_cnt, count(eval(\"needle_hit\")) as kw_cnt, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by src_endpoint.ip | sort src_endpoint.ip";
        let (_, _, scans_ce, rows_ce) = run_streaming(count_eval_q, batch.clone());
        assert_eq!(scans_ce, 1);
        let r1 = rows_ce.iter().find(|r| r["src_endpoint.ip"] == json!("10.0.0.1")).unwrap();
        assert_eq!(r1["ioc_cnt"], json!(7));
        assert_eq!(r1["kw_cnt"], json!(5));
        assert_eq!(r1["udst"], json!(40));
        let rn = rows_ce.iter().find(|r| r["src_endpoint.ip"].is_null()).unwrap();
        assert_eq!(rn["ioc_cnt"], json!(6));
        assert_eq!(rn["kw_cnt"], json!(6));

        // 9. 1-stage fallback (`median` + multi-`dc` + `values`) MUST still scan single-pass!
        let fallback_q = "* | stats median(dst_endpoint.port) as p50, dc(dst_endpoint.ip) as udst, dc(class_uid) as ucls, values(dst_endpoint.port) as ports by src_endpoint.ip | sort src_endpoint.ip";
        let (sql_fb, _, scans_fb, rows_fb) = run_streaming(fallback_q, batch.clone());
        assert!(!sql_fb.contains("\"_stream_src\" AS MATERIALIZED"));
        assert_eq!(scans_fb, 1, "1-stage multi-distinct fallback must still scan once");
        assert_eq!(rows_fb.len(), 4);
        assert_eq!(rows_fb[0]["udst"], json!(40));
        assert_eq!(rows_fb[0]["ucls"], json!(4));
        assert_eq!(rows_fb[0]["ports"].as_array().unwrap().len(), 100);

        // 10. `avg()`, `range()`, and duplicate `by` keys (`by src_endpoint.ip, src_endpoint.ip`)!
        let avg_rng_q = "* | stats avg(dst_endpoint.port) as avg_p, range(dst_endpoint.port) as rng_p, dc(dst_endpoint.ip) as udst, values(class_uid) as classes by src_endpoint.ip, src_endpoint.ip";
        let (_, _, scans_ar, rows_ar) = run_streaming(avg_rng_q, batch);
        assert_eq!(scans_ar, 1);
        assert_eq!(rows_ar.len(), 4);
        let r1_ar = rows_ar.iter().find(|r| r["src_endpoint.ip"] == json!("10.0.0.1")).unwrap();
        assert_eq!(r1_ar["rng_p"].as_f64(), Some(129.0));
        let expected_avg = (150.0 * 80.0 + (130.0 * 131.0 / 2.0)) / 280.0;
        let got_avg = r1_ar["avg_p"].as_f64().unwrap();
        assert!((got_avg - expected_avg).abs() < 1e-6, "got {got_avg} expected {expected_avg}");
    }

    #[test]
    fn rc15_spillable_multi_dc_values_bounded_memory_high_groups_and_wide_values() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = DuckDbConfig {
            memory_limit: "128MB".to_string(),
            temp_directory: Some(tmp.path().join("spill_128mb")),
            max_temp_directory_size: "1GiB".to_string(),
            threads: 4,
            preserve_insertion_order: false,
        };
        let schema = Arc::new(Schema::new(vec![
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("src_endpoint.ip", DataType::Utf8, false),
            Field::new("dst_endpoint.ip", DataType::Utf8, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("dst_endpoint.port", DataType::Utf8, false),
        ]));
        let input_cols: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        let input_types: HashMap<String, DataType> = schema
            .fields()
            .iter()
            .map(|f| (f.name().clone(), f.data_type().clone()))
            .collect();

        let m04_plan = parse_and_optimize(
            "* | stats count, dc(dst_endpoint.ip) as uniq_dst, dc(class_uid) as uniq_classes, \
             values(dst_endpoint.port) as ports, min(event_time_ms) as first_seen, \
             max(event_time_ms) as last_seen by src_endpoint.ip \
             | where count >= 5 | sort -uniq_dst, -count | head 50",
        )
        .unwrap();

        // Shape 1 (m04 high-group): 400,000 rows × 200,000 distinct src_endpoint.ip groups under
        // 128 MB (`MinMaxNState` / `arg_min_nulls_last(..., 100)` allocates ~2.5 KiB/group =
        // ~500 MB non-spillable heap and OOMs instantly here; spillable `PhysicalWindow` +
        // `STREAMING_FANOUT` passes with comfortable headroom!).
        {
            let exec = DuckDbExecutor::open(cfg.clone()).unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(4);
            let s = Arc::clone(&schema);
            std::thread::spawn(move || {
                let total = 400_000usize;
                let batches = 80usize;
                let per = total / batches;
                for b in 0..batches {
                    let start = b * per;
                    let end = start + per;
                    let mut ts = Vec::with_capacity(per);
                    let mut src = Vec::with_capacity(per);
                    let mut dst = Vec::with_capacity(per);
                    let mut cls = Vec::with_capacity(per);
                    let mut port = Vec::with_capacity(per);
                    for i in start..end {
                        ts.push(1_765_000_000_000i64 + (i as i64));
                        let sip = i % 200_000;
                        let dip = (i.wrapping_mul(2654435761)) % 350_000;
                        src.push(format!("10.{}.{}.{}", (sip >> 16) & 255, (sip >> 8) & 255, sip & 255));
                        dst.push(format!("172.{}.{}.{}", (dip >> 16) & 255, (dip >> 8) & 255, dip & 255));
                        cls.push([1007, 3002, 4001, 4002, 4003][i % 5]);
                        port.push(format!("{}", ((i.wrapping_mul(31)) % 500) + 1));
                    }
                    let rb = RecordBatch::try_new(
                        Arc::clone(&s),
                        vec![
                            Arc::new(Int64Array::from(ts)) as ArrayRef,
                            Arc::new(StringArray::from(src)) as ArrayRef,
                            Arc::new(StringArray::from(dst)) as ArrayRef,
                            Arc::new(Int64Array::from(cls)) as ArrayRef,
                            Arc::new(StringArray::from(port)) as ArrayRef,
                        ],
                    )
                    .unwrap();
                    if tx.send(Ok(rb)).is_err() {
                        break;
                    }
                }
            });
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
            let (hi, lo) = guard.split_u64();
            let srel = format!("{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))");
            let (sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
                &srel,
                &input_cols,
                &input_types,
                &HashSet::new(),
                &m04_plan.stages,
                &BTreeMap::new(),
            )
            .unwrap();
            let rows = query_test_sql_to_json(&exec, &sql)
                .expect("400k-row / 200k-group m04 MUST succeed under 128MB memory_limit");
            assert_eq!(rows.len(), 0, "all 200k groups have count=2 < 5, proving full scan+agg");
        }

        // Shape 2 (rc.5 wide-value, updated for Astra P1-19 16 KiB cell cap parity):
        // 40,000 rows × 2 groups × 2,010 B unique strings (~80 MiB) under 128 MB MUST succeed
        // and enforce the exact native 16 KiB cell byte cap (8 × 2,010 + 7 × 2 = 16,094 <= 16,384;
        // 9 items would exceed 16 KiB)!
        {
            let exec = DuckDbExecutor::open(cfg.clone()).unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(4);
            let s = Arc::clone(&schema);
            std::thread::spawn(move || {
                let pad = "W".repeat(2000);
                let total = 40_000usize;
                let batches = 40usize;
                let per = total / batches;
                for b in 0..batches {
                    let start = b * per;
                    let end = start + per;
                    let mut ts = Vec::with_capacity(per);
                    let mut src = Vec::with_capacity(per);
                    let mut dst = Vec::with_capacity(per);
                    let mut cls = Vec::with_capacity(per);
                    let mut port = Vec::with_capacity(per);
                    for i in start..end {
                        ts.push(1_765_000_000_000i64 + (i as i64));
                        src.push(format!("10.0.0.{}", i % 2));
                        dst.push(format!("172.16.{}.{}", (i >> 8) & 255, i & 255));
                        cls.push(1007);
                        port.push(format!("v{i:08}_{pad}"));
                    }
                    let rb = RecordBatch::try_new(
                        Arc::clone(&s),
                        vec![
                            Arc::new(Int64Array::from(ts)) as ArrayRef,
                            Arc::new(StringArray::from(src)) as ArrayRef,
                            Arc::new(StringArray::from(dst)) as ArrayRef,
                            Arc::new(Int64Array::from(cls)) as ArrayRef,
                            Arc::new(StringArray::from(port)) as ArrayRef,
                        ],
                    )
                    .unwrap();
                    if tx.send(Ok(rb)).is_err() {
                        break;
                    }
                }
            });
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
            let (hi, lo) = guard.split_u64();
            let srel = format!("{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))");
            let (sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
                &srel,
                &input_cols,
                &input_types,
                &HashSet::new(),
                &m04_plan.stages,
                &BTreeMap::new(),
            )
            .unwrap();
            let rows = query_test_sql_to_json(&exec, &sql)
                .expect("40k × 2 KiB wide values m04 MUST succeed under 128MB memory_limit");
            assert_eq!(rows.len(), 2);
            for row in &rows {
                assert_eq!(row["count"], json!(20_000));
                assert_eq!(row["uniq_dst"], json!(20_000));
                let ports = row["ports"].as_array().unwrap();
                assert_eq!(ports.len(), 8);
                let total_bytes: usize = ports
                    .iter()
                    .map(|v| v.as_str().unwrap().len())
                    .sum::<usize>()
                    + (ports.len().saturating_sub(1)) * 2;
                assert!(total_bytes <= DUCKDB_VALUES_MAX_CELL_BYTES);
            }
        }

        // Shape 3 (P1 #5 asymmetric global `dc` + `values`): 100,000 distinct `dst_endpoint.ip`
        // paired with 5 distinct `class_uid` under 128 MB. Because `ROW_NUMBER() <= 100`
        // runs strictly inside Branch 1 (`values(class_uid)`), `PhysicalWindow` sorts only 5 rows
        // and NEVER touches the 100,000 `dc(dst_endpoint.ip)` rows!
        {
            let asym_plan = parse_and_optimize(
                "* | stats count, dc(dst_endpoint.ip) as uniq_dst, values(class_uid) as classes",
            )
            .unwrap();
            let exec = DuckDbExecutor::open(cfg).unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<RecordBatch>>(4);
            let s = Arc::clone(&schema);
            std::thread::spawn(move || {
                let total = 100_000usize;
                let batches = 20usize;
                let per = total / batches;
                for b in 0..batches {
                    let start = b * per;
                    let end = start + per;
                    let mut ts = Vec::with_capacity(per);
                    let mut src = Vec::with_capacity(per);
                    let mut dst = Vec::with_capacity(per);
                    let mut cls = Vec::with_capacity(per);
                    let mut port = Vec::with_capacity(per);
                    for i in start..end {
                        ts.push(1_765_000_000_000i64 + (i as i64));
                        src.push("10.0.0.1".to_string());
                        dst.push(format!("172.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255));
                        cls.push([1007, 3002, 4001, 4002, 4003][i % 5]);
                        port.push("443".to_string());
                    }
                    let rb = RecordBatch::try_new(
                        Arc::clone(&s),
                        vec![
                            Arc::new(Int64Array::from(ts)) as ArrayRef,
                            Arc::new(StringArray::from(src)) as ArrayRef,
                            Arc::new(StringArray::from(dst)) as ArrayRef,
                            Arc::new(Int64Array::from(cls)) as ArrayRef,
                            Arc::new(StringArray::from(port)) as ArrayRef,
                        ],
                    )
                    .unwrap();
                    if tx.send(Ok(rb)).is_err() {
                        break;
                    }
                }
            });
            let guard = StreamRegistrationGuard::register_with_cancel(Arc::clone(&schema), rx, None);
            let (hi, lo) = guard.split_u64();
            let srel = format!("{STREAM_ARROW_VTAB_NAME}(CAST({hi} AS UBIGINT), CAST({lo} AS UBIGINT))");
            let (sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
                &srel,
                &input_cols,
                &input_types,
                &HashSet::new(),
                &asym_plan.stages,
                &BTreeMap::new(),
            )
            .unwrap();
            let rows = query_test_sql_to_json(&exec, &sql)
                .expect("100k dc + 5 values asymmetric global query must succeed under 128MB");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["count"], json!(100_000));
            assert_eq!(rows[0]["uniq_dst"], json!(100_000));
            assert_eq!(rows[0]["classes"], json!(["1007", "3002", "4001", "4002", "4003"]));
        }
    }

    #[test]
    fn astra_p1_02_class_4001_with_http_user_agent_hot_and_cold_parity() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::mint_uuidv8;

        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        let cold_cache = dir.path().join("cold_cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cold_cache).unwrap();

        let base_ts: i64 = 1_767_300_000_000;
        let marker = "tor-c2-injection-marker-p102";
        let make_4001_ua = |ts: i64, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "firewall".to_string(),
            wire_bytes: 256,
            payload: json!({
                "class_uid": 4001,
                "category_uid": 4,
                "activity_id": 6,
                "src_endpoint": { "ip": "10.1.2.3", "port": 51544 },
                "dst_endpoint": { "ip": "198.51.100.20", "port": 9001 },
                "http_request": { "user_agent": marker },
            }),
            matched_rule_ids: Vec::new(),
        };

        let hot_recs = vec![make_4001_ua(base_ts, 1)];
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_recs,
            WriterConfig {
                segment_id: "hot_p102_4001".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap(),
        );

        let cold_recs = vec![make_4001_ua(base_ts + 60_000, 2)];
        let pq_bytes = export_records_to_parquet_bytes(
            &cold_recs,
            "default",
            &["http_request.user_agent".into()],
            &scratch,
        )
        .unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let key = "cold/p102_4001.parquet";
        store.put(key, &pq_bytes).unwrap();
        let store_dyn: Arc<dyn ObjectStore> = Arc::clone(&store) as Arc<dyn ObjectStore>;
        let cold_ref = ColdSegmentRef {
            segment_id: "cold_p102_4001".into(),
            object_key: key.to_string(),
            object_uri: format!("rustfs://local/{key}"),
            provider: ColdTierProvider::RustFs,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: base_ts + 60_000,
            max_event_time_ms: base_ts + 60_000,
            row_count: 1,
            raw_wire_bytes: 256,
            bytes: pq_bytes.len() as u64,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "firewall".to_string())]),
            source_type_counts: BTreeMap::from([(1, 1)]),
            tenant_ids: vec!["default".to_string()],
            sha256: hex_encode(&sha256(&pq_bytes)),
            tiered_at_ms: base_ts + 60_000,
            trailer_sha256: None,
        };

        let engine = QueryEngine::new(DuckDbConfig::default());
        let rbac = RbacScope::unrestricted();

        for q in [
            format!("{marker} | stats count"),
            "http_request.user_agent=* | stats count".to_string(),
            "class_uid=4001 http_request.user_agent=* | stats count".to_string(),
        ] {
            let plan = parse_and_optimize(&q).unwrap();
            // Hot-only Gear-1
            let (hot_res, _) = engine
                .execute_plan(&plan, &[Arc::clone(&hot_seg)], &rbac)
                .unwrap();
            assert_eq!(hot_res.rows[0]["count"], json!(1), "hot mismatch for `{q}`");

            // Cold-only Parquet federation
            let (cold_res, _, _) = execute_federated_plan(
                &engine,
                &plan,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store_dyn),
                &cold_cache,
                &rbac,
            )
            .unwrap();
            assert_eq!(cold_res.rows[0]["count"], json!(1), "cold mismatch for `{q}`");

            // Combined Hot + Cold federation
            let (both_res, _, _) = execute_federated_plan(
                &engine,
                &plan,
                &[Arc::clone(&hot_seg)],
                std::slice::from_ref(&cold_ref),
                Some(&store_dyn),
                &cold_cache,
                &rbac,
            )
            .unwrap();
            assert_eq!(both_res.rows[0]["count"], json!(2), "hot+cold mismatch for `{q}`");
        }
    }

    #[test]
    fn astra_p1_02_r2_class_4001_with_dns_query_activity_name_hot_and_cold_parity() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::mint_uuidv8;

        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        let cold_cache = dir.path().join("cold_cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cold_cache).unwrap();

        let base_ts: i64 = 1_767_310_000_000;
        let marker = "direct-ocsf-dns-activity-on-4001-p102-r2";
        let make_4001_dns_act = |ts: i64, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "direct_ocsf".to_string(),
            wire_bytes: 256,
            payload: json!({
                "class_uid": 4001,
                "category_uid": 4,
                "activity_id": 6,
                "activity_name": "dns_query",
                "message": marker,
                "src_endpoint": { "ip": "10.1.2.3", "port": 51544 },
                "dst_endpoint": { "ip": "198.51.100.20", "port": 53 },
            }),
            matched_rule_ids: Vec::new(),
        };

        let hot_recs = vec![make_4001_dns_act(base_ts, 1)];
        let (hot_bytes, _) = SegmentWriter::write_to_vec(
            hot_recs,
            WriterConfig {
                segment_id: "hot_p102_r2_4001".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot_seg = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(hot_bytes))).unwrap(),
        );

        let cold_recs = vec![make_4001_dns_act(base_ts + 60_000, 2)];
        let pq_bytes = export_records_to_parquet_bytes(
            &cold_recs,
            "default",
            &["activity_name".into(), "message".into()],
            &scratch,
        )
        .unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let key = "cold/p102_r2_4001.parquet";
        store.put(key, &pq_bytes).unwrap();
        let store_dyn: Arc<dyn ObjectStore> = Arc::clone(&store) as Arc<dyn ObjectStore>;
        let cold_ref = ColdSegmentRef {
            segment_id: "cold_p102_r2_4001".into(),
            object_key: key.to_string(),
            object_uri: format!("rustfs://local/{key}"),
            provider: ColdTierProvider::RustFs,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: base_ts + 60_000,
            max_event_time_ms: base_ts + 60_000,
            row_count: 1,
            raw_wire_bytes: 256,
            bytes: pq_bytes.len() as u64,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "direct_ocsf".to_string())]),
            source_type_counts: BTreeMap::from([(1, 1)]),
            tenant_ids: vec!["default".to_string()],
            sha256: hex_encode(&sha256(&pq_bytes)),
            tiered_at_ms: base_ts + 60_000,
            trailer_sha256: None,
        };

        let engine = QueryEngine::new(DuckDbConfig::default());
        let rbac = RbacScope::unrestricted();

        for q in [
            format!("{marker} | stats count"),
            "activity_name=\"dns_query\" | stats count".to_string(),
            "class_uid=4001 activity_name=\"dns_query\" | stats count".to_string(),
            "activity_name IN (\"dns_query\", \"http_activity\") | stats count".to_string(),
        ] {
            let plan = parse_and_optimize(&q).unwrap();
            let (hot_res, _) = engine
                .execute_plan(&plan, &[Arc::clone(&hot_seg)], &rbac)
                .unwrap();
            assert_eq!(hot_res.rows[0]["count"], json!(1), "hot mismatch for `{q}`");

            let (cold_res, _, _) = execute_federated_plan(
                &engine,
                &plan,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store_dyn),
                &cold_cache,
                &rbac,
            )
            .unwrap();
            assert_eq!(cold_res.rows[0]["count"], json!(1), "cold mismatch for `{q}`");

            let (both_res, _, _) = execute_federated_plan(
                &engine,
                &plan,
                &[Arc::clone(&hot_seg)],
                std::slice::from_ref(&cold_ref),
                Some(&store_dyn),
                &cold_cache,
                &rbac,
            )
            .unwrap();
            assert_eq!(both_res.rows[0]["count"], json!(2), "hot+cold mismatch for `{q}`");
        }
    }

    #[test]
    fn astra_p1_20_cold_parquet_numeric_equality_parity() {
        use crate::storage::object_store::{ColdTierProvider, InMemoryObjectStore};
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::mint_uuidv8;

        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        let cold_cache = dir.path().join("cold_cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cold_cache).unwrap();

        let base_ts: i64 = 1_767_400_000_000;
        let recs_3002 = vec![
            OcsfRecord {
                id: mint_uuidv8(base_ts, 3002, 1, 1),
                event_time_ms: base_ts,
                ingest_time_ms: base_ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "auth".to_string(),
                wire_bytes: 120,
                payload: json!({ "class_uid": 3002, "status_id": 2 }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(base_ts + 1_000, 3002, 1, 2),
                event_time_ms: base_ts + 1_000,
                ingest_time_ms: base_ts + 1_005,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "auth".to_string(),
                wire_bytes: 120,
                // Missing `status_id` -> NULL in Parquet Int64 column!
                payload: json!({ "class_uid": 3002 }),
                matched_rule_ids: Vec::new(),
            },
        ];
        let recs_4001 = vec![OcsfRecord {
            id: mint_uuidv8(base_ts + 2_000, 4001, 1, 3),
            event_time_ms: base_ts + 2_000,
            ingest_time_ms: base_ts + 2_005,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "net".to_string(),
            wire_bytes: 120,
            payload: json!({ "class_uid": 4001, "status_id": 1 }),
            matched_rule_ids: Vec::new(),
        }];

        // Hot segments (reference Gear-1 semantics)
        let (h1_bytes, _) = SegmentWriter::write_to_vec(
            recs_3002.clone(),
            WriterConfig { segment_id: "hot_3002".into(), tenant_id: "default".into(), ..Default::default() },
        )
        .unwrap();
        let (h2_bytes, _) = SegmentWriter::write_to_vec(
            recs_4001.clone(),
            WriterConfig { segment_id: "hot_4001".into(), tenant_id: "default".into(), ..Default::default() },
        )
        .unwrap();
        let hot_segs = vec![
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(h1_bytes))).unwrap()),
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(h2_bytes))).unwrap()),
        ];

        // Cold Parquet segments with physical Int64 `class_uid` and `status_id` columns
        let store = Arc::new(InMemoryObjectStore::new());
        let store_dyn: Arc<dyn ObjectStore> = Arc::clone(&store) as Arc<dyn ObjectStore>;
        let make_cold = |id: &str, cls: u32, recs: &[OcsfRecord], src_name: &str| -> ColdSegmentRef {
            let pq = export_records_to_parquet_bytes(
                recs,
                "default",
                &["status_id".into()],
                &scratch,
            )
            .unwrap();
            let key = format!("cold/{id}.parquet");
            store.put(&key, &pq).unwrap();
            ColdSegmentRef {
                segment_id: id.to_string(),
                object_key: key.clone(),
                object_uri: format!("rustfs://local/{key}"),
                provider: ColdTierProvider::RustFs,
                class_uid: cls,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: recs.first().unwrap().event_time_ms,
                max_event_time_ms: recs.last().unwrap().event_time_ms,
                row_count: recs.len() as u64,
                raw_wire_bytes: 240,
                bytes: pq.len() as u64,
                source_type_ids: vec![1],
                source_type_names: BTreeMap::from([(1, src_name.to_string())]),
                source_type_counts: BTreeMap::from([(1, recs.len() as u64)]),
                tenant_ids: vec!["default".to_string()],
                sha256: hex_encode(&sha256(&pq)),
                tiered_at_ms: base_ts,
                trailer_sha256: None,
            }
        };
        let cold_refs = vec![
            make_cold("cold_p120_3002", 3002, &recs_3002, "auth"),
            make_cold("cold_p120_4001", 4001, &recs_4001, "net"),
        ];

        let engine = QueryEngine::new(DuckDbConfig::default());
        let rbac = RbacScope::unrestricted();

        for (q, expected) in [
            (r#"class_uid="03002" | stats count"#, 2u64),
            (r#"class_uid="3002.0" | stats count"#, 2u64),
            (r#"class_uid!="03002" | stats count"#, 1u64),
            (r#"NOT (class_uid="03002") | stats count"#, 1u64),
            (r#"class_uid="03002" OR class_uid="04001" | stats count"#, 3u64),
            (r#"class_uid="03002" OR class_uid="4001.0" | stats count"#, 3u64),
            (r#"NOT (class_uid="03002" OR class_uid="4001.0") | stats count"#, 0u64),
            (r#"status_id="02" | stats count"#, 1u64),
            (r#"status_id="2.0" | stats count"#, 1u64),
            (r#"status_id!="02" | stats count"#, 2u64),
            (r#"status_id="" OR status_id="02" | stats count"#, 2u64),
            (r#"NOT (status_id="02" OR status_id="03") | stats count"#, 2u64),
            (r#"NOT (status_id="" OR status_id="02") | stats count"#, 1u64),
        ] {
            let plan = parse_and_optimize(q).unwrap();
            let (hot_res, _) = engine.execute_plan(&plan, &hot_segs, &rbac).unwrap();
            let (cold_res, _, _) = execute_federated_plan(
                &engine,
                &plan,
                &[],
                &cold_refs,
                Some(&store_dyn),
                &cold_cache,
                &rbac,
            )
            .unwrap();
            assert_eq!(
                hot_res.rows[0]["count"].as_u64(),
                Some(expected),
                "hot Gear-1 mismatch for `{q}`"
            );
            assert_eq!(
                cold_res.rows[0]["count"].as_u64(),
                Some(expected),
                "cold Parquet DuckDB mismatch for `{q}` (hot={:?}, cold={:?})",
                hot_res.rows[0]["count"],
                cold_res.rows[0]["count"]
            );
        }
    }

    #[test]
    fn astra_p2_08_gear2_result_byte_cap_unified_across_executors_and_pools() {
        let default_cap = crate::sizing::auto_gear2_max_result_bytes(
            crate::sizing::effective_container_memory_mib(),
        );
        let pool = DuckDbConnectionPool::new(2);
        let cfg = DuckDbConfig::default();

        for (raw, expected) in [
            ("96MB", 96 * 1024 * 1024usize),
            ("67108864", 67_108_864usize),
            ("0", 0usize),
            ("auto", default_cap),
            ("invalid-bytes-spec", default_cap),
        ] {
            let _override = crate::sizing::set_test_gear2_max_result_bytes_override(Some(raw));
            assert_eq!(
                crate::sizing::configured_gear2_max_result_bytes(),
                expected,
                "sizing parser mismatch for `{raw}`"
            );
            assert_eq!(
                gear2_max_result_bytes(),
                expected,
                "gear2_max_result_bytes mismatch for `{raw}`"
            );
            let fresh = DuckDbExecutor::open(cfg.clone()).unwrap();
            assert_eq!(
                fresh.result_byte_cap.load(Ordering::Relaxed),
                expected,
                "fresh DuckDbExecutor::open mismatch for `{raw}`"
            );
            // Pooled acquire AND drop reset MUST both agree with sizing parser!
            {
                let mut conn = pool.acquire_stream(cfg.clone()).unwrap();
                assert_eq!(
                    conn.executor().result_byte_cap.load(Ordering::Relaxed),
                    expected,
                    "pooled acquire mismatch for `{raw}`"
                );
                conn.executor_mut().set_result_byte_cap(123);
            }
            let conn2 = pool.acquire_stream(cfg.clone()).unwrap();
            assert_eq!(
                conn2.executor().result_byte_cap.load(Ordering::Relaxed),
                expected,
                "pooled drop+reacquire mismatch for `{raw}`"
            );
        }
    }

    #[test]
    fn astra_p2_09_wide_first_row_and_skewed_batch_never_exceed_byte_cap() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let plan = parse_and_optimize("* | table payload").unwrap();
        let cap = 128 * 1024usize;
        exec.set_result_byte_cap(cap);

        // 1. Single 200 KiB UTF-8 string row under a 128 KiB cap MUST NOT bypass the cap!
        let wide_row = "w".repeat(200 * 1024);
        let b_single = build_arrow_batch(vec![(
            "payload".into(),
            ColumnBuffer::Utf8(vec![wide_row.clone()]),
        )])
        .unwrap();
        let res_single = exec
            .execute_plan_over_batches(&plan, b_single.schema().as_ref(), [b_single], 1)
            .unwrap();
        assert!(res_single.truncated, "oversized single row must report truncated=true");
        assert!(res_single.rows.is_empty(), "oversized single row must not be retained past cap");
        assert!(res_single.arrow_batches.is_empty());
        let arrow_single: usize = res_single
            .arrow_batches
            .iter()
            .map(RecordBatch::get_array_memory_size)
            .sum();
        let row_single: usize = res_single.rows.iter().map(estimate_row_map_bytes).sum();
        assert!(arrow_single + 2 * row_single <= cap);

        // 2. Skewed batch: 1x 200 KiB first row + 500x tiny trailing rows under 128 KiB cap.
        let mut skewed_front = Vec::with_capacity(501);
        skewed_front.push(wide_row.clone());
        for i in 0..500usize {
            skewed_front.push(format!("tiny-{i:04}"));
        }
        let b_front = build_arrow_batch(vec![(
            "payload".into(),
            ColumnBuffer::Utf8(skewed_front),
        )])
        .unwrap();
        let res_front = exec
            .execute_plan_over_batches(&plan, b_front.schema().as_ref(), [b_front], 501)
            .unwrap();
        assert!(res_front.truncated);
        assert!(res_front.rows.is_empty());
        let arrow_front: usize = res_front
            .arrow_batches
            .iter()
            .map(RecordBatch::get_array_memory_size)
            .sum();
        let row_front: usize = res_front.rows.iter().map(estimate_row_map_bytes).sum();
        assert!(
            arrow_front + 2 * row_front <= cap,
            "skewed wide-first batch exceeded cap: arrow={arrow_front}, rows={row_front}, cap={cap}"
        );

        // 3. Skewed batch: 10x 1 KiB leading rows + 1x 200 KiB middle row + 500x tiny trailing rows.
        //    Must keep leading rows that genuinely fit, stop before the 200 KiB row, and stay <= cap!
        let mut skewed_mid = Vec::with_capacity(511);
        for i in 0..10usize {
            skewed_mid.push(format!("lead-{i:02}-{}", "k".repeat(1_000)));
        }
        skewed_mid.push(wide_row);
        for i in 0..500usize {
            skewed_mid.push(format!("tail-{i:04}"));
        }
        let b_mid = build_arrow_batch(vec![(
            "payload".into(),
            ColumnBuffer::Utf8(skewed_mid),
        )])
        .unwrap();
        let res_mid = exec
            .execute_plan_over_batches(&plan, b_mid.schema().as_ref(), [b_mid], 511)
            .unwrap();
        assert!(res_mid.truncated);
        assert!(
            !res_mid.rows.is_empty() && res_mid.rows.len() <= 10,
            "expected 1..=10 leading rows before wide middle row, got {}",
            res_mid.rows.len()
        );
        let arrow_mid: usize = res_mid
            .arrow_batches
            .iter()
            .map(RecordBatch::get_array_memory_size)
            .sum();
        let row_mid: usize = res_mid.rows.iter().map(estimate_row_map_bytes).sum();
        assert!(
            arrow_mid + 2 * row_mid <= cap,
            "skewed mid-wide batch exceeded cap: arrow={arrow_mid}, rows={row_mid}, cap={cap}"
        );

        // 4. Direct `record_batches_to_rows_with_array_leaves_capped` also refuses oversized row 0!
        let b_direct = build_arrow_batch(vec![(
            "payload".into(),
            ColumnBuffer::Utf8(vec!["z".repeat(4_096)]),
        )])
        .unwrap();
        let (_cols, rows_d, capped_d) = record_batches_to_rows_with_array_leaves_capped(
            &[b_direct],
            10,
            &HashSet::new(),
            512,
        );
        assert!(capped_d);
        assert!(rows_d.is_empty(), "direct JSON conversion must not exempt oversized row 0");
    }

    #[test]
    fn astra_p1_19_r2_bounded_list_4m_single_group_mixed_mode_and_utf8_bytes() {
        // 1. Direct DuckDB execution of a 4,000,000-row single group with mixed
        //    `mode(hostname)` + bounded `arg_min(nano_trunc_utf8(msg), ord, 100)` under a
        //    strict 64 MB memory limit: MUST NOT OOM or materialize a 4M-element list!
        let dir = tempfile::tempdir().unwrap();
        let cfg = DuckDbConfig {
            memory_limit: "64MB".to_string(),
            threads: 2,
            temp_directory: Some(dir.path().to_path_buf()),
            ..DuckDbConfig::default()
        };
        let exec = DuckDbExecutor::open(cfg).unwrap();
        let raw_list = format!(
            "COALESCE(arg_min(NULLIF(nano_trunc_utf8(msg), ''), event_time_ms, {DUCKDB_VALUES_MAX_ITEMS}) FILTER (WHERE NULLIF(nano_trunc_utf8(msg), '') IS NOT NULL), CAST([] AS VARCHAR[]))"
        );
        let capped_list = duckdb_cap_list_cell_sql(&raw_list);
        let sql = format!(
            "WITH gen AS ( \
               SELECT \
                 4001 AS class_uid, \
                 CASE WHEN i % 3 = 0 THEN 'host-a' ELSE 'host-b' END AS hostname, \
                 (1700000000000 + i) AS event_time_ms, \
                 CASE WHEN i < 200 THEN (repeat('🚀', 600) || '-' || CAST(i AS VARCHAR)) ELSE 'payload-row' END AS msg \
               FROM range(0, 4000000) t(i) \
             ) \
             SELECT class_uid, mode(hostname) AS top_host, {capped_list} AS msgs \
             FROM gen GROUP BY class_uid"
        );
        let batches = exec.query_arrow_batches_limited(&sql, 10).unwrap();
        let (_, rows) = record_batches_to_rows(&batches);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["class_uid"], json!(4001));
        assert_eq!(rows[0]["top_host"], json!("host-b"));
        let msgs = rows[0]["msgs"].as_array().unwrap();
        // Each 4-byte emoji item truncates to <= 2048 UTF-8 bytes (512 emoji = 2048 bytes);
        // 7 * 2048 + 6 * 2 = 14348 <= 16384, 8 * 2048 + 7 * 2 = 16398 > 16384 -> at most 7 items!
        assert_eq!(
            msgs.len(),
            7,
            "4-byte UTF-8 cell byte cap must use octet_length (7 x 2048B <= 16 KiB), got {}",
            msgs.len()
        );
        let total_bytes: usize = msgs
            .iter()
            .enumerate()
            .map(|(idx, v)| {
                let s = v.as_str().unwrap();
                assert!(s.len() <= DUCKDB_VALUES_MAX_ITEM_BYTES);
                s.len() + if idx == 0 { 0 } else { 2 }
            })
            .sum();
        assert!(total_bytes <= DUCKDB_VALUES_MAX_CELL_BYTES);

        // 2. Verify Gear-2 SQL compiler NEVER emits unbounded `list_slice(list(` for `list(col)`
        //    or `list(eval(...))` (including cold Parquet fallback plans!).
        let plan = parse_and_optimize(
            "* | stats count, list(message) as msgs by class_uid",
        )
        .unwrap();
        let mut col_types = HashMap::new();
        col_types.insert("class_uid".to_string(), DataType::UInt32);
        col_types.insert("event_time_ms".to_string(), DataType::Int64);
        col_types.insert("message".to_string(), DataType::Utf8);
        let (compiled_sql, _, _) = compile_stages_to_duckdb_sql_and_cols_over_relation(
            "\"_stream_src\"",
            &["class_uid".into(), "event_time_ms".into(), "message".into()],
            &col_types,
            &HashSet::new(),
            &plan.stages,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            !compiled_sql.contains("list_slice(list("),
            "Gear-2 SQL must NEVER build an unbounded list() before slicing: {compiled_sql}"
        );
        assert!(
            compiled_sql.contains("arg_min("),
            "Gear-2 list() must compile to bounded streaming arg_min(..., 100): {compiled_sql}"
        );
    }

    /// R2-10 (P1): `list(message)` MUST preserve the exact upstream incoming order (descending,
    /// ascending, tied timestamps, and NULL/empty filtering) using a monotonic `ROW_NUMBER() OVER ()`
    /// ordinal inside `arg_min(v, __nano_list_ord, 100)` rather than ordering by `event_time_ms`!
    #[test]
    fn astra_r3_r2_10_list_preserves_exact_input_order_desc_asc_ties_and_nulls() {
        let base_ms = 1_769_000_000_000i64;
        let mut class_uids = Vec::new();
        let mut timestamps = Vec::new();
        let mut hostnames = Vec::new();
        let mut messages = Vec::new();
        for i in 1..=101i64 {
            class_uids.push(4001u64);
            timestamps.push(base_ms + i * 1_000);
            hostnames.push(if i % 3 == 0 {
                "edge-a".to_string()
            } else {
                "edge-b".to_string()
            });
            messages.push(format!("m{i}"));
        }
        let batch = build_arrow_batch(vec![
            ("class_uid".into(), ColumnBuffer::UInt64(class_uids)),
            ("event_time_ms".into(), ColumnBuffer::Int64(timestamps)),
            ("device.hostname".into(), ColumnBuffer::Utf8(hostnames)),
            ("message".into(), ColumnBuffer::Utf8(messages)),
        ])
        .unwrap();

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();

        // 1. Descending sort (`m1..m101` sorted `-event_time_ms`) -> MUST return `["m101", ..., "m2"]`!
        let plan_desc = parse_and_optimize(
            "* | sort -event_time_ms | stats count as cnt, list(message) as msgs by class_uid",
        )
        .unwrap();
        let res_desc = exec
            .execute_plan_over_batches(&plan_desc, batch.schema().as_ref(), [batch.clone()], 10)
            .unwrap();
        let desc_sql = res_desc.generated_sql.as_deref().unwrap_or("");
        assert!(
            desc_sql.contains("ROW_NUMBER() OVER ()") && desc_sql.contains("arg_min("),
            "R2-10: Gear-2 list() must assign ROW_NUMBER() OVER () ordinal for arg_min: {desc_sql}"
        );
        assert_eq!(res_desc.rows.len(), 1);
        assert_eq!(res_desc.rows[0]["cnt"], json!(101));
        let expected_desc: Vec<Value> = (2..=101).rev().map(|i| json!(format!("m{i}"))).collect();
        assert_eq!(
            res_desc.rows[0]["msgs"],
            Value::Array(expected_desc),
            "R2-10: descending sort + list(message) MUST return m101..m2 in exact descending order"
        );

        // 2. Ascending sort (`+event_time_ms`) -> MUST return `["m1", ..., "m100"]`!
        let plan_asc = parse_and_optimize(
            "* | sort +event_time_ms | stats count as cnt, list(message) as msgs by class_uid",
        )
        .unwrap();
        let res_asc = exec
            .execute_plan_over_batches(&plan_asc, batch.schema().as_ref(), [batch], 10)
            .unwrap();
        let expected_asc: Vec<Value> = (1..=100).map(|i| json!(format!("m{i}"))).collect();
        assert_eq!(
            res_asc.rows[0]["msgs"],
            Value::Array(expected_asc),
            "R2-10: ascending sort + list(message) MUST return m1..m100 in exact ascending order"
        );

        // 3. Equal timestamps + interspersed empty strings -> preserves exact tie order & filters empties!
        let tie_batch = build_arrow_batch(vec![
            ("class_uid".into(), ColumnBuffer::UInt64(vec![4001; 6])),
            ("event_time_ms".into(), ColumnBuffer::Int64(vec![base_ms; 6])),
            (
                "rank_key".into(),
                ColumnBuffer::Int64(vec![10, 20, 30, 40, 50, 60]),
            ),
            (
                "message".into(),
                ColumnBuffer::Utf8(vec![
                    "first".into(),
                    "".into(),
                    "third".into(),
                    "fourth".into(),
                    "".into(),
                    "sixth".into(),
                ]),
            ),
        ])
        .unwrap();
        let plan_tie =
            parse_and_optimize("* | sort -rank_key | stats list(message) as msgs by class_uid")
                .unwrap();
        let res_tie = exec
            .execute_plan_over_batches(&plan_tie, tie_batch.schema().as_ref(), [tie_batch], 10)
            .unwrap();
        assert_eq!(
            res_tie.rows[0]["msgs"],
            json!(["sixth", "fourth", "third", "first"]),
            "R2-10: tied event_time_ms with secondary sort and empties must preserve exact upstream order"
        );
    }

    /// P1-17 residual: If `invalidate_cold_parquet_cached` fires while a remote cold Parquet GET is
    /// in flight, `ensure_cold_parquet_cached_pinned` MUST detect the generation bump, abort
    /// caching, unlink any stale bytes, and leave `cache.contains(sha) == false`!
    #[test]
    fn astra_r3_p1_17_cold_cache_invalidation_during_inflight_get_drops_stale_bytes() {
        use crate::storage::{InMemoryObjectStore, ObjectMeta};
        use crate::storage::{MemoryByteReader, SegmentReader, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cold_cache");
        let scratch_dir = dir.path().join("scratch");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&scratch_dir).unwrap();

        let ts = 1_769_100_000_000i64;
        let rec = OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, 1),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "netflow".to_string(),
            wire_bytes: 128,
            payload: json!({ "class_uid": 4001, "message": "stale-pii-cold-blob" }),
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg_p1_17".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        let pq_bytes = export_segment_to_parquet_bytes(&seg, &scratch_dir).unwrap();
        let sha_hex = crate::storage::hex_encode(&crate::storage::sha256(&pq_bytes));

        let backing = Arc::new(InMemoryObjectStore::new());
        let obj_key = "cold/p1_17_stale.parquet";
        backing.put(obj_key, &pq_bytes).unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        struct PausingColdStore {
            inner: Arc<InMemoryObjectStore>,
            entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl ObjectStore for PausingColdStore {
            fn head(&self, key: &str) -> crate::storage::Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                self.inner.get_all(key)
            }
            fn download_to_path(&self, key: &str, dest: &Path) -> crate::storage::Result<(u64, String)> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                self.inner.download_to_path(key, dest)
            }
            fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> crate::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> crate::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> crate::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let pausing_store: Arc<dyn ObjectStore> = Arc::new(PausingColdStore {
            inner: Arc::clone(&backing),
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });

        let cref = ColdSegmentRef {
            segment_id: "seg_p1_17".to_string(),
            provider: crate::storage::ColdTierProvider::Local,
            object_uri: format!("mem://{obj_key}"),
            object_key: obj_key.to_string(),
            sha256: sha_hex.clone(),
            trailer_sha256: None,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: ts,
            max_event_time_ms: ts,
            row_count: 1,
            raw_wire_bytes: 128,
            bytes: pq_bytes.len() as u64,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1u16, "netflow".to_string())]),
            source_type_counts: BTreeMap::from([(1u16, 1u64)]),
            tenant_ids: vec!["default".to_string()],
            tiered_at_ms: ts,
        };

        let cache = shared_cold_lru_cache(&cache_dir).unwrap();
        let gen_before = cold_parquet_cache_invalidation_generation(&sha_hex);

        let cref_t = cref.clone();
        let store_t = Arc::clone(&pausing_store);
        let cache_t = Arc::clone(&cache);
        let fetch_thread = std::thread::spawn(move || {
            ensure_cold_parquet_cached_pinned(&cref_t, store_t.as_ref(), &cache_t)
        });

        // Wait until remote GET is mid-flight, then invalidate `sha_hex` (simulating GDPR erasure)!
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("remote cold GET must enter pausing store");
        let _ = invalidate_cold_parquet_cached(&cache, &sha_hex);
        assert!(
            cold_parquet_cache_invalidation_generation(&sha_hex) > gen_before,
            "P1-17: invalidation must bump per-SHA generation"
        );
        let _ = release_tx.send(());

        let fetch_res = fetch_thread.join().unwrap();
        assert!(
            fetch_res.is_err(),
            "P1-17: in-flight cold GET invalidated before completion MUST fail and drop stale bytes"
        );
        assert!(
            !cache.contains(&sha_hex, SegmentFormat::Parquet),
            "P1-17: stale cold Parquet blob MUST NOT remain registered in NvmeLruCache!"
        );
        let cached_parquet_files: Vec<_> = std::fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext == "parquet")
            })
            .collect();
        assert!(
            cached_parquet_files.is_empty(),
            "P1-17: stale cold Parquet file must be unlinked from cache_dir, found {cached_parquet_files:?}"
        );
    }

    fn wait_for_first_pull_or_stop(
        first_pull: &(Mutex<bool>, Condvar),
        stop: &AtomicBool,
    ) -> bool {
        let (lock, cvar) = first_pull;
        let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*started {
            if stop.load(Ordering::Acquire) {
                return false;
            }
            let (guard, _) = cvar
                .wait_timeout(started, Duration::from_millis(25))
                .unwrap_or_else(|e| e.into_inner());
            started = guard;
        }
        true
    }

    fn make_kv_batch(schema: &Arc<Schema>, rows: &[(i64, &str)]) -> RecordBatch {
        let ks = Int64Array::from_iter_values(rows.iter().map(|(k, _)| *k));
        let vs = StringArray::from_iter_values(rows.iter().map(|(_, v)| *v));
        RecordBatch::try_new(Arc::clone(schema), vec![Arc::new(ks), Arc::new(vs)]).unwrap()
    }

    #[test]
    fn multi_stream_hash_joins_inner_left_full_and_three_way_lazy_pull() {
        use std::sync::atomic::AtomicUsize;

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let l_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("lv", DataType::Utf8, false),
        ]));
        let r_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("rv", DataType::Utf8, false),
        ]));
        let t_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("tv", DataType::Utf8, false),
        ]));

        // Helper running a 2-stream join with lazy `first_pull` producers over `sync_channel(1)`.
        let run_two_way = |join_kw: &str| {
            let stop = Arc::new(AtomicBool::new(false));
            let wake_seq = Arc::new(AtomicUsize::new(0));
            let l_woken = Arc::new(AtomicUsize::new(0));
            let r_woken = Arc::new(AtomicUsize::new(0));

            let fp_l = Arc::new((Mutex::new(false), Condvar::new()));
            let fp_r = Arc::new((Mutex::new(false), Condvar::new()));
            let (tx_l, rx_l) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
            let (tx_r, rx_r) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);

            let ls = Arc::clone(&l_schema);
            let fp_l_t = Arc::clone(&fp_l);
            let stop_l = Arc::clone(&stop);
            let seq_l = Arc::clone(&wake_seq);
            let lw_t = Arc::clone(&l_woken);
            let prod_l = std::thread::spawn(move || {
                if !wait_for_first_pull_or_stop(&fp_l_t, &stop_l) {
                    return;
                }
                lw_t.store(seq_l.fetch_add(1, Ordering::AcqRel) + 1, Ordering::Release);
                let _ = tx_l.send(Ok(make_kv_batch(&ls, &[(1, "l1"), (2, "l2")])));
                let _ = tx_l.send(Ok(make_kv_batch(&ls, &[(3, "l3")])));
            });

            let rs = Arc::clone(&r_schema);
            let fp_r_t = Arc::clone(&fp_r);
            let stop_r = Arc::clone(&stop);
            let seq_r = Arc::clone(&wake_seq);
            let rw_t = Arc::clone(&r_woken);
            let prod_r = std::thread::spawn(move || {
                if !wait_for_first_pull_or_stop(&fp_r_t, &stop_r) {
                    return;
                }
                rw_t.store(seq_r.fetch_add(1, Ordering::AcqRel) + 1, Ordering::Release);
                let _ = tx_r.send(Ok(make_kv_batch(&rs, &[(2, "r2"), (3, "r3"), (4, "r4")])));
            });

            let streams = vec![
                DuckDbStreamInput {
                    schema: Arc::clone(&l_schema),
                    rx: rx_l,
                    first_pull: Arc::clone(&fp_l),
                },
                DuckDbStreamInput {
                    schema: Arc::clone(&r_schema),
                    rx: rx_r,
                    first_pull: Arc::clone(&fp_r),
                },
            ];
            let res = exec.query_sql_over_streams_limited_with_cancel(
                streams,
                |toks| {
                    assert_eq!(toks.len(), 2);
                    // Neither producer may have been woken during registration/build_sql!
                    assert!(!*fp_l.0.lock().unwrap());
                    assert!(!*fp_r.0.lock().unwrap());
                    Ok(format!(
                        "SELECT COALESCE(l.k, r.k) AS k, l.lv, r.rv \
                         FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                         {join_kw} JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                           ON l.k = r.k \
                         ORDER BY k",
                        toks[0].0, toks[0].1, toks[1].0, toks[1].1
                    ))
                },
                100,
                None,
            );

            stop.store(true, Ordering::Release);
            fp_l.1.notify_all();
            fp_r.1.notify_all();
            prod_l.join().unwrap();
            prod_r.join().unwrap();

            assert!(l_woken.load(Ordering::Acquire) > 0, "{join_kw}: lhs must be pulled");
            assert!(r_woken.load(Ordering::Acquire) > 0, "{join_kw}: rhs must be pulled");
            res.unwrap()
        };

        // 1. INNER JOIN
        let (cols, rows, trunc) = run_two_way("INNER");
        assert_eq!(cols, vec!["k", "lv", "rv"]);
        assert!(!trunc);
        assert_eq!(
            rows,
            vec![
                vec![json!(2), json!("l2"), json!("r2")],
                vec![json!(3), json!("l3"), json!("r3")],
            ]
        );

        // 2. LEFT JOIN (unmatched RHS produces JSON null)
        let (cols, rows, trunc) = run_two_way("LEFT");
        assert_eq!(cols, vec!["k", "lv", "rv"]);
        assert!(!trunc);
        assert_eq!(
            rows,
            vec![
                vec![json!(1), json!("l1"), Value::Null],
                vec![json!(2), json!("l2"), json!("r2")],
                vec![json!(3), json!("l3"), json!("r3")],
            ]
        );

        // 3. FULL OUTER JOIN (unmatched LHS and RHS both produce JSON null)
        let (cols, rows, trunc) = run_two_way("FULL OUTER");
        assert_eq!(cols, vec!["k", "lv", "rv"]);
        assert!(!trunc);
        assert_eq!(
            rows,
            vec![
                vec![json!(1), json!("l1"), Value::Null],
                vec![json!(2), json!("l2"), json!("r2")],
                vec![json!(3), json!("l3"), json!("r3")],
                vec![json!(4), Value::Null, json!("r4")],
            ]
        );

        // 4. 3-stream hash join (lhs INNER JOIN rhs0 LEFT JOIN rhs1)
        let stop3 = Arc::new(AtomicBool::new(false));
        let fp0 = Arc::new((Mutex::new(false), Condvar::new()));
        let fp1 = Arc::new((Mutex::new(false), Condvar::new()));
        let fp2 = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx0, rx0) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
        let (tx1, rx1) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
        let (tx2, rx2) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);

        let p0 = {
            let s = Arc::clone(&l_schema);
            let fp = Arc::clone(&fp0);
            let st = Arc::clone(&stop3);
            std::thread::spawn(move || {
                if wait_for_first_pull_or_stop(&fp, &st) {
                    let _ = tx0.send(Ok(make_kv_batch(&s, &[(1, "a"), (2, "b"), (3, "c")])));
                }
            })
        };
        let p1 = {
            let s = Arc::clone(&r_schema);
            let fp = Arc::clone(&fp1);
            let st = Arc::clone(&stop3);
            std::thread::spawn(move || {
                if wait_for_first_pull_or_stop(&fp, &st) {
                    let _ = tx1.send(Ok(make_kv_batch(&s, &[(2, "x"), (3, "y")])));
                }
            })
        };
        let p2 = {
            let s = Arc::clone(&t_schema);
            let fp = Arc::clone(&fp2);
            let st = Arc::clone(&stop3);
            std::thread::spawn(move || {
                if wait_for_first_pull_or_stop(&fp, &st) {
                    let _ = tx2.send(Ok(make_kv_batch(&s, &[(3, "z")])));
                }
            })
        };

        let (cols3, rows3, trunc3) = exec
            .query_sql_over_streams_limited_with_cancel(
                vec![
                    DuckDbStreamInput {
                        schema: Arc::clone(&l_schema),
                        rx: rx0,
                        first_pull: Arc::clone(&fp0),
                    },
                    DuckDbStreamInput {
                        schema: Arc::clone(&r_schema),
                        rx: rx1,
                        first_pull: Arc::clone(&fp1),
                    },
                    DuckDbStreamInput {
                        schema: Arc::clone(&t_schema),
                        rx: rx2,
                        first_pull: Arc::clone(&fp2),
                    },
                ],
                |toks| {
                    assert_eq!(toks.len(), 3);
                    Ok(format!(
                        "SELECT l.k, l.lv, r.rv, t.tv \
                         FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                         INNER JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                           ON l.k = r.k \
                         LEFT JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS t \
                           ON l.k = t.k \
                         ORDER BY l.k",
                        toks[0].0, toks[0].1, toks[1].0, toks[1].1, toks[2].0, toks[2].1
                    ))
                },
                100,
                None,
            )
            .unwrap();
        stop3.store(true, Ordering::Release);
        fp0.1.notify_all();
        fp1.1.notify_all();
        fp2.1.notify_all();
        p0.join().unwrap();
        p1.join().unwrap();
        p2.join().unwrap();

        assert_eq!(cols3, vec!["k", "lv", "rv", "tv"]);
        assert!(!trunc3);
        assert_eq!(
            rows3,
            vec![
                vec![json!(2), json!("b"), json!("x"), Value::Null],
                vec![json!(3), json!("c"), json!("y"), json!("z")],
            ]
        );
    }

    #[test]
    fn multi_stream_early_limit_abort_unblocks_producers_and_cleans_slots() {
        use std::sync::atomic::AtomicUsize;

        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let l_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("lv", DataType::Utf8, false),
        ]));
        let r_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("rv", DataType::Utf8, false),
        ]));

        let stop = Arc::new(AtomicBool::new(false));
        let lhs_batches_sent = Arc::new(AtomicUsize::new(0));
        let fp_l = Arc::new((Mutex::new(false), Condvar::new()));
        let fp_r = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx_l, rx_l) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
        let (tx_r, rx_r) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);

        let ls = Arc::clone(&l_schema);
        let fp_l_t = Arc::clone(&fp_l);
        let stop_l = Arc::clone(&stop);
        let sent_l = Arc::clone(&lhs_batches_sent);
        let prod_l = std::thread::spawn(move || {
            if !wait_for_first_pull_or_stop(&fp_l_t, &stop_l) {
                return;
            }
            for batch_idx in 0..1_000i64 {
                if stop_l.load(Ordering::Acquire) {
                    break;
                }
                let ks = Int64Array::from_iter_values((0..200).map(|i| (batch_idx * 200 + i) % 10));
                let vs = StringArray::from_iter_values((0..200).map(|_| "payload"));
                let rb = RecordBatch::try_new(Arc::clone(&ls), vec![Arc::new(ks), Arc::new(vs)]).unwrap();
                if tx_l.send(Ok(rb)).is_err() {
                    break;
                }
                sent_l.fetch_add(1, Ordering::Relaxed);
            }
        });

        let rs = Arc::clone(&r_schema);
        let fp_r_t = Arc::clone(&fp_r);
        let stop_r = Arc::clone(&stop);
        let prod_r = std::thread::spawn(move || {
            if !wait_for_first_pull_or_stop(&fp_r_t, &stop_r) {
                return;
            }
            let pairs: Vec<(i64, &str)> = (0..10).map(|k| (k, "match")).collect();
            let _ = tx_r.send(Ok(make_kv_batch(&rs, &pairs)));
        });

        let mut captured_tokens: Vec<u128> = Vec::new();
        let (cols, rows, truncated) = exec
            .query_sql_over_streams_limited_with_cancel(
                vec![
                    DuckDbStreamInput {
                        schema: Arc::clone(&l_schema),
                        rx: rx_l,
                        first_pull: Arc::clone(&fp_l),
                    },
                    DuckDbStreamInput {
                        schema: Arc::clone(&r_schema),
                        rx: rx_r,
                        first_pull: Arc::clone(&fp_r),
                    },
                ],
                |toks| {
                    let guard = STREAM_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
                    for &(hi, lo) in toks {
                        let tok = ((hi as u128) << 64) | (lo as u128);
                        assert!(
                            guard.contains_key(&tok),
                            "registered token must be active in STREAM_SLOTS during build_sql"
                        );
                        captured_tokens.push(tok);
                    }
                    Ok(format!(
                        "SELECT l.k, l.lv, r.rv \
                         FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                         INNER JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                           ON l.k = r.k",
                        toks[0].0, toks[0].1, toks[1].0, toks[1].1
                    ))
                },
                5,
                None,
            )
            .unwrap();

        // All STREAM_SLOTS entries must ALREADY be dropped as soon as the query returns!
        {
            let guard = STREAM_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
            for tok in &captured_tokens {
                assert!(
                    !guard.contains_key(tok),
                    "STREAM_SLOTS entry must be cleaned up on early LIMIT abort"
                );
            }
        }

        // Producer thread must unblock promptly via SendError even before `stop` is flipped.
        prod_l.join().unwrap();
        stop.store(true, Ordering::Release);
        fp_r.1.notify_all();
        prod_r.join().unwrap();

        assert_eq!(cols, vec!["k", "lv", "rv"]);
        assert_eq!(rows.len(), 5);
        assert!(truncated, "max_rows=5 over 200k matching rows must set truncated=true");
        let sent = lhs_batches_sent.load(Ordering::Relaxed);
        assert!(
            sent < 50,
            "early LIMIT abort must stop lhs producer well before 1000 batches, sent {sent}"
        );
    }

    #[test]
    fn multi_stream_cancel_unblocks_stalled_streams_under_200ms() {
        let exec = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let schema = Arc::new(Schema::new(vec![Field::new("k", DataType::Int64, false)]));
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let fp0 = Arc::new((Mutex::new(false), Condvar::new()));
        let fp1 = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx0, rx0) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
        let (tx1, rx1) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);

        // Keep both senders alive and stalled so DuckDB blocks inside `StreamArrowVTab::func`.
        let st0 = Arc::clone(&stop);
        let stall0 = std::thread::spawn(move || {
            let _hold = tx0;
            while !st0.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let st1 = Arc::clone(&stop);
        let stall1 = std::thread::spawn(move || {
            let _hold = tx1;
            while !st1.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let cancelled_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let cancel_bg = Arc::clone(&cancel);
        let cancelled_at_bg = Arc::clone(&cancelled_at);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            *cancelled_at_bg.lock().unwrap() = Some(Instant::now());
            cancel_bg.store(true, Ordering::Release);
        });

        let mut captured_tokens: Vec<u128> = Vec::new();
        let res = exec.query_sql_over_streams_limited_with_cancel(
            vec![
                DuckDbStreamInput {
                    schema: Arc::clone(&schema),
                    rx: rx0,
                    first_pull: Arc::clone(&fp0),
                },
                DuckDbStreamInput {
                    schema: Arc::clone(&schema),
                    rx: rx1,
                    first_pull: Arc::clone(&fp1),
                },
            ],
            |toks| {
                for &(hi, lo) in toks {
                    captured_tokens.push(((hi as u128) << 64) | (lo as u128));
                }
                Ok(format!(
                    "SELECT l.k \
                     FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                     INNER JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                       ON l.k = r.k",
                    toks[0].0, toks[0].1, toks[1].0, toks[1].1
                ))
            },
            100,
            Some(Arc::clone(&cancel)),
        );
        let unblocked_at = Instant::now();

        stop.store(true, Ordering::Release);
        canceller.join().unwrap();
        stall0.join().unwrap();
        stall1.join().unwrap();

        assert!(res.is_err(), "cancelled multi-stream query must return Err");
        let t_cancel = cancelled_at
            .lock()
            .unwrap()
            .expect("canceller thread must have set cancel flag");
        let latency = unblocked_at.saturating_duration_since(t_cancel);
        assert!(
            latency < Duration::from_millis(200),
            "multi-stream cancel must unblock within < 200 ms, took {:?}",
            latency
        );
        let guard = STREAM_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        for tok in &captured_tokens {
            assert!(
                !guard.contains_key(tok),
                "STREAM_SLOTS entry must be cleaned up after cancellation"
            );
        }
    }

    #[test]
    fn multi_stream_sandboxed_and_empty_fail_closed() {
        let schema = Arc::new(Schema::new(vec![Field::new("k", DataType::Int64, false)]));

        // 1. Sandboxed executor MUST fail closed.
        let sandboxed = DuckDbExecutor::open_sandboxed(DuckDbConfig::default()).unwrap();
        let (_tx, rx) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(1);
        let fp = Arc::new((Mutex::new(false), Condvar::new()));
        let err = sandboxed
            .query_sql_over_streams_limited_with_cancel(
                vec![DuckDbStreamInput {
                    schema: Arc::clone(&schema),
                    rx,
                    first_pull: Arc::clone(&fp),
                }],
                |toks| {
                    Ok(format!(
                        "SELECT k FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT))",
                        toks[0].0, toks[0].1
                    ))
                },
                10,
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("sandboxed"),
            "sandboxed rejection must clearly explain failure: {err}"
        );
        assert!(
            !*fp.0.lock().unwrap(),
            "sandboxed rejection must never wake producer first_pull"
        );

        // 2. Empty `streams` MUST fail closed.
        let trusted = DuckDbExecutor::open(DuckDbConfig::default()).unwrap();
        let empty_err = trusted
            .query_sql_over_streams_limited_with_cancel(
                Vec::new(),
                |_| Ok("SELECT 1".to_string()),
                10,
                None,
            )
            .unwrap_err();
        assert!(
            empty_err.to_string().contains("at least one stream"),
            "empty streams must fail closed: {empty_err}"
        );
    }

    #[test]
    fn multi_stream_tight_memory_limit_20k_x_20k_hash_join_spills_without_oom() {
        let spill_dir = tempfile::tempdir().unwrap();
        // 16MB hard DuckDB memory cap + dedicated NVMe spill dir: DuckDB's external hash join
        // partitions the build side across 256 KiB blocks, spilling excess rows to `temp_directory`
        // without OOMing.
        let cfg = DuckDbConfig {
            memory_limit: "16MB".to_string(),
            temp_directory: Some(spill_dir.path().to_path_buf()),
            max_temp_directory_size: "512MB".to_string(),
            threads: 1,
            preserve_insertion_order: false,
        };
        let exec = DuckDbExecutor::open(cfg).unwrap();

        let l_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("lv", DataType::Int64, false),
            Field::new("host", DataType::Utf8, false),
            Field::new("p1", DataType::Int64, false),
            Field::new("p2", DataType::Int64, false),
            Field::new("p3", DataType::Int64, false),
            Field::new("p4", DataType::Int64, false),
            Field::new("p5", DataType::Int64, false),
            Field::new("p6", DataType::Int64, false),
        ]));
        let r_schema = Arc::new(Schema::new(vec![
            Field::new("k", DataType::Int64, false),
            Field::new("rv", DataType::Int64, false),
            Field::new("ip", DataType::Utf8, false),
            Field::new("p1", DataType::Int64, false),
            Field::new("p2", DataType::Int64, false),
            Field::new("p3", DataType::Int64, false),
            Field::new("p4", DataType::Int64, false),
            Field::new("p5", DataType::Int64, false),
            Field::new("p6", DataType::Int64, false),
        ]));

        const TOTAL_ROWS: i64 = 20_000;
        const BATCH_ROWS: i64 = 1_000;
        let stop = Arc::new(AtomicBool::new(false));
        let fp_l = Arc::new((Mutex::new(false), Condvar::new()));
        let fp_r = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx_l, rx_l) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(2);
        let (tx_r, rx_r) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(2);

        let spawn_side = |schema: Arc<Schema>,
                          tx: std::sync::mpsc::SyncSender<std::result::Result<RecordBatch, String>>,
                          fp: Arc<(Mutex<bool>, Condvar)>,
                          stop: Arc<AtomicBool>,
                          val_mult: i64,
                          prefix: &'static str,
                          total_rows: i64| {
            std::thread::spawn(move || {
                if !wait_for_first_pull_or_stop(&fp, &stop) {
                    return;
                }
                let mut start = 0i64;
                while start < total_rows {
                    let end = (start + BATCH_ROWS).min(total_rows);
                    let ks: ArrayRef = Arc::new(Int64Array::from_iter_values(start..end));
                    let vs: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k * val_mult)));
                    let tags: ArrayRef = Arc::new(StringArray::from_iter_values(
                        (start..end).map(|k| format!("{prefix}-{k:05}")),
                    ));
                    let p1: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x1111)));
                    let p2: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x2222)));
                    let p3: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x3333)));
                    let p4: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x4444)));
                    let p5: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x5555)));
                    let p6: ArrayRef =
                        Arc::new(Int64Array::from_iter_values((start..end).map(|k| k ^ 0x6666)));
                    let rb = RecordBatch::try_new(
                        Arc::clone(&schema),
                        vec![ks, vs, tags, p1, p2, p3, p4, p5, p6],
                    )
                    .unwrap();
                    if tx.send(Ok(rb)).is_err() {
                        break;
                    }
                    start = end;
                }
            })
        };

        // 1. 20k x 20k multi-stream hash join under tight 16MB memory_limit returning all 20k rows.
        let prod_l = spawn_side(
            Arc::clone(&l_schema),
            tx_l,
            Arc::clone(&fp_l),
            Arc::clone(&stop),
            1,
            "host",
            TOTAL_ROWS,
        );
        let prod_r = spawn_side(
            Arc::clone(&r_schema),
            tx_r,
            Arc::clone(&fp_r),
            Arc::clone(&stop),
            2,
            "10.0",
            TOTAL_ROWS,
        );

        let (cols, rows, truncated) = exec
            .query_sql_over_streams_limited_with_cancel(
                vec![
                    DuckDbStreamInput {
                        schema: Arc::clone(&l_schema),
                        rx: rx_l,
                        first_pull: Arc::clone(&fp_l),
                    },
                    DuckDbStreamInput {
                        schema: Arc::clone(&r_schema),
                        rx: rx_r,
                        first_pull: Arc::clone(&fp_r),
                    },
                ],
                |toks| {
                    Ok(format!(
                        "SELECT l.k, l.lv + r.rv AS total, (l.p1 - r.p1) + (l.p6 - r.p6) AS chk, \
                                length(l.host) + length(r.ip) AS tag_len \
                         FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                         INNER JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                           ON l.k = r.k",
                        toks[0].0, toks[0].1, toks[1].0, toks[1].1
                    ))
                },
                25_000,
                None,
            )
            .expect("20k x 20k hash join under 16MB memory_limit must succeed without OOM");

        stop.store(true, Ordering::Release);
        fp_l.1.notify_all();
        fp_r.1.notify_all();
        prod_l.join().unwrap();
        prod_r.join().unwrap();

        assert_eq!(cols, vec!["k", "total", "chk", "tag_len"]);
        assert!(!truncated);
        assert_eq!(rows.len(), TOTAL_ROWS as usize);
        let mut sum_total: i64 = 0;
        for row in &rows {
            let k = row[0].as_i64().unwrap();
            let total = row[1].as_i64().unwrap();
            let chk = row[2].as_i64().unwrap();
            let tag_len = row[3].as_i64().unwrap();
            assert_eq!(total, k * 3);
            assert_eq!(chk, 0);
            assert_eq!(tag_len, 20);
            sum_total += total;
        }
        let expected_sum = 3 * (TOTAL_ROWS - 1) * TOTAL_ROWS / 2;
        assert_eq!(sum_total, expected_sum);

        // 2. Heavy NVMe spill pressure test: 150k x 150k multi-stream hash join (~25+ MiB build
        //    side + hash table > 16MB memory_limit) MUST spill cleanly to `temp_directory`!
        const SPILL_ROWS: i64 = 150_000;
        let stop2 = Arc::new(AtomicBool::new(false));
        let fp_l2 = Arc::new((Mutex::new(false), Condvar::new()));
        let fp_r2 = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx_l2, rx_l2) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(2);
        let (tx_r2, rx_r2) = std::sync::mpsc::sync_channel::<std::result::Result<RecordBatch, String>>(2);

        let prod_l2 = spawn_side(
            Arc::clone(&l_schema),
            tx_l2,
            Arc::clone(&fp_l2),
            Arc::clone(&stop2),
            1,
            "host",
            SPILL_ROWS,
        );
        let prod_r2 = spawn_side(
            Arc::clone(&r_schema),
            tx_r2,
            Arc::clone(&fp_r2),
            Arc::clone(&stop2),
            2,
            "10.0",
            SPILL_ROWS,
        );
        let (s_cols, s_rows, s_trunc) = exec
            .query_sql_over_streams_limited_with_cancel(
                vec![
                    DuckDbStreamInput {
                        schema: Arc::clone(&l_schema),
                        rx: rx_l2,
                        first_pull: Arc::clone(&fp_l2),
                    },
                    DuckDbStreamInput {
                        schema: Arc::clone(&r_schema),
                        rx: rx_r2,
                        first_pull: Arc::clone(&fp_r2),
                    },
                ],
                |toks| {
                    Ok(format!(
                        "SELECT COUNT(*) AS cnt, \
                                SUM(l.lv + r.rv) AS sum_total, \
                                SUM((l.p1 - r.p1) + (l.p2 - r.p2) + (l.p3 - r.p3) + (l.p4 - r.p4) + (l.p5 - r.p5) + (l.p6 - r.p6)) AS chk, \
                                MIN(length(l.host) + length(r.ip)) AS min_tag \
                         FROM {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS l \
                         INNER JOIN {STREAM_ARROW_VTAB_NAME}(CAST({} AS UBIGINT), CAST({} AS UBIGINT)) AS r \
                           ON l.k = r.k",
                        toks[0].0, toks[0].1, toks[1].0, toks[1].1
                    ))
                },
                10,
                None,
            )
            .expect("150k x 150k multi-stream hash join under 16MB memory_limit must spill to NVMe without OOM");

        stop2.store(true, Ordering::Release);
        fp_l2.1.notify_all();
        fp_r2.1.notify_all();
        prod_l2.join().unwrap();
        prod_r2.join().unwrap();

        let expected_spill_sum = 3i64 * (SPILL_ROWS - 1) * SPILL_ROWS / 2;
        assert_eq!(s_cols, vec!["cnt", "sum_total", "chk", "min_tag"]);
        assert!(!s_trunc);
        assert_eq!(s_rows.len(), 1);
        assert_eq!(s_rows[0][0], json!(SPILL_ROWS));
        assert_eq!(s_rows[0][1], json!(expected_spill_sum));
        assert_eq!(s_rows[0][2], json!(0));
        assert_eq!(s_rows[0][3], json!(20));
    }
}
