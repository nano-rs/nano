// SPDX-License-Identifier: AGPL-3.0-or-later

//! C++ `try/catch` FFI guard around DuckDB C API functions that can throw uncaught C++
//! exceptions (such as `duckdb::OutOfMemoryException` / `std::bad_alloc`).
//!
//! In `libduckdb-sys` (DuckDB `data_chunk-c.cpp`), `duckdb_vector_assign_string_element_len`,
//! `duckdb_list_vector_reserve`, `duckdb_list_vector_set_size`,
//! `duckdb_vector_ensure_validity_writable`, `duckdb_struct_vector_get_child`,
//! `duckdb_list_vector_get_child`, and `duckdb_array_vector_get_child` invoke allocating or
//! throwing C++ helpers (`StringVector::AddStringOrBlob`, `ListVector::Reserve`,
//! `ValidityMask::EnsureWritable`, `StructVector::GetEntries`, `duckdb::vector::operator[]`)
//! without `try/catch`. When invoked from a Rust `VTab` / `VScalar` callback (`extern "C"`),
//! an uncaught C++ exception unwinds into Rust's `catch_unwind` and immediately aborts the
//! entire process (`fatal runtime error: Rust cannot catch foreign exceptions, aborting`).
//!
//! Every wrapper below is `extern "C"` + `noexcept`, catches all C++ exceptions, copies a
//! NUL-terminated diagnostic into `err_buf`, and returns:
//! - `0`: success
//! - `-1`: C++ exception caught
//! - `-2`: DuckDB C API returned `DuckDBError` or invalid null argument

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>

extern "C" {

typedef uint64_t idx_t;

typedef enum duckdb_state {
    DuckDBSuccess = 0,
    DuckDBError = 1
} duckdb_state;

typedef struct _duckdb_vector {
    void *internal_ptr;
} *duckdb_vector;

typedef struct _duckdb_data_chunk {
    void *internal_ptr;
} *duckdb_data_chunk;

void duckdb_vector_assign_string_element_len(
    duckdb_vector vector,
    idx_t index,
    const char *str,
    idx_t str_len);

duckdb_state duckdb_list_vector_reserve(
    duckdb_vector vector,
    idx_t required_capacity);

duckdb_state duckdb_list_vector_set_size(
    duckdb_vector vector,
    idx_t size);

void duckdb_vector_ensure_validity_writable(duckdb_vector vector);

void duckdb_data_chunk_set_size(duckdb_data_chunk chunk, idx_t size);

duckdb_vector duckdb_struct_vector_get_child(duckdb_vector vector, idx_t index);

duckdb_vector duckdb_list_vector_get_child(duckdb_vector vector);

duckdb_vector duckdb_array_vector_get_child(duckdb_vector vector);

} // extern "C"

namespace {

void write_err(char *err_buf, size_t err_cap, const char *msg) noexcept {
    if (!err_buf || err_cap == 0) {
        return;
    }
    if (!msg || msg[0] == '\0') {
        msg = "unknown DuckDB C++ exception";
    }
    const size_t max_copy = err_cap - 1;
    size_t len = std::strlen(msg);
    if (len > max_copy) {
        len = max_copy;
    }
    if (len > 0) {
        std::memcpy(err_buf, msg, len);
    }
    err_buf[len] = '\0';
}

} // namespace

extern "C" {

int32_t nano_duckdb_safe_vector_assign_string_element_len(
    void *vector,
    uint64_t index,
    const char *str,
    uint64_t str_len,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_vector_assign_string_element_len: null vector");
        return -2;
    }
    if (!str && str_len > 0) {
        write_err(err_buf, err_cap, "duckdb_vector_assign_string_element_len: null str with non-zero length");
        return -2;
    }
    // Rust empty slices (`&[]`) yield a non-null dangling pointer (`0x1`). Normalize any
    // zero-length input to a valid static empty string so DuckDB's UTF-8 validator / memcpy
    // never observes an invalid pointer.
    const char *safe_str = (str_len == 0 || !str) ? "" : str;
    try {
        duckdb_vector_assign_string_element_len(
            static_cast<duckdb_vector>(vector),
            static_cast<idx_t>(index),
            safe_str,
            static_cast<idx_t>(str_len));
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_vector_assign_string_element_len");
        return -1;
    }
}

int32_t nano_duckdb_safe_list_vector_reserve(
    void *vector,
    uint64_t required_capacity,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_list_vector_reserve: null vector");
        return -2;
    }
    try {
        const duckdb_state rc = duckdb_list_vector_reserve(
            static_cast<duckdb_vector>(vector),
            static_cast<idx_t>(required_capacity));
        if (rc != DuckDBSuccess) {
            write_err(err_buf, err_cap, "duckdb_list_vector_reserve returned DuckDBError");
            return -2;
        }
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_list_vector_reserve");
        return -1;
    }
}

int32_t nano_duckdb_safe_list_vector_set_size(
    void *vector,
    uint64_t size,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_list_vector_set_size: null vector");
        return -2;
    }
    try {
        const duckdb_state rc = duckdb_list_vector_set_size(
            static_cast<duckdb_vector>(vector),
            static_cast<idx_t>(size));
        if (rc != DuckDBSuccess) {
            write_err(err_buf, err_cap, "duckdb_list_vector_set_size returned DuckDBError");
            return -2;
        }
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_list_vector_set_size");
        return -1;
    }
}

int32_t nano_duckdb_safe_vector_ensure_validity_writable(
    void *vector,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_vector_ensure_validity_writable: null vector");
        return -2;
    }
    try {
        duckdb_vector_ensure_validity_writable(static_cast<duckdb_vector>(vector));
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_vector_ensure_validity_writable");
        return -1;
    }
}

int32_t nano_duckdb_safe_data_chunk_set_size(
    void *chunk,
    uint64_t size,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!chunk) {
        write_err(err_buf, err_cap, "duckdb_data_chunk_set_size: null chunk");
        return -2;
    }
    try {
        duckdb_data_chunk_set_size(
            static_cast<duckdb_data_chunk>(chunk),
            static_cast<idx_t>(size));
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_data_chunk_set_size");
        return -1;
    }
}

int32_t nano_duckdb_safe_struct_vector_get_child(
    void *vector,
    uint64_t index,
    void **out_child,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!out_child) {
        write_err(err_buf, err_cap, "duckdb_struct_vector_get_child: null out_child");
        return -2;
    }
    *out_child = nullptr;
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_struct_vector_get_child: null vector");
        return -2;
    }
    try {
        duckdb_vector child = duckdb_struct_vector_get_child(
            static_cast<duckdb_vector>(vector),
            static_cast<idx_t>(index));
        if (!child) {
            write_err(err_buf, err_cap, "duckdb_struct_vector_get_child returned null");
            return -2;
        }
        *out_child = static_cast<void *>(child);
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_struct_vector_get_child");
        return -1;
    }
}

int32_t nano_duckdb_safe_list_vector_get_child(
    void *vector,
    void **out_child,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!out_child) {
        write_err(err_buf, err_cap, "duckdb_list_vector_get_child: null out_child");
        return -2;
    }
    *out_child = nullptr;
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_list_vector_get_child: null vector");
        return -2;
    }
    try {
        duckdb_vector child = duckdb_list_vector_get_child(static_cast<duckdb_vector>(vector));
        if (!child) {
            write_err(err_buf, err_cap, "duckdb_list_vector_get_child returned null");
            return -2;
        }
        *out_child = static_cast<void *>(child);
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_list_vector_get_child");
        return -1;
    }
}

int32_t nano_duckdb_safe_array_vector_get_child(
    void *vector,
    void **out_child,
    char *err_buf,
    size_t err_cap) noexcept {
    if (!out_child) {
        write_err(err_buf, err_cap, "duckdb_array_vector_get_child: null out_child");
        return -2;
    }
    *out_child = nullptr;
    if (!vector) {
        write_err(err_buf, err_cap, "duckdb_array_vector_get_child: null vector");
        return -2;
    }
    try {
        duckdb_vector child = duckdb_array_vector_get_child(static_cast<duckdb_vector>(vector));
        if (!child) {
            write_err(err_buf, err_cap, "duckdb_array_vector_get_child returned null");
            return -2;
        }
        *out_child = static_cast<void *>(child);
        return 0;
    } catch (const std::exception &e) {
        write_err(err_buf, err_cap, e.what());
        return -1;
    } catch (...) {
        write_err(err_buf, err_cap, "unknown C++ exception in duckdb_array_vector_get_child");
        return -1;
    }
}

} // extern "C"
