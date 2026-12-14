// SPDX-License-Identifier: AGPL-3.0-or-later

fn main() {
    println!("cargo:rerun-if-changed=csrc/duckdb_capi_guard.cpp");
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .flag_if_supported("-std=c++17")
        .flag_if_supported("/std:c++17")
        .file("csrc/duckdb_capi_guard.cpp");
    if build.get_compiler().is_like_msvc() {
        build.flag("/EHsc");
    }
    build.compile("nano_duckdb_capi_guard");
}
