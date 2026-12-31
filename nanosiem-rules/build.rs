// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::Path;

/// The integration tests embed the private overlay with `sqlx::migrate!`. Cargo
/// notices a new migration file only when the crate watches the directory. The
/// path is absent from the stripped open-core mirror, so do not create a
/// permanently-dirty missing-path watch there.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if Path::new("../migrations/postgres-enterprise").is_dir() {
        println!("cargo:rerun-if-changed=../migrations/postgres-enterprise");
    }
}
