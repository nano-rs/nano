// SPDX-License-Identifier: AGPL-3.0-or-later

//! This process's node name, shared by the detection scheduler's rule claims
//! and per-instance system-health entries.

use uuid::Uuid;

/// Generate a node ID from environment or random UUID
pub fn generate_node_id() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("POD_NAME"))
        .unwrap_or_else(|_| format!("node-{}", Uuid::now_v7()))
}
