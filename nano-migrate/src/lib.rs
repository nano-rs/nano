// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-migrate` — Standalone SIEM Migration Hub engine (open core).
//!
//! Provides:
//! - [`pullers`]: SSRF-hardened read-only vendor rule pullers for 8 live SIEM
//!   APIs (Splunk/ES, Microsoft Sentinel, Google SecOps/Chronicle, Elastic
//!   Security, Wazuh, Datadog Cloud SIEM, Sumo Logic Cloud SIEM, IBM QRadar)
//!   plus 9 offline paste/upload parsers including Sigma YAML.
//! - [`skill`]: Embedded, versioned `nano` Detection Engineering Skill &
//!   OCSF 1.10 field crosswalks, hot-overlayable via the signed
//!   `nano-rs/migrations` (`migrations.main`) content channel.
//! - [`proof_engine`]: Skill-grounded rule converter & deterministic 4-Gate
//!   Synthetic Proof Engine (Gate 1 real nPL parse + OCSF 1.10 schema oracle,
//!   Gate 2 live in-process positive attack proof, Gate 3 live in-process
//!   near-miss benign proof with 0 false positives, Gate 4 CEGIS auto-repair).

pub use nanosiem_core::siem_migration::{
    ConversionClassification, IngestMethod, MigrationSession, RuleFormat, StoredRuleConversion,
    SyntheticRuleFixture, VendorCatalogEntry, VendorKind, VendorRule,
};

pub mod proof_engine;
pub mod pullers;
pub mod skill;
mod translators;

#[cfg(test)]
mod tests;
