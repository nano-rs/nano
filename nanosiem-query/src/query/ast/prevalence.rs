// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prevalence-related AST types
//!
//! This module defines types for prevalence filtering and enrichment in the query AST,
//! including prevalence fields, operators, thresholds, time windows, and conditions.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Fields that can be used in prevalence filtering
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrevalenceField {
    /// Hash prevalence (host count)
    HashPrevalence,
    /// Domain prevalence (host count)
    DomainPrevalence,
    /// Hash first seen timestamp
    HashFirstSeen,
    /// Domain first seen timestamp
    DomainFirstSeen,
    /// Registered domain (eTLD+1) prevalence (host count)
    RegisteredDomainPrevalence,
    /// Registered domain (eTLD+1) first seen timestamp
    RegisteredDomainFirstSeen,
    /// Destination IP prevalence (host count)
    IpPrevalence,
    /// Destination IP first seen timestamp
    IpFirstSeen,
    /// Source IP prevalence (host count)
    SrcIpPrevalence,
    /// Source IP first seen timestamp
    SrcIpFirstSeen,
    /// Web/HTTP client source IP (XFF / src_endpoint.ip) prevalence (host count)
    WebSrcIpPrevalence,
    /// Web/HTTP client source IP first seen timestamp
    WebSrcIpFirstSeen,
    /// Process basename prevalence (host count)
    ProcessPrevalence,
    /// Process basename first seen timestamp
    ProcessFirstSeen,
    /// Parent->child process lineage pair prevalence (host count)
    ParentChildPrevalence,
    /// Parent->child process lineage pair first seen timestamp
    ParentChildFirstSeen,
}

impl PrevalenceField {
    /// Returns the string representation of the field
    pub fn as_str(&self) -> &'static str {
        match self {
            PrevalenceField::HashPrevalence => "hash_prevalence",
            PrevalenceField::DomainPrevalence => "domain_prevalence",
            PrevalenceField::HashFirstSeen => "hash_first_seen",
            PrevalenceField::DomainFirstSeen => "domain_first_seen",
            PrevalenceField::RegisteredDomainPrevalence => "registered_domain_prevalence",
            PrevalenceField::RegisteredDomainFirstSeen => "registered_domain_first_seen",
            PrevalenceField::IpPrevalence => "ip_prevalence",
            PrevalenceField::IpFirstSeen => "ip_first_seen",
            PrevalenceField::SrcIpPrevalence => "src_ip_prevalence",
            PrevalenceField::SrcIpFirstSeen => "src_ip_first_seen",
            PrevalenceField::WebSrcIpPrevalence => "web_src_ip_prevalence",
            PrevalenceField::WebSrcIpFirstSeen => "web_src_ip_first_seen",
            PrevalenceField::ProcessPrevalence => "process_prevalence",
            PrevalenceField::ProcessFirstSeen => "process_first_seen",
            PrevalenceField::ParentChildPrevalence => "parent_child_prevalence",
            PrevalenceField::ParentChildFirstSeen => "parent_child_first_seen",
        }
    }

    /// Check if this field is a prevalence count field
    pub fn is_count_field(&self) -> bool {
        matches!(
            self,
            PrevalenceField::HashPrevalence
                | PrevalenceField::DomainPrevalence
                | PrevalenceField::RegisteredDomainPrevalence
                | PrevalenceField::IpPrevalence
                | PrevalenceField::SrcIpPrevalence
                | PrevalenceField::WebSrcIpPrevalence
                | PrevalenceField::ProcessPrevalence
                | PrevalenceField::ParentChildPrevalence
        )
    }

    /// Check if this field is a timestamp field
    pub fn is_timestamp_field(&self) -> bool {
        matches!(
            self,
            PrevalenceField::HashFirstSeen
                | PrevalenceField::DomainFirstSeen
                | PrevalenceField::RegisteredDomainFirstSeen
                | PrevalenceField::IpFirstSeen
                | PrevalenceField::SrcIpFirstSeen
                | PrevalenceField::WebSrcIpFirstSeen
                | PrevalenceField::ProcessFirstSeen
                | PrevalenceField::ParentChildFirstSeen
        )
    }

    /// Check if this prevalence filter field is supported by the ClickHouse prevalence backend.
    ///
    /// ClickHouse prevalence filters support hash and domain (count + first_seen); the remaining
    /// 6 entity kinds (`registered_domain`, `ip`, `src_ip`, `web_src_ip`, `process`,
    /// `parent_child`) are evaluated natively on NanoStore (`nano-spool`).
    pub fn is_clickhouse_supported(&self) -> bool {
        matches!(
            self,
            PrevalenceField::HashPrevalence
                | PrevalenceField::DomainPrevalence
                | PrevalenceField::HashFirstSeen
                | PrevalenceField::DomainFirstSeen
        )
    }
}

/// Comparison operators for prevalence filtering
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrevalenceOperator {
    /// Less than (<)
    Lt,
    /// Less than or equal (<=)
    Lte,
    /// Greater than (>)
    Gt,
    /// Greater than or equal (>=)
    Gte,
    /// Equal (=)
    Eq,
    /// Not equal (!=)
    Ne,
}

impl PrevalenceOperator {
    /// Returns the string representation of the operator
    pub fn as_str(&self) -> &'static str {
        match self {
            PrevalenceOperator::Lt => "<",
            PrevalenceOperator::Lte => "<=",
            PrevalenceOperator::Gt => ">",
            PrevalenceOperator::Gte => ">=",
            PrevalenceOperator::Eq => "=",
            PrevalenceOperator::Ne => "!=",
        }
    }
}

/// Threshold values for prevalence filtering
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PrevalenceThreshold {
    /// Count threshold (for prevalence count fields)
    Count(u64),
    /// Duration threshold (for first_seen comparisons, e.g., "now() - 24h")
    Duration(Duration),
}

/// Time window for prevalence calculations
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PrevalenceTimeWindow {
    /// Last 1 hour
    OneHour,
    /// Last 24 hours
    TwentyFourHours,
    /// Last 7 days
    SevenDays,
    /// Last 30 days (default - aligns with ingest-time prevalence columns)
    #[default]
    ThirtyDays,
}

impl PrevalenceTimeWindow {
    /// Get the number of hours in this time window
    pub fn hours(&self) -> i64 {
        match self {
            PrevalenceTimeWindow::OneHour => 1,
            PrevalenceTimeWindow::TwentyFourHours => 24,
            PrevalenceTimeWindow::SevenDays => 168,
            PrevalenceTimeWindow::ThirtyDays => 720,
        }
    }

    /// Parse a time window from a string (e.g., "1h", "24h", "7d", "30d")
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "1h" => Some(PrevalenceTimeWindow::OneHour),
            "24h" => Some(PrevalenceTimeWindow::TwentyFourHours),
            "7d" => Some(PrevalenceTimeWindow::SevenDays),
            "30d" => Some(PrevalenceTimeWindow::ThirtyDays),
            _ => None,
        }
    }

    /// Returns the string representation of the time window
    pub fn as_str(&self) -> &'static str {
        match self {
            PrevalenceTimeWindow::OneHour => "1h",
            PrevalenceTimeWindow::TwentyFourHours => "24h",
            PrevalenceTimeWindow::SevenDays => "7d",
            PrevalenceTimeWindow::ThirtyDays => "30d",
        }
    }
}

/// A single condition in a prevalence filter
/// Multiple conditions can be combined (all must be satisfied)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrevalenceCondition {
    /// Field to check
    pub field: PrevalenceField,
    /// Comparison operator
    pub operator: PrevalenceOperator,
    /// Threshold value
    pub threshold: PrevalenceThreshold,
}
