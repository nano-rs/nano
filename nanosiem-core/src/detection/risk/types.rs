// SPDX-License-Identifier: AGPL-3.0-or-later

//! Risk scoring types and condition evaluation
//!
//! Contains the core types for risk scoring:
//! - `RiskError` - Error types for risk scoring operations
//! - `RiskModifier` - Conditional score modifiers that adjust scores based on event conditions

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Errors that can occur during risk scoring
#[derive(Debug, Error, Clone, PartialEq)]
pub enum RiskError {
    #[error("Risk score {0} is out of bounds (must be 0-100)")]
    ScoreOutOfBounds(i32),

    #[error("Risk weight {0} is out of bounds (must be 0.0-1.0)")]
    WeightOutOfBounds(f64),

    #[error("Invalid modifier condition: {0}")]
    InvalidCondition(String),
}

/// A conditional score modifier for a detection rule
///
/// Modifiers allow adjusting the base risk score based on conditions
/// in the matched events. When multiple modifiers match, the highest
/// score is used.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct RiskModifier {
    /// Condition expression (e.g., "count > 10", "status = failure")
    pub condition: String,

    /// Score to use when condition matches (0-100)
    pub score: i32,
}

impl RiskModifier {
    /// Create a new risk modifier with validation
    pub fn new(condition: String, score: i32) -> Result<Self, RiskError> {
        Self::validate_score(score)?;
        Self::validate_condition(&condition)?;
        Ok(Self { condition, score })
    }

    /// Validate that a score is within bounds (0-100)
    pub fn validate_score(score: i32) -> Result<(), RiskError> {
        if score < 0 || score > 100 {
            return Err(RiskError::ScoreOutOfBounds(score));
        }
        Ok(())
    }

    /// Validate a condition expression
    ///
    /// Supported formats:
    /// - "field > value" (numeric comparison)
    /// - "field < value" (numeric comparison)
    /// - "field >= value" (numeric comparison)
    /// - "field <= value" (numeric comparison)
    /// - "field = value" (equality, string or numeric)
    /// - "field != value" (inequality)
    /// - "field contains value" (string contains)
    pub fn validate_condition(condition: &str) -> Result<(), RiskError> {
        let condition = condition.trim();
        if condition.is_empty() {
            return Err(RiskError::InvalidCondition(
                "Condition cannot be empty".to_string(),
            ));
        }

        // Parse the condition to validate structure
        // Supported operators: >, <, >=, <=, =, !=, contains
        let operators = [">=", "<=", "!=", ">", "<", "=", " contains "];
        let has_operator = operators.iter().any(|op| condition.contains(op));

        if !has_operator {
            return Err(RiskError::InvalidCondition(format!(
                "Condition must contain an operator (>, <, >=, <=, =, !=, contains): {}",
                condition
            )));
        }

        Ok(())
    }

    /// Evaluate this modifier against matched events
    ///
    /// Returns true if the condition matches any of the events
    pub fn evaluate(&self, events: &[Value]) -> bool {
        // Parse the condition
        let condition = self.condition.trim();

        // Try each operator in order of specificity
        if let Some((field, value)) = Self::parse_operator(condition, ">=") {
            return Self::evaluate_numeric_comparison(events, field, value, |a, b| a >= b);
        }
        if let Some((field, value)) = Self::parse_operator(condition, "<=") {
            return Self::evaluate_numeric_comparison(events, field, value, |a, b| a <= b);
        }
        if let Some((field, value)) = Self::parse_operator(condition, "!=") {
            return Self::evaluate_inequality(events, field, value);
        }
        if let Some((field, value)) = Self::parse_operator(condition, ">") {
            return Self::evaluate_numeric_comparison(events, field, value, |a, b| a > b);
        }
        if let Some((field, value)) = Self::parse_operator(condition, "<") {
            return Self::evaluate_numeric_comparison(events, field, value, |a, b| a < b);
        }
        if let Some((field, value)) = Self::parse_operator(condition, "=") {
            return Self::evaluate_equality(events, field, value);
        }
        if let Some((field, value)) = Self::parse_operator(condition, " contains ") {
            return Self::evaluate_contains(events, field, value);
        }

        false
    }

    /// The field name this condition tests — the token before the operator.
    ///
    /// Used to resolve which columns a modifier needs at fetch time so the
    /// real-time path can select them and score identically to the scheduled
    /// path (NAN-1663). Operator precedence mirrors [`evaluate`](Self::evaluate)
    /// so the field is parsed the same way. Returns `None` for a condition with
    /// no recognized operator.
    pub fn field_name(&self) -> Option<&str> {
        let condition = self.condition.trim();
        for op in [">=", "<=", "!=", ">", "<", "=", " contains "] {
            if let Some((field, _)) = Self::parse_operator(condition, op) {
                return Some(field);
            }
        }
        None
    }

    /// Parse an operator from a condition string
    fn parse_operator<'a>(condition: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
        let parts: Vec<&str> = condition.splitn(2, op).collect();
        if parts.len() == 2 {
            Some((parts[0].trim(), parts[1].trim()))
        } else {
            None
        }
    }

    /// Evaluate a numeric comparison against events
    fn evaluate_numeric_comparison<F>(
        events: &[Value],
        field: &str,
        value: &str,
        compare: F,
    ) -> bool
    where
        F: Fn(f64, f64) -> bool,
    {
        let target: f64 = match value.trim().parse() {
            Ok(v) => v,
            Err(_) => return false,
        };

        events.iter().any(|event| {
            Self::get_field_value(event, field)
                .map(|v| match v {
                    Value::Array(items) => items
                        .iter()
                        .any(|item| Self::value_to_f64(item).is_some_and(|n| compare(n, target))),
                    other => Self::value_to_f64(&other).is_some_and(|n| compare(n, target)),
                })
                .unwrap_or(false)
        })
    }

    /// Evaluate equality against events
    fn evaluate_equality(events: &[Value], field: &str, value: &str) -> bool {
        let value = value.trim_matches('"').trim_matches('\'');
        events.iter().any(|event| {
            Self::get_field_value(event, field)
                .map(|v| Self::value_equals(&v, value))
                .unwrap_or(false)
        })
    }

    /// Evaluate inequality against events
    fn evaluate_inequality(events: &[Value], field: &str, value: &str) -> bool {
        let value = value.trim_matches('"').trim_matches('\'');
        events.iter().any(|event| {
            Self::get_field_value(event, field)
                .map(|v| !Self::value_equals(&v, value))
                // Audit D38: a MISSING field must NOT satisfy the inequality.
                // `unwrap_or(true)` made `status != success` fire on every event
                // that simply had no `status` — near-always-on for heterogeneous
                // grouped events, silently inflating entity risk.
                .unwrap_or(false)
        })
    }

    /// Evaluate contains against events (supports strings, numbers, bools, and arrays; ASCII CI).
    fn evaluate_contains(events: &[Value], field: &str, value: &str) -> bool {
        let needle_lower = value.trim_matches('"').trim_matches('\'').to_ascii_lowercase();
        events.iter().any(|event| {
            Self::get_field_value(event, field)
                .map(|v| Self::value_contains(&v, &needle_lower))
                .unwrap_or(false)
        })
    }

    fn value_contains(json_value: &Value, needle_lower: &str) -> bool {
        match json_value {
            Value::String(s) => s.to_ascii_lowercase().contains(needle_lower),
            Value::Number(n) => n.to_string().to_ascii_lowercase().contains(needle_lower),
            Value::Bool(b) => (if *b { "true" } else { "false" }).contains(needle_lower),
            Value::Array(items) => items
                .iter()
                .any(|item| Self::value_contains(item, needle_lower)),
            _ => false,
        }
    }

    /// Get a field value from an event, supporting flat dotted keys, nested objects,
    /// JSON-encoded string containers, arrays, and bare vendor `unmapped.*` fallback.
    fn get_field_value(event: &Value, field: &str) -> Option<Value> {
        crate::search::post_processing::helpers::resolve_nested_value(event, field)
            .map(|v| v.into_owned())
    }

    /// Convert a JSON value to f64 for numeric comparison
    fn value_to_f64(value: &Value) -> Option<f64> {
        match value {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
            _ => None,
        }
    }

    /// Check if a JSON value equals a string value (ASCII case-insensitive for strings/bools;
    /// any-element match for arrays so `!=` automatically gets negated-existential semantics).
    fn value_equals(json_value: &Value, str_value: &str) -> bool {
        match json_value {
            Value::String(s) => s.eq_ignore_ascii_case(str_value),
            Value::Number(n) => {
                if let Ok(target) = str_value.trim().parse::<f64>() {
                    if target.is_finite() {
                        return n
                            .as_f64()
                            .map(|v| (v - target).abs() < f64::EPSILON)
                            .unwrap_or(false);
                    }
                }
                n.to_string().eq_ignore_ascii_case(str_value)
            }
            Value::Bool(b) => {
                (str_value.eq_ignore_ascii_case("true") && *b)
                    || (str_value.eq_ignore_ascii_case("false") && !*b)
            }
            Value::Null => str_value.eq_ignore_ascii_case("null"),
            Value::Array(items) => items
                .iter()
                .any(|item| Self::value_equals(item, str_value)),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_name_extracts_the_token_before_each_operator() {
        let f = |c: &str| RiskModifier { condition: c.to_string(), score: 10 }.field_name().map(str::to_string);
        assert_eq!(f("auth_result = failure").as_deref(), Some("auth_result"));
        assert_eq!(f("bytes_out > 1000000").as_deref(), Some("bytes_out"));
        assert_eq!(f("count >= 5").as_deref(), Some("count"));
        assert_eq!(f("status != success").as_deref(), Some("status"));
        assert_eq!(f("message contains error").as_deref(), Some("message"));
        // Nested path preserved verbatim (caller decides how to resolve it).
        assert_eq!(f("metadata.count > 5").as_deref(), Some("metadata.count"));
        // No operator → None.
        assert_eq!(f("just_a_field"), None);
    }

    #[test]
    fn regression_p1_6_risk_modifier_flat_dotted_json_strings_arrays_and_ci() {
        // 1. Flat dotted OCSF key (`dst_endpoint.port = 3389`)
        let flat_row = serde_json::json!({
            "dst_endpoint.port": 3389,
            "status": "Failure",
            "unmapped": {
                "authorization_info": "[{\"granted\":true,\"permission\":\"compute.firewalls.delete\",\"code\":403},{\"granted\":false,\"permission\":\"storage.buckets.get\",\"code\":200}]",
                "user_groups": "[\"system:masters\",\"ops\"]"
            }
        });
        let events = vec![flat_row];

        let mk = |cond: &str| RiskModifier {
            condition: cond.to_string(),
            score: 15,
        };
        assert!(mk("dst_endpoint.port = 3389").evaluate(&events));
        assert!(mk("dst_endpoint.port >= 3000").evaluate(&events));
        assert!(mk("dst_endpoint.port contains 338").evaluate(&events));
        // Case-insensitive scalar equality & contains
        assert!(mk("status = failure").evaluate(&events));
        assert!(mk("status contains FAIL").evaluate(&events));
        // JSON-encoded strings & arrays (positive any-element, negative negated-existential)
        assert!(mk("unmapped.user_groups = system:masters").evaluate(&events));
        assert!(!mk("unmapped.user_groups != system:masters").evaluate(&events));
        assert!(mk("unmapped.user_groups != unknown_group").evaluate(&events));
        assert!(mk("authorization_info.granted = TRUE").evaluate(&events));
        assert!(!mk("authorization_info.granted != false").evaluate(&events));
        assert!(mk("authorization_info.permission contains firewalls").evaluate(&events));
        assert!(mk("authorization_info.code > 400").evaluate(&events));
        // Audit D38 preserved: missing field still does NOT satisfy `!=`
        assert!(!mk("nonexistent_field != foo").evaluate(&events));
    }
}
