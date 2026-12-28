// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoSIEM open-core query engine (Layer 0).
//!
//! Houses the pure, database-driver-free query subsystem:
//! - nPL (nano Pipe Language) parser, AST, pretty-printer, complexity/impact
//!   analysis, field/cost validation, and SQL-to-nPL converter (`query`)
//! - ClickHouse SQL generation (`query::clickhouse_sql_gen`)
//! - OCSF / UDM / OTLP / Risk / Signals / Deviations schema profiles (`schema`, `udm`)
//! - SQL string/identifier/timestamp hygiene (`sql_hygiene`)
//! - Pure ClickHouse SQL builders for `dataset=signals`, `dataset=risk`, and IOC visibility
//!   (`detections_source`, `risk_sql`, `ioc_sql`, `table_names`, `scope`, `query_helpers`)
//!
//! `nanosiem-query` sits strictly below `nanosiem-core` (Layer 0) and has ZERO
//! workspace crate dependencies and ZERO `enterprise` feature gates.

pub mod detections_source;
pub mod ioc_sql;
pub mod query;
pub mod query_helpers;
pub mod risk_sql;
pub mod schema;
pub mod scope;
pub mod sql_hygiene;
pub mod table_names;
pub mod udm;

pub use query::{
    collect_derived_fields, parse_query, ClickHouseSqlGenerator, Dataset, GeneratorScope,
    ParseError, PrettyPrint, Query, QueryOptions, SqlGenError, TimeRange,
};
