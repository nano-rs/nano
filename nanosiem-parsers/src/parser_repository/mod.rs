// SPDX-License-Identifier: AGPL-3.0-or-later

//! Parser Repository service (NAN-6171).
//!
//! Core models, repositories, error type, and YAML parser stay in
//! [`nanosiem_core::parser_repository`] and are re-exported here.

mod service;

pub use nanosiem_core::parser_repository::{
    error, models, parse_parser_yaml, repository, yaml_parser, ApplyUpstreamUpdateResult,
    BulkApplyUpstreamResult, BundleImportResult, NewParserRepository, ParserImport,
    ParserImportPreview, ParserImportRequest, ParserImportType, ParserImportsRepository,
    ParserImportsRepositoryError, ParserRepository, ParserRepositoryError,
    ParserRepositoryRepository, ParserRepositoryRepositoryError, ParserSample,
    ParserUpstreamUpdate, ParserYaml, ParserYamlError, RepositoryParser, RepositoryParserFilter,
    RepositoryParsersRepository, RepositoryParsersRepositoryError, SyncResult, SyncStatus,
    UpdateParserRepository, UpstreamParserDiff,
};
pub use service::{
    ParserImportPlan, ParserImportResult, ParserRepositoryService, ParserRepositoryServiceConfig,
};
