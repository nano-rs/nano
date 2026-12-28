// SPDX-License-Identifier: AGPL-3.0-or-later

//! nano's VRL parser compiler, OCSF normalizers, and Vector parser pipeline (NAN-6171).
//!
//! This open-core crate sits directly above `nanosiem-core` (layer 2, sibling to
//! `nanosiem-rules` and `nanosiem-cases`). Schema contracts (`schema::ocsf_validation`),
//! cloud credentials (`credentials`), and core log-source / source-config /
//! parser-repository DTOs and repositories stay in `nanosiem-core` because
//! `nano-connector`, `nanosiem-rules`, `nanosiem-cases`, `nanosiem-search`, and
//! core services read them too; VRL compilation, sandboxed parser execution,
//! Vector config rendering/deployment/publication, and the parser/log-source/
//! source-config/parser-repository services live here.
//!
//! This crate is strictly open-core (`AGPL-3.0-or-later`): it carries no
//! `enterprise` feature and must never depend on `nanosiem-rules`,
//! `nanosiem-cases`, `nanosiem-enterprise`, `nanosiem-api-lib`, `nanosiem-search`,
//! `nanosiem-api`, `nano-spool`, or `nano-mssp`.

pub mod log_sources;
pub mod parser_repository;
pub mod parsers;
pub mod source_configs;

pub use log_sources::{
    DeletedLogSource, LogSourceService, LogSourceServiceError, NanostorePipelineBatchLockGuard,
    NanostorePipelineLockGuard, OcsfGateInput, OcsfGateOutcome, OcsfPrecheck,
};
pub use parser_repository::{
    ParserImportPlan, ParserImportResult, ParserRepositoryService, ParserRepositoryServiceConfig,
};
pub use parsers::{
    CompiledNormalizer, DeploymentAction, DeploymentResult, DeploymentStatus, NewParser, Parser,
    ParserCategory, ParserDeployment, ParserService, ParserServiceError, ParserTestResult,
    PublicationOutcome, SnapshotBundle, UpdateParser, ValidationResult,
    VectorConfigPublicationError, VectorConfigPublisher, VrlIdentityNormalizerCompiler,
    VrlValidationResult,
};
pub use source_configs::{
    CredentialRefresh, CredentialRefreshOutcome, SourceConfigService, SourceConfigServiceError,
};
