// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6104 Workstream 2: Native zero-Vector pure-Rust Kafka & Azure Event Hubs
//! wire protocol consumer with durable PostgreSQL checkpoints and leases.
//!
//! - [`sasl`]: Pure-Rust `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` (RFC 5802),
//!   and `OAUTHBEARER` (RFC 7628) authenticators plus cached Azure Entra ID &
//!   IMDS token providers.
//! - [`wire`]: Zero-`unsafe`, bounded Kafka binary protocol client over plain
//!   TCP or TLS (`rustls` + `webpki-roots` + custom CA PEM), RecordBatch v2
//!   (none/gzip, CRC32C, headers) and legacy MessageSet v0/v1.
//! - [`checkpoint`]: Durable `CheckpointStore` (`PgCheckpointStore`,
//!   `MemoryCheckpointStore`) and multi-replica `CloudPullLeaseStore`.
//! - [`consumer`]: `KafkaPullConfig` (for both `kafka` and `azure_event_hubs`
//!   source configurations), Azure `records` fan-out splitter, and
//!   `KafkaPullDriver` with strict at-least-once post-WAL checkpointing.

pub mod checkpoint;
pub mod consumer;
pub mod sasl;
pub mod wire;

pub use checkpoint::{
    CheckpointStore, CloudPullLeaseStore, MemoryCheckpointStore, PgCheckpointStore,
    sanitize_error_message,
};
pub use consumer::{
    AZURE_ENDPOINT_ALLOWLIST_ENV, AZURE_RECORDS_CAP, AutoOffsetReset, BatchSink, BrokerAddr,
    ERR_CLUSTER_AUTHORIZATION_FAILED, ERR_GROUP_AUTHORIZATION_FAILED,
    ERR_SASL_AUTHENTICATION_FAILED, ERR_TOPIC_AUTHORIZATION_FAILED, EVENT_HUBS_SUFFIXES,
    KAFKA_ALLOW_LOOPBACK_ENV, KafkaBatchEvent, KafkaPeekSummary, KafkaPullConfig, KafkaPullDriver,
    KafkaPullError, PollOutcome, SinkError, azure_event_hubs_host_allowed,
    is_kafka_auth_error_code, kafka_broker_circuit_key, kafka_hec_circuit_key,
    kafka_source_circuit_prefix, normalize_azure_namespace_host, peek_kafka_samples,
    split_azure_records_batch, split_azure_records_batch_detailed,
};
pub use sasl::{
    AzureEntraTokenProvider, BearerToken, BearerTokenProvider, ENTRA_AUTHORITY_CHINA,
    ENTRA_AUTHORITY_PUBLIC, ENTRA_AUTHORITY_USGOV, SaslConfig, SaslError, SaslMechanism,
    ScramClient, ScramVariant, StaticBearerTokenProvider, encode_oauthbearer_payload,
    encode_plain_payload, entra_authority_for_namespace, validate_entra_authority_url,
};
pub use wire::{
    BrokerMetadata, BrokerStream, Compression, DecodedBatchBuffer, FetchPartitionRequest,
    FetchPartitionResponse, KafkaBrokerClient, KafkaRecord, MetadataResponse, OFFSET_EARLIEST,
    OFFSET_LATEST, PartitionMetadata, PartitionOffset, RecordInput, TopicMetadata, WireError,
    build_tls_config, crc32c, decode_records_buffer, encode_record_batch_v2,
};
