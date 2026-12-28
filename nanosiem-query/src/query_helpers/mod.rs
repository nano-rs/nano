// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure query/AST constants and classifiers shared by `nanosiem-query`
//! (SQL codegen, tripwire, SQL-to-nPL) and `nanosiem-core::search`.

pub mod field_utils;
pub mod oom;
pub mod oom_admission;
pub mod settled_reuse;

/// Fields extracted as per-stage dropper attribution in `| funnel`.
///
/// Kept in a single const so SQL generation (`generate_funnel_sql`) and
/// post-processing (`build_funnel_view`) never drift.
pub const FUNNEL_DROPPER_FIELDS: &[&str] = &[
    "process_name",
    "src_host",
    "dest_host",
    "dest_ip",
    "dest_port",
    "user",
    "action",
];

/// ClickHouse/Postgres info-disclosure and sleep function names forbidden in
/// raw SQL validation and observed by the generated-SQL tripwire (NAN-2001, NAN-5163).
pub const DISALLOWED_FUNCTIONS: &[&str] = &[
    // Sleep / DoS
    "SLEEP",
    "SLEEPEACHROW",
    "PG_SLEEP",
    // Info disclosure (server / session / filesystem)
    "CURRENTDATABASE",
    "HOSTNAME",
    "CURRENTUSER",
    "GETSETTING",
    "FQDN",
    "DISPLAYNAME",
    "SERVERUUID",
    "BUILDID",
    "TCPPORT",
    "CURRENTPROFILES",
    "ENABLEDROLES",
    "FILESYSTEMCAPACITY",
    "FILESYSTEMFREE",
    "FILESYSTEMAVAILABLE",
    "GETOSKERNELVERSION",
    "GETMACRO",
    // NAN-5163: ClickHouse aliases / siblings of the identity functions above.
    "USER",
    "CURRENT_USER",
    "SESSION_USER",
    "DATABASE",
    "CURRENT_DATABASE",
    "SCHEMA",
    "CURRENTSCHEMAS",
    "CURRENT_SCHEMAS",
    "VERSION",
    "REVISION",
    "UPTIME",
    "TIMEZONE",
    "SERVERTIMEZONE",
    "CURRENTROLES",
    "DEFAULTROLES",
    "ENABLEDPROFILES",
    "DEFAULTPROFILES",
    "GETSERVERPORT",
    "FULLHOSTNAME",
    "QUERYID",
    "QUERY_ID",
    "INITIALQUERYID",
    "INITIAL_QUERY_ID",
    // Remaining identity / settings / session scalars and their aliases,
    // diffed against `system.functions` on ClickHouse 26.10.
    "CURRENT_SCHEMA",
    "CURRENT_TIMEZONE",
    "AUTHENTICATEDUSER",
    "AUTHUSER",
    "PGGETUSERBYID",
    "PG_GET_USERBYID",
    "GETSETTINGORDEFAULT",
    "GETSERVERSETTING",
    "GETMERGETREESETTING",
    "CURRENT_SETTING",
    "CURRENTQUERYID",
    "CURRENT_QUERY_ID",
    "CONNECTIONID",
    "CONNECTION_ID",
    "INITIALQUERYSTARTTIME",
    "INITIAL_QUERY_START_TIME",
    "GETCLIENTHTTPHEADER",
    "SHARDNUM",
    "SHARDCOUNT",
    "ZOOKEEPERSESSIONUPTIME",
    "FILESYSTEMUNRESERVED",
    // Postgres-oriented file / process functions (harmless on CH, kept for parity)
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_TERMINATE_BACKEND",
    "PG_CANCEL_BACKEND",
];
