// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQL validation for the raw-SQL surface (`POST /api/search/sql`, dashboards SQL
//! panels, reports, meloD advanced mode).
//!
//! **NAN-2001: this is no longer the security boundary.** The table ALLOWLIST,
//! table-function denial (`url()/s3()/remote()/…` = SSRF), `system.*` denial,
//! writes, and audit-row hiding are all enforced by ClickHouse via two dedicated
//! read-only feature identities — `nanosiem_rawsql` / `nanosiem_rawsql_noaudit`
//! (SELECT-only grants = the allowlist, plus a RESTRICTIVE `source_type!='audit'`
//! row policy on the noaudit identity). The app selects the identity by the
//! caller's `audit:view`; ClickHouse enforces the rest against its own semantics.
//!
//! The old approach hand-walked the sqlparser AST (`validate_sql_query` +
//! `inject_audit_filter`). It was **fail-open** (`match { known…; _ => {} }`) and
//! validated against sqlparser's grammar (which diverges from ClickHouse's); an
//! adversarial review bypassed it in **6 consecutive rounds**. That walk and the
//! audit-filter injection are **deleted**.
//!
//! What remains is intentionally small:
//!   1. a friendly single-SELECT parse check (UX; ClickHouse `readonly` grants
//!      deny DML/DDL regardless), and
//!   2. a MANDATORY reject of `system` / `information_schema` / `pg_catalog`
//!      references and a small set of info-disclosure / sleep FUNCTIONS —
//!      ClickHouse grants do NOT close these (some `system` metadata tables, e.g.
//!      `system.settings`, and functions like `currentDatabase()`/`hostName()`
//!      stay readable to a grant-only readonly user; verified live on CH 26.4).
//!
//! Both mandatory scans run on a **string-literal-stripped** copy of the SQL, so
//! they match SQL *syntax*, never log *content* (`WHERE message LIKE '%system%'`
//! and `'%delete%'` hunts are allowed again — the old substring scan blocked them).

use std::ops::ControlFlow;

use crate::search::SearchError;
use sqlparser::ast::{
    Expr, InTarget, ObjectName, ObjectNamePart, Query, Select, SelectFlavor, SetExpr, Statement,
    TableFactor, Visit, Visitor,
};
use sqlparser::dialect::{ClickHouseDialect, Dialect, DuckDbDialect};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, TokenWithSpan, Tokenizer, Whitespace};

/// Hard ceiling on non-whitespace tokens in a raw SQL query before invoking
/// `sqlparser::parser::Parser`. Legitimate hunt discover probes (even with 20
/// extra required fields) and large analyst queries stay well below this bound,
/// while adversarial 16k-operator chains (`SELECT 1+1+...+1`) or 5k `UNION`
/// chains are refused in microseconds before any deep AST is allocated.
const MAX_RAW_SQL_TOKENS: usize = 8_192;

/// Maximum AST expression / query / set-operation nesting depth accepted by the
/// DuckDB validator. Prevents deeply nested left-deep `BinaryOp` or
/// `SetOperation` chains that sit below [`MAX_RAW_SQL_TOKENS`] from causing
/// pathological recursion.
const MAX_AST_DEPTH: usize = 128;

/// Stack segment used around `sqlparser` parsing, `Visitor` traversal, and AST
/// `Drop` (matching `nanosiem-query/src/query/sql_to_npl/convert.rs`). Virtual
/// and lazily committed: ensures recursive `Parser`/`Visitor`/`Drop` frames can
/// never overflow a 2 MiB Tokio worker thread stack.
const SQL_VALIDATION_STACK_SIZE: usize = 16 * 1024 * 1024;

fn with_sql_stack<R>(f: impl FnOnce() -> R) -> R {
    stacker::maybe_grow(SQL_VALIDATION_STACK_SIZE / 2, SQL_VALIDATION_STACK_SIZE, f)
}

/// Info-disclosure / sleep FUNCTIONS that ClickHouse does not deny for a
/// grant-only readonly user (they are not gated by grants nor by
/// `allow_introspection_functions`). Matched only in FUNCTION-CALL form
/// (`NAME(`) on parsed SQL tokens, so identifiers/log content such as
/// `message ILIKE '%hostname%'` are NOT rejected.
///
/// DML/DDL keywords are deliberately NOT here: a real DML/DDL *statement* is
/// already rejected by the single-SELECT parse below, and ClickHouse `readonly`
/// + SELECT-only grants deny them at execution — listing them only caused
/// false-positives on log content (`message LIKE '%delete%'`).
pub(crate) use nanosiem_query::query_helpers::DISALLOWED_FUNCTIONS;

/// Core system/catalog schemas forbidden across both ClickHouse and DuckDB.
const CORE_FORBIDDEN_QUALIFIED_SCHEMAS: &[&str] = &["system", "information_schema", "pg_catalog"];
const CORE_FORBIDDEN_BARE_SCHEMAS: &[&str] = &["information_schema", "pg_catalog"];

/// Additional DuckDB internal/scratch schemas forbidden on `nano/spool`,
/// matching `AgentLane`'s `FORBIDDEN_SCHEMAS`.
const DUCKDB_EXTRA_QUALIFIED_SCHEMAS: &[&str] = &["duckdb_internal", "temp", "memory"];
const DUCKDB_EXTRA_BARE_SCHEMAS: &[&str] = &["duckdb_internal"];

/// Standalone SQL value functions in DuckDB that execute without parentheses
/// when unquoted (e.g. `SELECT current_catalog`).
const DUCKDB_NILADIC_VALUE_FUNCTIONS: &[&str] = &[
    "current_catalog",
    "current_schema",
    "current_role",
    "current_user",
    "session_user",
];

/// DuckDB-specific I/O, dynamic-SQL, scan, catalog, introspection, and sleep
/// function names refused as defense-in-depth before reaching the `nano-spool`
/// AgentLane sandbox (which also enforces an explicit AST function allowlist).
const DUCKDB_DISALLOWED_FUNCTIONS: &[&str] = &[
    "QUERY",
    "QUERY_TABLE",
    "JSON_EXECUTE_SERIALIZED_SQL",
    "JSON_SERIALIZE_SQL",
    "JSON_DESERIALIZE_SQL",
    "JSON_SERIALIZE_PLAN",
    "ICEBERG_SCAN",
    "ICEBERG_METADATA",
    "ICEBERG_SNAPSHOTS",
    "DELTA_SCAN",
    "ST_READ",
    "EXCEL_SCAN",
    "NDJSON_SCAN",
    "JSON_SCAN",
    "PARQUET_SCAN",
    "PARQUET_METADATA",
    "PARQUET_SCHEMA",
    "PARQUET_FILE_METADATA",
    "PARQUET_KV_METADATA",
    "PARQUET_FULL_METADATA",
    "PARQUET_BLOOM_PROBE",
    "CSV_SCAN",
    "WHICH_SECRET",
    "SNIFF_CSV",
    "SNIFF_JSON",
    "FORCE_CHECKPOINT",
    "CHECKPOINT",
    "GET_BLOCK_SIZE",
    "INET_CLIENT_ADDR",
    "INET_CLIENT_PORT",
    "INET_SERVER_ADDR",
    "INET_SERVER_PORT",
    "GLOB",
    "GETENV",
    "GETVARIABLE",
    "SLEEP_MS",
    "OCSF_STREAM_ARROW",
    "WRITE_LOG",
    "OBJ_DESCRIPTION",
    "SHOBJ_DESCRIPTION",
    "COL_DESCRIPTION",
    "CURRENT_QUERY",
    "CURRENT_CATALOG",
    "CURRENT_ROLE",
    "CURRENT_CONNECTION_ID",
    "CURRENT_TRANSACTION_ID",
    "TXID_CURRENT",
    "FORMAT_TYPE",
    "PARSE_DUCKDB_LOG_MESSAGE",
    "FROM_JSON",
    "JSON_TRANSFORM",
    "MAKE_TYPE",
    "SETSEED",
    "NEXTVAL",
    "CURRVAL",
    "SETVAL",
];

const DUCKDB_DISALLOWED_FUNCTION_PREFIXES: &[&str] = &[
    "DUCKDB_",
    "PRAGMA_",
    "READ_",
    "SQLITE_",
    "POSTGRES_",
    "MYSQL_",
    "ATTACH_",
];

/// Shared raw-SQL validation parameterized by SQL dialect (`ClickHouseDialect`
/// vs `DuckDbDialect`).
///
/// Rejects embedded NUL bytes, tokenizes with `dialect` (so string, identifier,
/// and comment boundaries match the target execution engine), rejects SQL
/// comments and excessive token counts, then runs `Parser::parse_sql` plus the
/// caller-supplied AST validator AND AST `Drop` inside [`with_sql_stack`] so
/// recursive parser/visitor/drop frames can never overflow a 2 MiB worker stack.
fn validate_sql_query_with_dialect<D: Dialect, T, F>(
    sql: &str,
    dialect: &D,
    validate_tokens: T,
    validate_query_ast: F,
) -> Result<Vec<TokenWithSpan>, SearchError>
where
    T: FnOnce(&[&TokenWithSpan]) -> Result<(), SearchError>,
    F: FnOnce(&Query) -> Result<(), SearchError>,
{
    if sql.contains('\0') {
        return Err(SearchError::SqlValidationError(
            "NUL bytes are not allowed in SQL queries".to_string(),
        ));
    }

    // NAN-2007 (F3,F11,F18,F19,F23): tokenize with the SAME lexer the parser
    // (and target SQL engine) uses, so the MANDATORY scans below cannot desync
    // from what actually executes.
    let tokens = Tokenizer::new(dialect, sql)
        .tokenize_with_location()
        .map_err(|e| SearchError::SqlValidationError(format!("SQL parse error: {}", e)))?;

    // Reject comments — a `--` / `/* */` can split or hide references. Detected
    // from TOKENS, so a `--` inside a string literal or quoted identifier is
    // not misread as a comment.
    if tokens.iter().any(|tw| is_comment_token(&tw.token)) {
        return Err(SearchError::SqlValidationError(
            "SQL comments are not allowed".to_string(),
        ));
    }

    let non_ws = non_whitespace_tokens(&tokens);
    if non_ws.len() > MAX_RAW_SQL_TOKENS {
        return Err(SearchError::SqlValidationError(format!(
            "SQL query exceeds maximum complexity ({} tokens; max {MAX_RAW_SQL_TOKENS})",
            non_ws.len()
        )));
    }

    validate_tokens(&non_ws)?;

    // Friendly UX + DuckDB AST checks: parse as exactly one SELECT, run
    // `validate_query_ast`, and drop the AST all inside `with_sql_stack` so
    // left-deep `BinaryOp`/`SetOperation` trees cannot overflow a 2 MiB stack.
    with_sql_stack(|| {
        let mut statements = Parser::parse_sql(dialect, sql)
            .map_err(|e| SearchError::SqlValidationError(format!("SQL parse error: {}", e)))?;
        if statements.len() != 1 {
            return Err(SearchError::SqlValidationError(
                "Only a single SELECT statement is allowed".to_string(),
            ));
        }
        let query = match statements.pop() {
            Some(Statement::Query(q)) => q,
            _ => {
                return Err(SearchError::SqlValidationError(
                    "Only SELECT statements are allowed".to_string(),
                ));
            }
        };
        validate_query_ast(&query)?;
        drop(query);
        Ok(())
    })?;

    Ok(tokens)
}

/// Validate that raw ClickHouse SQL is a single SELECT and does not reference
/// forbidden schemas or call info-disclosure functions. See the module docs —
/// this is defense-in-depth + UX, NOT the security boundary (ClickHouse is).
pub fn validate_sql_query(sql: &str) -> Result<(), SearchError> {
    let tokens =
        validate_sql_query_with_dialect(sql, &ClickHouseDialect {}, |_| Ok(()), |_| Ok(()))?;
    let non_ws = non_whitespace_tokens(&tokens);
    reject_forbidden_schemas(&non_ws, &[], &[])?;
    reject_disallowed_functions_tokens(&non_ws, &[])?;
    Ok(())
}

/// Validate that raw `nano/spool` DuckDB SQL is a single read-only SELECT under
/// [`DuckDbDialect`] (supporting DuckDB syntax such as aggregate
/// `FILTER (WHERE ...)` and `LIST(DISTINCT ... ORDER BY ...)`, and standard-SQL
/// `''` string quoting without ClickHouse `\'` backslash escapes) and does not
/// use writable CTEs, `SELECT ... INTO`, `FROM`-first queries, file/URL/qualified
/// replacement scans, forbidden schemas, lexer-desync literal forms, niladic
/// session functions, or DuckDB file-I/O / dynamic-SQL / catalog /
/// info-disclosure functions.
///
/// Consistent with (and defense-in-depth ahead of) the `nano-spool` AgentLane
/// DuckDB AST sandbox (`nanosiem-search/src/nano_ocsf/agentlane.rs`).
pub fn validate_duckdb_sql_query(sql: &str) -> Result<(), SearchError> {
    let tokens = validate_sql_query_with_dialect(
        sql,
        &DuckDbDialect {},
        |non_ws| reject_duckdb_nonstandard_literals(sql, non_ws),
        validate_duckdb_query_ast,
    )?;
    let non_ws = non_whitespace_tokens(&tokens);
    reject_forbidden_schemas(
        &non_ws,
        DUCKDB_EXTRA_QUALIFIED_SCHEMAS,
        DUCKDB_EXTRA_BARE_SCHEMAS,
    )?;
    // DuckDB's `timezone('UTC', ts)` is a standard scalar conversion function
    // (explicitly allowed in `nano-spool/src/query/sql_functions.rs`), unlike
    // ClickHouse's 0-arg `timezone()` info-disclosure scalar.
    reject_disallowed_functions_tokens(&non_ws, &["TIMEZONE"])?;
    reject_duckdb_disallowed_functions_tokens(&non_ws)?;
    Ok(())
}

/// True for the tokenizer's comment whitespace kinds (`--` line, `/* */` block).
fn is_comment_token(token: &Token) -> bool {
    matches!(
        token,
        Token::Whitespace(Whitespace::SingleLineComment { .. } | Whitespace::MultiLineComment(_))
    )
}

fn non_whitespace_tokens(tokens: &[TokenWithSpan]) -> Vec<&TokenWithSpan> {
    tokens
        .iter()
        .filter(|tw| !matches!(tw.token, Token::Whitespace(_) | Token::EOF))
        .collect()
}

/// Return the character in `sql` at 1-based `(line, column)` from a
/// `sqlparser::tokenizer::Location`.
fn source_char_at(sql: &str, line: u64, column: u64) -> Option<char> {
    let line_idx = usize::try_from(line.checked_sub(1)?).ok()?;
    let col_idx = usize::try_from(column.checked_sub(1)?).ok()?;
    sql.split('\n').nth(line_idx)?.chars().nth(col_idx)
}

/// MANDATORY (NAN-2001, NAN-6470): token-native check rejecting references to
/// forbidden schemas (`system.`, `information_schema`, `pg_catalog`, plus
/// `duckdb_internal`, `temp.`, `memory.` on DuckDB).
///
/// Operating directly on tokens prevents quoted dotted column identifiers such
/// as `"device.memory.total"`, `"unmapped.temp.path"`, `"unmapped.system.version"`,
/// `"system.memory.utilization"`, or `"src_endpoint.autonomous_system.number"`
/// (each a single [`Token::Word`]) from being false-rejected, while still
/// catching unquoted, quoted, and whitespace-separated schema qualifiers
/// (`system.tables`, `"system"."tables"`, `` `system`.`tables` ``,
/// `system . settings`, `x."system".tables`, `"memory" . "main"."ocsf_events"`,
/// `temp.secret`).
fn reject_forbidden_schemas(
    non_ws: &[&TokenWithSpan],
    extra_qualified: &[&str],
    extra_bare: &[&str],
) -> Result<(), SearchError> {
    for (i, tw) in non_ws.iter().enumerate() {
        let Token::Word(w) = &tw.token else {
            continue;
        };
        let lower = w.value.to_ascii_lowercase();
        if CORE_FORBIDDEN_BARE_SCHEMAS.contains(&lower.as_str())
            || extra_bare.contains(&lower.as_str())
        {
            return Err(SearchError::SqlValidationError(format!(
                "Access to '{}' schema objects is not allowed",
                lower
            )));
        }
        if matches!(non_ws.get(i + 1).map(|t| &t.token), Some(Token::Period))
            && (CORE_FORBIDDEN_QUALIFIED_SCHEMAS.contains(&lower.as_str())
                || extra_qualified.contains(&lower.as_str()))
        {
            return Err(SearchError::SqlValidationError(format!(
                "Access to '{}' schema objects is not allowed",
                lower
            )));
        }
    }
    Ok(())
}

/// Reject Unicode-escaped (`U&"..."` / `U&'...'` / `UESCAPE`), prefixed
/// (`E'...'`, `B'...'`, `X'...'`, `N'...'`, `U'...'`), and dollar-quoted /
/// dollar-placeholder literals under `DuckDbDialect`, staying aligned with
/// `nano-spool` AgentLane (`tokenize_sql_strict`) and preventing lexer desyncs
/// (such as `sqlparser 0.64` lexing `U&"\0064uckdb_settings"()` as `U & "..."`
/// or `X'...'` with backslash escaping).
///
/// Standard C-style hex integer literals (`0x10`) are allowed because
/// `sqlparser` emits `Token::HexStringLiteral` for both `0x10` and `X'10'`;
/// checking the source character at the token's start span distinguishes them.
fn reject_duckdb_nonstandard_literals(
    sql: &str,
    non_ws: &[&TokenWithSpan],
) -> Result<(), SearchError> {
    for (i, tw) in non_ws.iter().enumerate() {
        match &tw.token {
            Token::DollarQuotedString(_) => {
                return Err(SearchError::SqlValidationError(
                    "Dollar-quoted strings ($tag$...$tag$) are not allowed in DuckDB SQL"
                        .to_string(),
                ));
            }
            Token::Placeholder(s) if s.starts_with('$') => {
                return Err(SearchError::SqlValidationError(
                    "Dollar placeholders ($...) are not allowed in DuckDB SQL".to_string(),
                ));
            }
            Token::Char('$') => {
                return Err(SearchError::SqlValidationError(
                    "Dollar tokens ($) are not allowed in DuckDB SQL".to_string(),
                ));
            }
            // Reject `#` and comment-splitting operator sequences (`#--`, `|/*`,
            // `||/*`, `?--`, `//*`), matching `AgentLane::tokenize_sql_strict`.
            // PostgreSQL/DuckDB's lexer splits before `--` / `/*`, whereas
            // `sqlparser` eagerly consumes `#-`, `|/`, `||/`, `?-`, or `//` and
            // can desync string/comment boundaries across lines.
            Token::Sharp
            | Token::DoubleSharp
            | Token::HashMinus
            | Token::HashArrow
            | Token::HashLongArrow
            | Token::QuestionMarkSharp
            | Token::Char('#') => {
                return Err(SearchError::SqlValidationError(
                    "Hash (#) operators are not allowed in DuckDB SQL".to_string(),
                ));
            }
            Token::PGSquareRoot
            | Token::PGCubeRoot
            | Token::QuestionMarkDash
            | Token::QuestionMarkDashVerticalBar => {
                return Err(SearchError::SqlValidationError(
                    "Operator sequence is not allowed in DuckDB SQL".to_string(),
                ));
            }
            Token::DuckIntDiv
                if matches!(non_ws.get(i + 1).map(|t| &t.token), Some(Token::Mul)) =>
            {
                return Err(SearchError::SqlValidationError(
                    "Ambiguous comment-like operator sequence (//*) is not allowed in DuckDB SQL"
                        .to_string(),
                ));
            }
            Token::HexStringLiteral(_) => {
                // `sqlparser 0.64` emits `HexStringLiteral` for both `0x10` (benign hex
                // integer) and `X'10'` (prefixed hex string literal with backslash escape).
                if source_char_at(sql, tw.span.start.line, tw.span.start.column) != Some('0') {
                    return Err(SearchError::SqlValidationError(
                        "Prefixed hex string literals (X'...') are not allowed in DuckDB SQL; use standard single quotes ('...')"
                            .to_string(),
                    ));
                }
            }
            // Defense-in-depth across sqlparser versions if `DuckDbDialect` enables
            // additional non-standard literal token kinds in the future.
            Token::EscapedStringLiteral(_)
            | Token::NationalStringLiteral(_)
            | Token::UnicodeStringLiteral(_)
            | Token::SingleQuotedByteStringLiteral(_)
            | Token::TripleSingleQuotedString(_)
            | Token::QuoteDelimitedStringLiteral(_)
            | Token::NationalQuoteDelimitedStringLiteral(_)
            | Token::SingleQuotedRawStringLiteral(_)
            | Token::TripleSingleQuotedRawStringLiteral(_) => {
                return Err(SearchError::SqlValidationError(
                    "Non-standard string literal syntax is not allowed in DuckDB SQL; use standard single quotes ('...')"
                        .to_string(),
                ));
            }
            Token::Word(w) if w.quote_style.is_none() => {
                if w.value.eq_ignore_ascii_case("UESCAPE") {
                    return Err(SearchError::SqlValidationError(
                        "UESCAPE is not allowed in DuckDB SQL".to_string(),
                    ));
                }
                let followed_by_quoted_literal_or_ident = matches!(
                    non_ws.get(i + 2).map(|t| &t.token),
                    Some(Token::SingleQuotedString(_))
                ) || matches!(
                    non_ws.get(i + 2).map(|t| &t.token),
                    Some(Token::Word(next_w)) if next_w.quote_style.is_some()
                );
                if w.value.eq_ignore_ascii_case("U")
                    && matches!(non_ws.get(i + 1).map(|t| &t.token), Some(Token::Ampersand))
                    && followed_by_quoted_literal_or_ident
                {
                    return Err(SearchError::SqlValidationError(
                        "Unicode-escaped literals/identifiers (U&'...' / U&\"...\") are not allowed in DuckDB SQL"
                            .to_string(),
                    ));
                }
                if matches!(
                    w.value.to_ascii_uppercase().as_str(),
                    "E" | "B" | "X" | "N" | "U"
                ) && matches!(
                    non_ws.get(i + 1).map(|t| &t.token),
                    Some(Token::SingleQuotedString(_))
                ) {
                    return Err(SearchError::SqlValidationError(format!(
                        "Prefixed string literal ({}'...') is not allowed in DuckDB SQL; use standard single quotes ('...')",
                        w.value
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Iteratively validate `SetExpr` shape (forbidding writable CTEs / DML and
/// `TABLE` statements) and enforce a strict `SetOperation` depth ceiling
/// without using Rust call-stack recursion.
fn check_set_expr_shape_and_depth(root: &SetExpr, base_depth: usize) -> Result<(), SearchError> {
    let mut stack: Vec<(&SetExpr, usize)> = vec![(root, base_depth)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            return Err(SearchError::SqlValidationError(format!(
                "SQL set-operation nesting exceeds maximum allowed depth ({MAX_AST_DEPTH})"
            )));
        }
        match node {
            SetExpr::SetOperation { left, right, .. } => {
                stack.push((right, depth + 1));
                stack.push((left, depth + 1));
            }
            SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
                return Err(SearchError::SqlValidationError(
                    "Only read-only SELECT statements are allowed (writable CTEs/DML are forbidden)"
                        .to_string(),
                ));
            }
            SetExpr::Table(_) => {
                return Err(SearchError::SqlValidationError(
                    "TABLE statements are not allowed; use SELECT ... FROM <table>".to_string(),
                ));
            }
            SetExpr::Select(_) | SetExpr::Query(_) | SetExpr::Values(_) => {}
        }
    }
    Ok(())
}

/// Fail-closed [`sqlparser::ast::Visitor`] for DuckDB raw SQL queries.
///
/// Uses `type Break = ()` and stores the error on the visitor struct so each
/// recursive frame stays minimal. Because `sqlparser`'s derived `Visit` covers
/// every AST node (`IS FALSE`, `CompoundFieldAccess.access_chain`, `DISTINCT ON`,
/// `* REPLACE (...)`, `WINDOW`, `LIMIT`/`OFFSET`/`FETCH`, `INTERVAL`,
/// `TABLESAMPLE`, `PIVOT`/`UNPIVOT`, `InTarget::Table`, etc.), subqueries and
/// relations cannot hide in unhandled AST clauses.
#[derive(Default)]
struct DuckDbAstVisitor {
    depth: usize,
    error: Option<SearchError>,
}

impl DuckDbAstVisitor {
    fn fail(&mut self, msg: impl Into<String>) -> ControlFlow<()> {
        self.error = Some(SearchError::SqlValidationError(msg.into()));
        ControlFlow::Break(())
    }

    fn validate_relation_name(&mut self, relation: &ObjectName) -> ControlFlow<()> {
        // Align with `AgentLane::check_base_table`: `nano/spool` exposes bare
        // unqualified OCSF views (`ocsf_events`, `ocsf_detection_finding`, etc.).
        // Reject qualified names (`data.parquet`, `schema.table`), single-quoted
        // strings (`'/etc/passwd'`), and path/URL/glob characters in quoted
        // identifiers (`"/tmp/a.parquet"`, `` `/tmp/a.parquet` ``, `"https://..."`).
        if relation.0.is_empty() || relation.0.len() > 1 {
            return self.fail(
                "Qualified table references and file/URL scans are not allowed in DuckDB SQL; query OCSF views by bare name",
            );
        }
        match &relation.0[0] {
            ObjectNamePart::Identifier(ident) => {
                if ident.quote_style == Some('\'')
                    || ident.value.contains(['/', '\\', '.', ':', '*'])
                {
                    return self.fail(
                        "File, URL, and replacement scans in FROM/JOIN are not allowed in DuckDB SQL",
                    );
                }
                let upper = ident.value.to_ascii_uppercase();
                if is_duckdb_disallowed_function_name(&upper) {
                    return self.fail(format!(
                        "Access to internal catalog/system relation '{}' is not allowed in DuckDB SQL",
                        ident.value
                    ));
                }
            }
            ObjectNamePart::Function(_) => {
                return self.fail("Dynamic relation expressions are not allowed in DuckDB SQL");
            }
        }
        ControlFlow::Continue(())
    }
}

impl Visitor for DuckDbAstVisitor {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        if !matches!(statement, Statement::Query(_)) {
            return self.fail("Only read-only SELECT statements are allowed");
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        if self.depth > MAX_AST_DEPTH {
            return self.fail(format!(
                "SQL query nesting exceeds maximum allowed depth ({MAX_AST_DEPTH})"
            ));
        }
        if let Err(err) = check_set_expr_shape_and_depth(&query.body, self.depth) {
            self.error = Some(err);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth = self.depth.saturating_sub(1);
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        if select.into.is_some() {
            return self.fail("SELECT ... INTO is not allowed");
        }
        if matches!(
            select.flavor,
            SelectFlavor::FromFirst | SelectFlavor::FromFirstNoSelect
        ) {
            return self.fail("FROM-first queries are not allowed; start with SELECT or WITH");
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        self.validate_relation_name(relation)
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        // Fail-closed allowlist aligned with `AgentLane`: `FROM`/`JOIN` only
        // permits bare OCSF views/CTEs, derived subqueries, nested joins, and
        // `PIVOT`/`UNPIVOT`. All table-valued functions (`Table { args: Some }`
        // such as `enable_profiling(...)`, `Function`, `TableFunction` i.e.
        // `TABLE(...)`, `UNNEST`, `JsonTable`, `OpenJsonTable`, `XmlTable`,
        // `UnpivotExpr`, `MatchRecognize`, `SemanticView`, etc.) are rejected.
        match table_factor {
            TableFactor::Table {
                args: None,
                version: None,
                with_hints,
                with_ordinality: false,
                partitions,
                json_path: None,
                ..
            } if with_hints.is_empty() && partitions.is_empty() => ControlFlow::Continue(()),
            TableFactor::Table { args: Some(_), .. } => {
                self.fail("Table-valued functions in FROM/JOIN are not allowed in DuckDB SQL")
            }
            TableFactor::Table { .. } => self.fail(
                "Table time-travel, hints, partitions, ordinality, and json_path modifiers are not allowed in DuckDB SQL",
            ),
            TableFactor::Derived { .. }
            | TableFactor::NestedJoin { .. }
            | TableFactor::Pivot { .. }
            | TableFactor::Unpivot { .. } => ControlFlow::Continue(()),
            _ => self.fail(
                "Table-valued functions and non-standard table factors in FROM/JOIN are not allowed in DuckDB SQL",
            ),
        }
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        self.depth += 1;
        if self.depth > MAX_AST_DEPTH {
            return self.fail(format!(
                "SQL expression nesting exceeds maximum allowed depth ({MAX_AST_DEPTH})"
            ));
        }
        if let Expr::In {
            target: InTarget::Table { args: Some(_), .. },
            ..
        } = expr
        {
            return self.fail("Table-valued functions in IN clauses are not allowed in DuckDB SQL");
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, _expr: &Expr) -> ControlFlow<Self::Break> {
        self.depth = self.depth.saturating_sub(1);
        ControlFlow::Continue(())
    }
}

/// Validate a parsed DuckDB [`Query`] AST using [`DuckDbAstVisitor`].
fn validate_duckdb_query_ast(query: &Query) -> Result<(), SearchError> {
    let mut visitor = DuckDbAstVisitor::default();
    let _ = query.visit(&mut visitor);
    match visitor.error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn is_duckdb_disallowed_function_name(upper: &str) -> bool {
    DUCKDB_DISALLOWED_FUNCTIONS.contains(&upper)
        || DUCKDB_DISALLOWED_FUNCTION_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
        || (upper.starts_with("PG_") && upper.len() > 3)
        || (upper.starts_with("HAS_") && upper.ends_with("_PRIVILEGE"))
}

/// Reject DuckDB niladic session/catalog value functions (`current_catalog`,
/// `current_schema`, `current_role`, `current_user`, `session_user`) and
/// DuckDB-specific file-I/O, dynamic-SQL, scan, catalog, introspection, and
/// sleep function calls in function-call form (`NAME(`).
///
/// Note: `GLOB` is refused unconditionally because `sqlparser 0.64`'s
/// `DuckDbDialect` does not support infix `GLOB` and `nano-spool` `AgentLane`
/// also refuses `glob()` (analysts use `LIKE` / `ILIKE` / `regexp_matches`).
fn reject_duckdb_disallowed_functions_tokens(non_ws: &[&TokenWithSpan]) -> Result<(), SearchError> {
    for (i, tw) in non_ws.iter().enumerate() {
        let Token::Word(w) = &tw.token else {
            continue;
        };

        // Standalone niladic SQL value functions: DuckDB resolves unquoted
        // (`current_catalog`), quoted (`"current_catalog"`, `` `current_user` ``),
        // and `alias.`-qualified (`alias.current_user`, `"alias"."current_user"`)
        // forms as the niladic function when no matching column exists.
        // Exempt only `<other_ident>.<name>` (e.g. `actor.current_user`) where
        // the qualifier before `.` is NOT `alias`; quoted dotted OCSF columns
        // like `"actor.current_user"` are a single Word token and never match.
        let qualified_by_non_alias = i >= 2
            && matches!(non_ws[i - 1].token, Token::Period)
            && matches!(
                &non_ws[i - 2].token,
                Token::Word(prev) if !prev.value.eq_ignore_ascii_case("alias")
            );
        if !qualified_by_non_alias {
            let lower = w.value.to_ascii_lowercase();
            if DUCKDB_NILADIC_VALUE_FUNCTIONS.contains(&lower.as_str()) {
                return Err(SearchError::SqlValidationError(format!(
                    "Disallowed function: {}",
                    w.value
                )));
            }
        }

        // Function-call form (`NAME(`).
        if !matches!(non_ws.get(i + 1).map(|t| &t.token), Some(Token::LParen)) {
            continue;
        }
        let upper = w.value.to_ascii_uppercase();
        if is_duckdb_disallowed_function_name(&upper) {
            return Err(SearchError::SqlValidationError(format!(
                "Disallowed function: {}()",
                upper
            )));
        }
    }
    Ok(())
}

/// MANDATORY (NAN-2001): token-native check rejecting info-disclosure / sleep
/// function CALLS (`Token::Word` followed by `Token::LParen`). String literals
/// are never `Token::Word`, so log content such as `message ILIKE '%hostname%'`
/// is never rejected, while unquoted, quoted, and method-call invocations
/// (`hostName()`, `` `hostName`() ``, `"hostName"()`, `x.hostName()`) are caught.
fn reject_disallowed_functions_tokens(
    non_ws: &[&TokenWithSpan],
    exempt: &[&str],
) -> Result<(), SearchError> {
    for (i, tw) in non_ws.iter().enumerate() {
        let Token::Word(w) = &tw.token else {
            continue;
        };
        if !matches!(non_ws.get(i + 1).map(|t| &t.token), Some(Token::LParen)) {
            continue;
        }
        let upper = w.value.to_ascii_uppercase();
        if exempt.contains(&upper.as_str()) {
            continue;
        }
        if DISALLOWED_FUNCTIONS.contains(&upper.as_str()) {
            return Err(SearchError::SqlValidationError(format!(
                "Disallowed function: {}()",
                upper
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "validation_alias_tests.rs"]
mod alias_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // Allowed: any single SELECT that doesn't touch a forbidden schema/function.
    // NAN-2001: the table allowlist is enforced by ClickHouse grants now, so the
    // validator no longer rejects non-allowlisted table names.
    // =========================================================================

    #[test]
    fn allows_plain_selects_including_previously_unknown_tables() {
        assert!(validate_sql_query("SELECT * FROM logs").is_ok());
        assert!(validate_sql_query("SELECT * FROM signals").is_ok());
        assert!(validate_sql_query("SELECT * FROM ocsf_logs").is_ok());
        // Formerly rejected by the in-app allowlist; ClickHouse grants deny these.
        assert!(validate_sql_query("SELECT * FROM some_random_table").is_ok());
        assert!(validate_sql_query("SELECT * FROM users").is_ok());
    }

    #[test]
    fn allows_complex_shapes() {
        assert!(validate_sql_query(
            "SELECT src_ip, count() AS c FROM logs GROUP BY src_ip HAVING count() > 10 ORDER BY c DESC LIMIT 100"
        )
        .is_ok());
        assert!(validate_sql_query(
            "SELECT * FROM logs WHERE src_ip IN (SELECT src_ip FROM signals)"
        )
        .is_ok());
        assert!(validate_sql_query(
            "SELECT message FROM logs UNION ALL SELECT message FROM signals"
        )
        .is_ok());
        assert!(
            validate_sql_query("WITH base AS (SELECT * FROM logs) SELECT * FROM base").is_ok()
        );
        assert!(validate_sql_query(
            "SELECT * FROM logs PREWHERE timestamp > '2026-01-01' LIMIT 1"
        )
        .is_ok());
    }

    #[test]
    fn allows_log_content_that_looks_like_keywords() {
        // Regression guard: the old substring keyword scan false-rejected these.
        // Analysts must be able to hunt for these words in message/command content.
        assert!(validate_sql_query("SELECT * FROM logs WHERE message ILIKE '%delete%'").is_ok());
        assert!(validate_sql_query("SELECT * FROM logs WHERE message ILIKE '%hostname%'").is_ok());
        assert!(
            validate_sql_query("SELECT * FROM logs WHERE lower(message) LIKE '%grant access%'")
                .is_ok()
        );
        assert!(
            validate_sql_query("SELECT * FROM logs WHERE command_line = 'sleep 5; drop table'")
                .is_ok()
        );
    }

    // =========================================================================
    // MANDATORY: system / information_schema / pg_catalog rejected EVERYWHERE.
    // The literal-stripped text scan catches them regardless of AST position —
    // exactly the fail-open weakness that sank the old walk.
    // =========================================================================

    #[test]
    fn rejects_system_schema_in_every_position() {
        assert!(validate_sql_query("SELECT * FROM system.tables").is_err());
        assert!(validate_sql_query("SELECT * FROM system.settings").is_err());
        assert!(validate_sql_query("SELECT * FROM system.numbers LIMIT 1").is_err());
        assert!(validate_sql_query(
            "SELECT * FROM logs JOIN system.query_log ON logs.id = system.query_log.id"
        )
        .is_err());
        assert!(validate_sql_query(
            "SELECT * FROM logs WHERE id IN (SELECT query_id FROM system.processes)"
        )
        .is_err());
        assert!(validate_sql_query(
            "SELECT (SELECT count() FROM system.tables) AS x FROM logs"
        )
        .is_err());
        assert!(
            validate_sql_query("SELECT id FROM logs UNION SELECT id FROM system.tables").is_err()
        );
        assert!(validate_sql_query(
            "WITH evil AS (SELECT * FROM system.settings) SELECT * FROM evil"
        )
        .is_err());
        assert!(validate_sql_query(r#"SELECT name FROM "system"."tables""#).is_err());
        assert!(validate_sql_query("SELECT * FROM information_schema.tables").is_err());
        assert!(validate_sql_query("SELECT * FROM pg_catalog.pg_tables").is_err());
    }

    #[test]
    fn does_not_flag_system_in_string_literal_or_identifier_substring() {
        // 'system.tables' inside a string literal is content, not a schema ref.
        assert!(validate_sql_query("SELECT * FROM logs WHERE message = 'system.tables'").is_ok());
        // An identifier that merely contains 'system' (no `.`) is fine.
        assert!(validate_sql_query("SELECT systemd_unit FROM logs").is_ok());
    }

    // =========================================================================
    // MANDATORY: info-disclosure / sleep functions rejected (CH doesn't gate them).
    // =========================================================================

    #[test]
    fn rejects_info_disclosure_and_sleep_functions() {
        assert!(validate_sql_query("SELECT currentDatabase()").is_err());
        assert!(validate_sql_query("SELECT hostName()").is_err());
        assert!(validate_sql_query("SELECT currentUser()").is_err());
        assert!(validate_sql_query("SELECT getSetting('max_threads')").is_err());
        assert!(validate_sql_query("SELECT FQDN()").is_err());
        assert!(validate_sql_query("SELECT serverUUID()").is_err());
        assert!(validate_sql_query("SELECT sleep(2)").is_err());
        assert!(validate_sql_query("SELECT sleepEachRow(1)").is_err());
        // whitespace before the paren is still a call
        assert!(validate_sql_query("SELECT hostName ()").is_err());
    }

    // =========================================================================
    // Friendly UX + soundness: non-SELECT / multi-statement / comments.
    // =========================================================================

    #[test]
    fn rejects_non_select_multi_statement_and_comments() {
        assert!(validate_sql_query("INSERT INTO logs VALUES (1)").is_err());
        assert!(validate_sql_query("UPDATE logs SET status = 1").is_err());
        assert!(validate_sql_query("DELETE FROM logs").is_err());
        assert!(validate_sql_query("DROP TABLE logs").is_err());
        assert!(validate_sql_query("SELECT * FROM logs; DROP TABLE logs").is_err());
        assert!(validate_sql_query("SELECT * FROM logs -- bypass").is_err());
        assert!(validate_sql_query("SELECT * FROM logs /* bypass */").is_err());
    }

    // =========================================================================
    // NAN-2007: parser-differential bypasses of the mandatory scans.
    // The old hand-rolled literal stripper desynced from ClickHouse/sqlparser on
    // backslash escapes (`\'`) and backtick/double-quote identifiers, hiding a
    // `system.*` reference or a disallowed function from the scans.
    // =========================================================================

    #[test]
    fn rejects_backslash_escape_desync_hiding_system_schema() {
        // F3/F19: a `\'` closes the string for ClickHouse/sqlparser but the old
        // stripper stayed "in string" and swallowed `... FROM system.tables`.
        assert!(validate_sql_query(
            r#"SELECT message FROM logs WHERE message='\'' UNION ALL SELECT name FROM system.tables"#
        )
        .is_err());
        assert!(
            validate_sql_query(r#"SELECT '\'' AS x, name, engine FROM system.tables"#).is_err()
        );
    }

    #[test]
    fn rejects_backslash_escape_desync_hiding_disallowed_function() {
        // F18: same desync used to hide an info-disclosure function call.
        assert!(validate_sql_query(r#"SELECT 'a\'', hostName() FROM logs"#).is_err());
        assert!(validate_sql_query(r#"SELECT 'x\'' AS a, sleep(3) FROM logs"#).is_err());
    }

    #[test]
    fn rejects_backtick_identifier_desync() {
        // F11: a `'` inside a backtick identifier used to flip the stripper into
        // "in string" and swallow the trailing `hostName()` / `system.*` ref.
        assert!(validate_sql_query("SELECT 1 AS `a'`, hostName() FROM logs").is_err());
        assert!(validate_sql_query("SELECT * FROM `system`.`tables`").is_err());
        assert!(validate_sql_query(
            r#"SELECT "col'x", getSetting('max_threads') FROM logs"#
        )
        .is_err());
    }

    #[test]
    fn allows_benign_backslash_and_backtick_content() {
        // No over-rejection: escaped backslashes in string content, a schema name
        // that only appears inside a string literal, and legit backtick idents.
        assert!(validate_sql_query(r#"SELECT * FROM logs WHERE message = 'a\\b'"#).is_ok());
        assert!(
            validate_sql_query(r#"SELECT * FROM logs WHERE message ILIKE '%system.tables%'"#)
                .is_ok()
        );
        assert!(
            validate_sql_query("SELECT `src_ip`, count() AS c FROM logs GROUP BY `src_ip`").is_ok()
        );
        // OCSF promoted columns containing `autonomous_system.` must not false-trip `system.`.
        assert!(
            validate_sql_query(
                "SELECT `src_endpoint.autonomous_system.number`, `dst_endpoint.autonomous_system.name` FROM ocsf_logs LIMIT 10"
            )
            .is_ok()
        );
    }

    // =========================================================================
    // NAN-6470: DuckDB dialect validation (`validate_duckdb_sql_query`) for
    // `nano/spool` raw SQL (hunt discover probes, dashboards, meloD advanced).
    // =========================================================================

    #[test]
    fn duckdb_allows_filter_list_derived_join_and_ocsf_dotted_columns() {
        let probe = r#"SELECT w.source_type AS source_type, w.events AS events, w.first_seen AS first_seen, w.last_seen AS last_seen, w.recent_events AS recent_events, w.class_uids AS class_uids, COALESCE(p."pop_user", 0) AS "pop_user", COALESCE(p."req_process.cmd_line", 0) AS "req_process.cmd_line" FROM (SELECT LOWER(source_type) AS source_type, COUNT(*) AS events, CAST(MIN(timestamp) AS VARCHAR) AS first_seen, CAST(MAX(timestamp) AS VARCHAR) AS last_seen, COUNT(*) FILTER (WHERE timestamp >= '2026-12-31T13:00:00.000Z') AS recent_events, LIST(DISTINCT class_uid ORDER BY class_uid) FILTER (WHERE class_uid IS NOT NULL AND class_uid > 0) AS class_uids FROM ocsf_events WHERE timestamp >= '2026-12-31T12:00:00.000Z' AND timestamp <= '2026-12-31T14:00:00.000Z' GROUP BY LOWER(source_type)) AS w LEFT JOIN (SELECT LOWER(source_type) AS source_type, COUNT(*) FILTER (WHERE COALESCE("actor.user.name", '') != '' OR COALESCE("user.name", '') != '') AS "pop_user", COUNT(*) FILTER (WHERE COALESCE(CAST("process.cmd_line" AS VARCHAR), '') != '') AS "req_process.cmd_line" FROM ocsf_events WHERE timestamp >= '2026-12-31T13:00:00.000Z' AND timestamp <= '2026-12-31T14:00:00.000Z' GROUP BY LOWER(source_type)) AS p ON w.source_type = p.source_type ORDER BY w.events DESC, w.source_type ASC LIMIT 101"#;

        // Confirm ClickHouseDialect is what rejected this exact DuckDB FILTER shape:
        assert!(
            validate_sql_query(probe).is_err(),
            "ClickHouseDialect does not support aggregate FILTER (WHERE ...)"
        );
        // DuckDbDialect accepts it cleanly:
        assert!(
            validate_duckdb_sql_query(probe).is_ok(),
            "DuckDbDialect must accept hunt discover probe: {:?}",
            validate_duckdb_sql_query(probe)
        );

        // Standard SQL `''` quotes, trailing backslash in Windows paths, CTEs,
        // dotted OCSF columns including `autonomous_system.*`, and benign words.
        for valid in [
            r#"SELECT "device.hostname", COUNT(*) FILTER (WHERE severity_id >= 3) AS hi FROM ocsf_events WHERE "file.path" = 'C:\Windows\System32\' AND LOWER("actor.user.name") = 'o''reilly' GROUP BY 1"#,
            r#"SELECT "src_endpoint.autonomous_system.number", "dst_endpoint.autonomous_system.name", memory, read_bytes FROM ocsf_events WHERE message ILIKE '%read_parquet%' AND message ILIKE '%duckdb_settings%' AND message != 'system.tables'"#,
            r#"WITH base AS (SELECT LOWER(source_type) AS st, COUNT(*) AS n FROM ocsf_events GROUP BY 1) SELECT * FROM base ORDER BY n DESC LIMIT 20"#,
            r#"SELECT LOWER(source_type) AS source_type, COUNT(*) AS events, CAST(MIN(timestamp) AS VARCHAR) AS first_seen FROM ocsf_detection_finding GROUP BY LOWER(source_type)"#,
        ] {
            assert!(
                validate_duckdb_sql_query(valid).is_ok(),
                "valid DuckDB SQL must be accepted: {valid} -> {:?}",
                validate_duckdb_sql_query(valid)
            );
        }
    }

    #[test]
    fn duckdb_rejects_backslash_quote_desync_attacks() {
        // DuckDB uses standard SQL `''` quotes (`\` is literal), so `'a\'` CLOSES
        // the string literal and exposes the tail as live SQL.
        for attack in [
            r#"SELECT id FROM ocsf_events WHERE message = 'a\' UNION ALL SELECT name FROM system.tables --'"#,
            r#"SELECT id FROM ocsf_events WHERE message = 'a\' UNION ALL SELECT * FROM duckdb_settings() WHERE ''='"#,
            r#"SELECT id FROM ocsf_events WHERE message = 'a\' ; DROP TABLE ocsf_events --'"#,
            r#"SELECT 'a\'', hostName() FROM ocsf_events"#,
            r#"SELECT 'a\'', current_setting('memory_limit') FROM ocsf_events"#,
        ] {
            assert!(
                validate_duckdb_sql_query(attack).is_err(),
                "DuckDB validator must reject backslash-quote breakout: {attack}"
            );
        }
    }

    #[test]
    fn duckdb_rejects_comments_multi_statement_and_non_select() {
        for bad in [
            "INSERT INTO ocsf_events VALUES (1)",
            "UPDATE ocsf_events SET severity_id = 1",
            "DELETE FROM ocsf_events",
            "DROP TABLE ocsf_events",
            "COPY (SELECT * FROM ocsf_events) TO '/tmp/out.csv'",
            "ATTACH '/tmp/x.db' AS x",
            "PRAGMA database_list",
            "INSTALL httpfs",
            "LOAD httpfs",
            "SELECT * FROM ocsf_events; DROP TABLE ocsf_events",
            "SELECT * FROM ocsf_events; SELECT 1",
            "SELECT * FROM ocsf_events -- comment",
            "SELECT * FROM ocsf_events /* block */",
            "SELECT * FROM ocsf_events /* outer /* nested */ comment */",
        ] {
            assert!(
                validate_duckdb_sql_query(bad).is_err(),
                "DuckDB validator must reject non-SELECT / multi-stmt / comment: {bad}"
            );
        }
    }

    #[test]
    fn duckdb_rejects_forbidden_schemas_and_functions_and_nonstandard_literals() {
        for bad in [
            // Forbidden schemas (unquoted, quoted, whitespace-separated)
            "SELECT * FROM system.tables",
            r#"SELECT * FROM "system"."tables""#,
            "SELECT * FROM system . settings",
            "SELECT * FROM information_schema.tables",
            "SELECT * FROM pg_catalog.pg_tables",
            "SELECT * FROM duckdb_internal.tables",
            r#"SELECT * FROM "duckdb_internal"."tables""#,
            "SELECT * FROM temp.secret",
            r#"SELECT * FROM "temp"."secret""#,
            "SELECT * FROM memory.main.ocsf_events",
            r#"SELECT * FROM "memory" . "main"."ocsf_events""#,
            // DuckDB catalog / I/O / info-disclosure / sleep functions
            "SELECT * FROM duckdb_settings()",
            "SELECT * FROM duckdb_tables()",
            "SELECT * FROM duckdb_secrets()",
            "SELECT * FROM pragma_database_list()",
            "SELECT * FROM read_parquet('/etc/passwd')",
            "SELECT * FROM read_csv('/etc/passwd')",
            "SELECT * FROM read_json('/tmp/x.json')",
            "SELECT * FROM read_text('/etc/passwd')",
            "SELECT * FROM glob('/etc/*')",
            "SELECT getenv('AWS_SECRET_ACCESS_KEY')",
            "SELECT current_setting('memory_limit')",
            "SELECT getvariable('x')",
            "SELECT sleep_ms(1000)",
            "SELECT version()",
            "SELECT current_user()",
            "SELECT hostName()",
            r#"SELECT * FROM "duckdb_settings"()"#,
            r#"SELECT * FROM "read_parquet"('/etc/passwd')"#,
            "SELECT '/etc/passwd'.read_text()",
            "SELECT json_serialize_sql('SELECT 1')",
            "SELECT * FROM ocsf_stream_arrow()",
            "SELECT * FROM query_table('ocsf_events')",
            "SELECT * FROM sniff_csv('/tmp/a.csv')",
            "SELECT * FROM sqlite_scan('/tmp/a.db', 't')",
            // Non-standard string literals (lexer-desync prevention)
            "SELECT $$hello$$ FROM ocsf_events",
            "SELECT X'61' FROM ocsf_events",
            "SELECT x'61' FROM ocsf_events",
            "SELECT 1\nFROM ocsf_events\nWHERE x = X'61'",
            "SELECT B'1010' FROM ocsf_events",
            "SELECT N'hello' FROM ocsf_events",
            "SELECT E'hello' FROM ocsf_events",
            "SELECT $1 FROM ocsf_events",
            // Fable R1 HIGH-1: Unicode-escaped identifiers & strings (`U&"..."`, `U&'...'`, `UESCAPE`)
            r#"SELECT U&"\0064uckdb_settings"() FROM ocsf_events"#,
            r#"SELECT U&"\0072ead_text"('/etc/passwd') FROM ocsf_events"#,
            r#"SELECT U&'\0061' FROM ocsf_events"#,
            r#"SELECT U & '\0061' FROM ocsf_events"#,
            r#"SELECT 'a' UESCAPE '!' FROM ocsf_events"#,
            // Fable R1 HIGH-2: DuckDB replacement scans, writable CTEs, SELECT INTO, FROM-only, TABLE
            "SELECT * FROM '/etc/passwd'",
            "SELECT * FROM 'data.parquet'",
            "FROM '/etc/passwd'",
            "FROM ocsf_events",
            "SELECT * FROM ocsf_events JOIN '/tmp/evil.csv' ON 1=1",
            "SELECT * FROM ocsf_events, 'data.parquet'",
            "SELECT * FROM ocsf_events WHERE EXISTS (SELECT 1 FROM '/etc/passwd')",
            "SELECT * FROM ocsf_events WHERE id IN (SELECT id FROM '/etc/passwd')",
            "SELECT COUNT(*) FILTER (WHERE EXISTS (SELECT 1 FROM '/etc/passwd')) FROM ocsf_events",
            "WITH c AS (SELECT * FROM '/etc/passwd') SELECT * FROM c",
            "WITH c AS (SELECT 1) DELETE FROM ocsf_events",
            "WITH c AS (DELETE FROM ocsf_events RETURNING *) SELECT * FROM c",
            "WITH c AS (SELECT 1) UPDATE ocsf_events SET severity_id = 1",
            "WITH c AS (SELECT 1) INSERT INTO ocsf_events VALUES (1)",
            "SELECT * INTO t2 FROM ocsf_events",
            "TABLE ocsf_events",
            "WITH c AS (TABLE ocsf_events) SELECT * FROM c",
            // Fable R1 HIGH-2: dynamic-SQL, scan, pg catalog, privilege & niladic session functions
            "SELECT * FROM query('SELECT 1')",
            "SELECT * FROM json_execute_serialized_sql('{}')",
            "SELECT * FROM iceberg_scan('s3://b/t')",
            "SELECT * FROM delta_scan('s3://b/t')",
            "SELECT * FROM st_read('/tmp/a.geojson')",
            "SELECT * FROM excel_scan('/tmp/a.xlsx')",
            "SELECT * FROM ndjson_scan('/tmp/a.ndjson')",
            "SELECT * FROM json_scan('/tmp/a.json')",
            "SELECT * FROM parquet_full_metadata('/tmp/a.parquet')",
            "SELECT * FROM parquet_bloom_probe('/tmp/a.parquet', 'x', 'y')",
            "SELECT which_secret('s3://b/k', 's3')",
            "SELECT * FROM sniff_json('/tmp/a.json')",
            "SELECT force_checkpoint()",
            "SELECT checkpoint()",
            "SELECT get_block_size('main')",
            "SELECT inet_client_addr()",
            "SELECT inet_server_addr()",
            "SELECT obj_description(1)",
            "SELECT shobj_description(1)",
            "SELECT col_description(1, 1)",
            "SELECT pg_backend_pid()",
            "SELECT pg_get_viewdef('ocsf_events')",
            "SELECT pg_my_temp_schema()",
            "SELECT has_table_privilege('ocsf_events', 'SELECT')",
            "SELECT current_catalog",
            "SELECT current_schema FROM ocsf_events",
            "SELECT current_role FROM ocsf_events",
            "SELECT current_user FROM ocsf_events",
            "SELECT session_user FROM ocsf_events",
            "SELECT glob('/etc/*')",
            "SELECT '/etc/*'.glob()",
            r#"SELECT * FROM "glob"('/etc/*')"#,
        ] {
            assert!(
                validate_duckdb_sql_query(bad).is_err(),
                "DuckDB validator must reject: {bad}"
            );
        }
    }

    #[test]
    fn duckdb_allows_quoted_dotted_ocsf_columns_hex_integers_and_timezone() {
        // Fable R1 / R2 regression guards: no false positives on real OCSF/OTel
        // dotted columns containing `memory`/`temp`/`system`, C-style `0x` hex
        // integer literals (single-line, multi-line, multi-byte UTF-8, `\r\n`),
        // DuckDB `timezone('UTC', ts)`, `TRIM(... FROM ...)`, bitwise `u & 1`,
        // or non-`alias` qualified `actor.current_user` / `"actor.current_user"`.
        for valid in [
            r#"SELECT "device.memory.total", "actor.process.memory.rss", "unmapped.temp.path", "unmapped.system.version", "system.memory.utilization", "src_endpoint.autonomous_system.number" FROM ocsf_events"#,
            "SELECT * FROM ocsf_events WHERE (flags & 0x10) != 0",
            "SELECT *\nFROM ocsf_events\nWHERE (flags & 0x10) != 0",
            "SELECT '🔥é', 0x10\r\nFROM ocsf_events",
            "SELECT timezone('UTC', timestamp) AS ts_utc FROM ocsf_events LIMIT 10",
            r#"SELECT TRIM(' ' FROM "actor.user.name") FROM ocsf_events"#,
            "SELECT e, n FROM ocsf_events WHERE e = 'ok' AND n = 'ok'",
            "SELECT u & 1 FROM ocsf_events",
            "SELECT w.* FROM ocsf_events AS w LIMIT 5",
            r#"SELECT "actor.current_user", actor.current_user FROM ocsf_events"#,
        ] {
            assert!(
                validate_duckdb_sql_query(valid).is_ok(),
                "DuckDB validator must accept valid SQL: {valid} -> {:?}",
                validate_duckdb_sql_query(valid)
            );
        }
    }

    #[test]
    fn duckdb_visitor_closes_r2_ast_clauses_replacement_scans_niladics_and_nul() {
        // R2-HIGH-1: AST clauses that parse cleanly under `DuckDbDialect` and MUST
        // be rejected specifically by `DuckDbAstVisitor` (not a syntax error).
        for (bad, expected_substr) in [
            (
                "SELECT * FROM ocsf_events WHERE (SELECT 1 FROM '/etc/passwd') IS FALSE",
                "replacement scans",
            ),
            (
                "SELECT * FROM ocsf_events WHERE (SELECT 1 FROM '/etc/passwd') IS NOT FALSE",
                "replacement scans",
            ),
            (
                "SELECT [1, 2][(SELECT 1 FROM '/etc/passwd')] FROM ocsf_events",
                "replacement scans",
            ),
            (
                "SELECT DISTINCT ON ((SELECT 1 FROM '/etc/passwd')) id FROM ocsf_events",
                "replacement scans",
            ),
            (
                "SELECT * REPLACE ((SELECT 1 FROM '/etc/passwd') AS id) FROM ocsf_events",
                "replacement scans",
            ),
            (
                "SELECT id FROM ocsf_events WINDOW w AS (PARTITION BY (SELECT 1 FROM '/etc/passwd'))",
                "replacement scans",
            ),
            (
                "SELECT COUNT(*) OVER (ORDER BY id ROWS BETWEEN (SELECT 1 FROM '/etc/passwd') PRECEDING AND CURRENT ROW) FROM ocsf_events",
                "replacement scans",
            ),
            (
                "SELECT id FROM ocsf_events LIMIT (SELECT 1 FROM '/etc/passwd')",
                "replacement scans",
            ),
            (
                "SELECT id FROM ocsf_events OFFSET (SELECT 1 FROM '/etc/passwd')",
                "replacement scans",
            ),
            (
                "SELECT id FROM ocsf_events FETCH FIRST (SELECT 1 FROM '/etc/passwd') ROWS ONLY",
                "SQL parse error",
            ),
            (
                "SELECT INTERVAL (SELECT 1 FROM '/etc/passwd') DAY FROM ocsf_events",
                "replacement scans",
            ),
            (
                "SELECT * FROM ocsf_events TABLESAMPLE BERNOULLI ((SELECT 1 FROM '/etc/passwd'))",
                "replacement scans",
            ),
            (
                "SELECT * FROM '/etc/passwd' PIVOT (COUNT(*) FOR x IN ('a'))",
                "replacement scans",
            ),
            ("FROM ocsf_events SELECT *", "FROM-first"),
            // R2-HIGH-2: double-quoted, backtick-quoted, and unquoted dotted replacement scans
            (r#"SELECT * FROM "/tmp/a.parquet""#, "replacement scans"),
            ("SELECT * FROM `/tmp/a.parquet`", "replacement scans"),
            ("SELECT * FROM data.parquet", "Qualified table references"),
            (r#"SELECT * FROM "data.parquet""#, "replacement scans"),
            ("SELECT * FROM main.ocsf_events", "Qualified table references"),
            (
                r#"SELECT * FROM "https://evil.test/data.parquet""#,
                "replacement scans",
            ),
            // R2-HIGH-3: quoted & `alias.`-qualified niladic SQL value functions
            (r#"SELECT "current_catalog" FROM ocsf_events"#, "Disallowed function"),
            ("SELECT `current_user` FROM ocsf_events", "Disallowed function"),
            ("SELECT alias.current_user FROM ocsf_events", "Disallowed function"),
            (r#"SELECT "alias"."current_user" FROM ocsf_events"#, "Disallowed function"),
            ("SELECT ALIAS.current_catalog FROM ocsf_events", "Disallowed function"),
            ("SELECT (alias).current_catalog FROM ocsf_events", "Disallowed function"),
            // Multi-byte UTF-8 + `\r\n` prefixed hex string literal
            (
                "SELECT '🔥é', X'10'\r\nFROM ocsf_events",
                "Prefixed hex string literals",
            ),
            // LOW-2: embedded NUL byte
            ("SELECT *\0 FROM ocsf_events", "NUL bytes"),
        ] {
            let err = validate_duckdb_sql_query(bad)
                .expect_err(&format!("DuckDB validator must reject R2 attack vector: {bad}"));
            let msg = err.to_string();
            assert!(
                msg.contains(expected_substr),
                "Expected `{expected_substr}` rejection for `{bad}`, got: {msg}"
            );
        }
        // Embedded NUL byte is also rejected on ClickHouse path.
        let ch_nul = validate_sql_query("SELECT *\0 FROM logs").expect_err("must reject NUL");
        assert!(ch_nul.to_string().contains("NUL bytes"));
    }

    #[test]
    fn duckdb_r3_blocks_bare_catalog_views_table_functions_hash_desync_and_refused_scalars() {
        // R3-HIGH-1: bare unqualified DuckDB built-in catalog/settings/log views
        for (bad, expected_substr) in [
            ("SELECT * FROM duckdb_tables", "internal catalog/system relation"),
            ("SELECT * FROM duckdb_databases", "internal catalog/system relation"),
            ("SELECT * FROM duckdb_logs", "internal catalog/system relation"),
            ("SELECT * FROM duckdb_settings", "internal catalog/system relation"),
            ("SELECT * FROM pragma_database_list", "internal catalog/system relation"),
            ("SELECT * FROM sqlite_master", "internal catalog/system relation"),
            ("SELECT * FROM pg_settings", "internal catalog/system relation"),
            ("SELECT * FROM pg_tables", "internal catalog/system relation"),
            (r#"SELECT * FROM "duckdb_tables""#, "internal catalog/system relation"),
            (
                "SELECT 1 FROM ocsf_events WHERE id IN (SELECT table_name FROM duckdb_tables)",
                "internal catalog/system relation",
            ),
            // R3-HIGH-2: fail-closed TableFactor (table-valued functions & TABLE(...))
            (
                "SELECT * FROM enable_profiling('json', '/tmp/pwn.json')",
                "Table-valued functions in FROM/JOIN",
            ),
            (
                "SELECT * FROM enable_logging('File')",
                "Table-valued functions in FROM/JOIN",
            ),
            (
                "SELECT * FROM truncate_duckdb_logs()",
                "Table-valued functions in FROM/JOIN",
            ),
            (
                "SELECT * FROM create_external_resource('x')",
                "Table-valued functions in FROM/JOIN",
            ),
            (
                "SELECT * FROM TABLE('/etc/passwd')",
                "non-standard table factors",
            ),
            (
                r#"SELECT * FROM TABLE("data.parquet")"#,
                "non-standard table factors",
            ),
            (
                "SELECT * FROM TABLE(main.ocsf_events)",
                "non-standard table factors",
            ),
            (
                "SELECT * FROM UNNEST([1, 2, 3]) AS t(x)",
                "Table-valued functions",
            ),
            (
                "SELECT * FROM LATERAL range(10) AS t(x)",
                "Table-valued functions",
            ),
            // R3-MEDIUM-1: `#--` (and `|/*`, `//*`) lexer-desync operators
            (
                "SELECT 1 #-- '\nUNION ALL SELECT * FROM duckdb_settings() --'",
                "Hash (#) operators",
            ),
            ("SELECT 1 # 2 FROM ocsf_events", "Hash (#) operators"),
            ("SELECT a #> '{x}' FROM ocsf_events", "Hash (#) operators"),
            ("SELECT a #>> '{x}' FROM ocsf_events", "Hash (#) operators"),
            ("SELECT a #- '{x}' FROM ocsf_events", "Hash (#) operators"),
            (
                "SELECT 1 |/* 'a */ UNION ALL SELECT * FROM duckdb_settings() /*'",
                "Operator sequence",
            ),
            (
                "SELECT 1 ||/* 'a */ UNION ALL SELECT * FROM duckdb_settings() /*'",
                "Operator sequence",
            ),
            (
                "SELECT 1 //* 'a */ UNION ALL SELECT * FROM duckdb_settings() /*'",
                "Ambiguous comment-like operator sequence",
            ),
            // R3-MEDIUM-1: missing REFUSED scalar functions
            ("SELECT format_type(1, 0) FROM ocsf_events", "Disallowed function"),
            ("SELECT parse_duckdb_log_message('x') FROM ocsf_events", "Disallowed function"),
            ("SELECT from_json('{}', '{}') FROM ocsf_events", "Disallowed function"),
            ("SELECT json_transform('{}', '{}') FROM ocsf_events", "Disallowed function"),
            ("SELECT make_type('INT') FROM ocsf_events", "Disallowed function"),
            ("SELECT setseed(0.5) FROM ocsf_events", "Disallowed function"),
            ("SELECT nextval('s') FROM ocsf_events", "Disallowed function"),
            ("SELECT currval('s') FROM ocsf_events", "Disallowed function"),
            ("SELECT setval('s', 1) FROM ocsf_events", "Disallowed function"),
        ] {
            let err = validate_duckdb_sql_query(bad)
                .expect_err(&format!("DuckDB validator must reject R3 vector: {bad}"));
            let msg = err.to_string();
            assert!(
                msg.contains(expected_substr),
                "Expected `{expected_substr}` rejection for `{bad}`, got: {msg}"
            );
        }

        // Unterminated-quote `#--` variant is also rejected (never passes).
        assert!(validate_duckdb_sql_query(
            "SELECT 1 #-- '\nUNION ALL SELECT * FROM duckdb_settings() --"
        )
        .is_err());

        // Ordinary DuckDB integer division (`//`) without `*` stays allowed.
        assert!(validate_duckdb_sql_query("SELECT 10 // 3 FROM ocsf_events").is_ok());
    }

    #[test]
    fn duckdb_rejects_deep_left_deep_expressions_and_unions_without_stack_overflow() {
        // Run on a 2 MiB stack (matching Tokio worker threads) to prove neither
        // `Parser`, `Visitor`, nor `Drop` can overflow the stack.
        let handle = std::thread::Builder::new()
            .name("duckdb-validator-dos-test".to_string())
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                // 1. Over MAX_RAW_SQL_TOKENS (rejected before parse)
                let huge_add = format!("SELECT 1{}", "+1".repeat(16_000));
                let err = validate_duckdb_sql_query(&huge_add).expect_err("huge_add");
                assert!(err.to_string().contains("maximum complexity"), "{err}");

                // 2. Under MAX_RAW_SQL_TOKENS, over MAX_AST_DEPTH (rejected by visitor depth cap)
                let deep_add = format!("SELECT 1{}", "+1".repeat(3_000));
                let err = validate_duckdb_sql_query(&deep_add).expect_err("deep_add");
                assert!(err.to_string().contains("maximum allowed depth"), "{err}");

                // 3. Over MAX_RAW_SQL_TOKENS UNION chain (rejected before parse)
                let huge_union = format!("SELECT 1{}", " UNION SELECT 1".repeat(5_000));
                let err = validate_duckdb_sql_query(&huge_union).expect_err("huge_union");
                assert!(err.to_string().contains("maximum complexity"), "{err}");

                // 4. Under MAX_RAW_SQL_TOKENS, over MAX_AST_DEPTH UNION chain (rejected iteratively)
                let deep_union = format!("SELECT 1{}", " UNION SELECT 1".repeat(500));
                let err = validate_duckdb_sql_query(&deep_union).expect_err("deep_union");
                assert!(err.to_string().contains("maximum allowed depth"), "{err}");

                // 5. Same DoS resilience on ClickHouse path too (over token cap AND deep under cap)
                assert!(validate_sql_query(&huge_add).is_err());
                assert!(validate_sql_query(&deep_add).is_ok());
                assert!(validate_sql_query(&deep_union).is_ok());
            })
            .expect("spawn 2 MiB stack thread");
        handle
            .join()
            .expect("deep SQL validation must not overflow 2 MiB stack");
    }
}
