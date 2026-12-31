// SPDX-License-Identifier: AGPL-3.0-or-later

//! The parse tree of a `SELECT`, as DuckDB itself reads it.
//!
//! A guard that decides which tables a query may use must agree with the engine that runs the
//! query. Asking that engine's own parser removes the guesswork a second parser or a token scan
//! would add. Parsing binds nothing: no table is looked up and no function runs.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, LazyLock, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Parsing recurses with the nesting of the query, so it runs on its own thread. DuckDB parses
/// any 32 KB text within 2 MiB of stack; the rest is room for walking the tree.
pub(crate) const PARSER_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Open brackets allowed at one point. Unclosed or stacked brackets make the parser try each
/// reading of every level, which takes seconds long before the stack is a problem.
const MAX_BRACKET_DEPTH: usize = 200;

/// Levels allowed in the JSON tree. One SQL level is one to four JSON levels, so this leaves room
/// for 130 chained `||` or 100 nested subqueries. Lists, `AND`, `OR` and `UNION` are flat. The
/// engine recurses over the same tree to plan and run the query, on an 8 MiB stack.
const MAX_TREE_DEPTH: usize = 400;

/// How long a query waits for the parser. Parsing takes milliseconds, so a longer wait means that
/// the server is overloaded.
const MAX_WAIT: Duration = Duration::from_secs(2);

/// How long a query waits for its own parse. The parser goes on until it is done, and the next
/// query waits for that.
const MAX_PARSE: Duration = Duration::from_secs(5);

/// Why there is no tree. The texts are for the person who wrote the query.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SqlTreeError {
    /// Other queries use the parser. The same query can succeed a moment later.
    #[error("the SQL checker is busy with other queries; this query is fine to send again in a few seconds")]
    Busy,
    /// The query needs more memory to check than this server sets aside for it.
    #[error(
        "the query is too large to check: this server has {limit_mib} MiB for it. Use fewer values in \
         IN lists, fewer OR terms or columns, or split it into several queries"
    )]
    TooLarge { limit_mib: u64 },
    #[error(
        "the query is nested too deeply. Split long chains of `+` or `||`, use fewer subqueries inside \
         each other, and close brackets earlier (at most {} open at once)",
        MAX_BRACKET_DEPTH
    )]
    TooDeep,
    #[error(
        "the query has {tokens} words, values and symbols; this server allows {limit}. Use fewer \
         values in IN lists, fewer OR terms or columns, or split it into several queries"
    )]
    TooLong { tokens: usize, limit: usize },
    #[error("checking the query took more than {seconds} seconds. Make it shorter, or split it into several queries")]
    TooSlow { seconds: u64 },
    /// DuckDB's own message about a text that is not one valid `SELECT`.
    #[error("{0}")]
    Invalid(String),
    /// The parser could not start or stopped.
    #[error("the SQL checker failed: {0}")]
    Failed(String),
}

type Job = Box<dyn FnOnce(&mut Option<duckdb::Connection>) + Send>;

/// A thread that parses one query at a time, with one memory budget that all queries share.
pub struct SqlParser {
    arena_mib: u64,
    /// DuckDB's parser takes about 30 µs and 2.4 KiB for each token, the latter outside the memory
    /// limit of its connection, and nothing can interrupt it. So the count is limited before.
    max_tokens: usize,
    max_wait: Duration,
    max_parse: Duration,
    /// The one turn at the parser, given in the order of asking. The work owns it until it has
    /// ended, also when the query that asked for it has gone away.
    turn: Arc<Semaphore>,
    /// The thread. `None` until first use and again after it could not be reached, so a failed
    /// start is tried again by the next query.
    thread: Mutex<Option<mpsc::Sender<Job>>>,
}

/// The parser of this process, sized for its container.
pub fn process_parser() -> &'static SqlParser {
    static PARSER: LazyLock<SqlParser> = LazyLock::new(|| {
        SqlParser::for_memory(crate::sizing::effective_container_memory_mib())
    });
    &PARSER
}

/// [`SqlParser::with_select_tree`] on the parser of this process.
pub fn with_select_tree<T, F>(sql: &str, visit: F) -> Result<T, SqlTreeError>
where
    T: Send + 'static,
    F: FnOnce(&Value) -> T + Send + 'static,
{
    process_parser().with_select_tree(sql, visit)
}

impl SqlParser {
    /// A parser for a container with `mem_mib` of memory.
    pub fn for_memory(mem_mib: u64) -> Self {
        Self {
            arena_mib: crate::sizing::sql_parser_arena_mib(mem_mib),
            max_tokens: crate::sizing::sql_parser_max_tokens(mem_mib),
            max_wait: MAX_WAIT,
            max_parse: MAX_PARSE,
            turn: Arc::new(Semaphore::new(1)),
            thread: Mutex::new(None),
        }
    }

    fn send_job(&self, job: Job) -> Result<(), SqlTreeError> {
        let mut thread = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        let job = match thread.as_ref() {
            Some(tx) => match tx.send(job) {
                Ok(()) => return Ok(()),
                Err(mpsc::SendError(job)) => job,
            },
            None => job,
        };
        *thread = None;
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("sql-ast-parser".to_string())
            .stack_size(PARSER_STACK_BYTES)
            .spawn(move || {
                let mut conn = None;
                for job in rx {
                    if catch_unwind(AssertUnwindSafe(|| job(&mut conn))).is_err() {
                        conn = None;
                    }
                }
            })
            .map_err(|e| SqlTreeError::Failed(e.to_string()))?;
        tx.send(job).map_err(|_| stopped())?;
        *thread = Some(tx);
        Ok(())
    }

    /// Parse `sql` and hand its single `SELECT` statement to `visit` as DuckDB's JSON syntax tree.
    ///
    /// `visit` runs on the parser thread, so a deep tree is built, walked and dropped there and
    /// never touches the caller's stack. Keep it short: other queries wait for it.
    ///
    /// A caller that drops this future leaves the queue. A parse that has begun runs to its end.
    pub async fn select_tree<T, F>(&self, sql: &str, visit: F) -> Result<T, SqlTreeError>
    where
        T: Send + 'static,
        F: FnOnce(&Value) -> T + Send + 'static,
    {
        self.check_size(sql)?;
        let turn = tokio::time::timeout(self.max_wait, Arc::clone(&self.turn).acquire_owned())
            .await
            .map_err(|_| SqlTreeError::Busy)?
            .map_err(|_| stopped())?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.start(sql, turn, visit, move |result| drop(reply_tx.send(result)))?;
        tokio::time::timeout(self.max_parse, reply_rx)
            .await
            .map_err(|_| self.too_slow())?
            .map_err(|_| stopped())?
    }

    /// [`Self::select_tree`] for code that may block. Do not call it on an async worker.
    pub fn with_select_tree<T, F>(&self, sql: &str, visit: F) -> Result<T, SqlTreeError>
    where
        T: Send + 'static,
        F: FnOnce(&Value) -> T + Send + 'static,
    {
        self.check_size(sql)?;
        let turn = wait_blocking(Arc::clone(&self.turn).acquire_owned(), self.max_wait)
            .ok_or(SqlTreeError::Busy)?
            .map_err(|_| stopped())?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.start(sql, turn, visit, move |result| drop(reply_tx.send(result)))?;
        reply_rx.recv_timeout(self.max_parse).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => self.too_slow(),
            mpsc::RecvTimeoutError::Disconnected => stopped(),
        })?
    }

    /// Refuse a text that the parser would need too long or too much memory for.
    fn check_size(&self, sql: &str) -> Result<(), SqlTreeError> {
        let TextSize { depth, tokens } = text_size(sql);
        if depth > MAX_BRACKET_DEPTH {
            return Err(SqlTreeError::TooDeep);
        }
        if tokens > self.max_tokens {
            return Err(SqlTreeError::TooLong { tokens, limit: self.max_tokens });
        }
        Ok(())
    }

    fn too_slow(&self) -> SqlTreeError {
        SqlTreeError::TooSlow { seconds: self.max_parse.as_secs() }
    }

    fn start<T, F>(
        &self,
        sql: &str,
        turn: OwnedSemaphorePermit,
        visit: F,
        reply: impl FnOnce(Result<T, SqlTreeError>) + Send + 'static,
    ) -> Result<(), SqlTreeError>
    where
        T: Send + 'static,
        F: FnOnce(&Value) -> T + Send + 'static,
    {
        let sql = sql.to_string();
        let arena_mib = self.arena_mib;
        self.send_job(Box::new(move |conn| {
            let turn = turn;
            let result = parse_on(conn, &sql, arena_mib).map(|tree| visit(&tree));
            drop(turn);
            reply(result);
        }))
    }
}

/// The result of `future`, or `None` when it takes longer than `limit`. Works on any thread.
fn wait_blocking<F: Future>(future: F, limit: Duration) -> Option<F::Output> {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker: Waker = Arc::new(Unpark(std::thread::current())).into();
    let mut future = std::pin::pin!(future);
    let asked = Instant::now();
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Some(output);
        }
        std::thread::park_timeout(limit.checked_sub(asked.elapsed())?);
    }
}

fn stopped() -> SqlTreeError {
    SqlTreeError::Failed("its thread stopped".to_string())
}

fn open_parser(arena_mib: u64) -> duckdb::Result<duckdb::Connection> {
    let conn = duckdb::Connection::open_in_memory()?;
    conn.execute_batch(&format!(
        "SET threads = 1;\n\
         SET memory_limit = '{arena_mib}MB';\n\
         SET autoinstall_known_extensions = false;\n\
         SET autoload_known_extensions = false;\n\
         SET temp_directory = '';\n\
         SET enable_external_access = false;\n\
         SET lock_configuration = true;",
    ))?;
    Ok(conn)
}

fn parse_on(
    conn: &mut Option<duckdb::Connection>,
    sql: &str,
    arena_mib: u64,
) -> Result<Value, SqlTreeError> {
    let too_large = || SqlTreeError::TooLarge { limit_mib: arena_mib };
    if conn.is_none() {
        *conn = Some(open_parser(arena_mib).map_err(|e| SqlTreeError::Failed(e.to_string()))?);
    }
    let json = conn
        .as_ref()
        .expect("opened above")
        .query_row(
            "SELECT CAST(json_serialize_sql(CAST(? AS VARCHAR)) AS VARCHAR)",
            [sql],
            |row| row.get::<_, String>(0),
        );
    let json = match json {
        Ok(json) => json,
        Err(e) => {
            // Nothing the failed call allocated may stay behind.
            *conn = None;
            let text = e.to_string();
            return Err(if text.contains("Out of Memory") {
                too_large()
            } else {
                SqlTreeError::Failed(text)
            });
        }
    };
    // The tree takes about ten times the memory of its text. Keep it within what the arena used.
    if json.len() as u64 * 10 > arena_mib * 1024 * 1024 {
        return Err(too_large());
    }
    if json_depth(&json) > MAX_TREE_DEPTH {
        return Err(SqlTreeError::TooDeep);
    }
    let mut de = serde_json::Deserializer::from_str(&json);
    // The depth is known to be small by now; the default limit of 128 refuses normal queries.
    de.disable_recursion_limit();
    let mut doc =
        Value::deserialize(&mut de).map_err(|e| SqlTreeError::Failed(e.to_string()))?;
    if doc["error"] != Value::Bool(false) {
        let message = doc["error_message"].as_str().unwrap_or("syntax error");
        return Err(SqlTreeError::Invalid(message.to_string()));
    }
    match doc["statements"].as_array_mut() {
        Some(statements) if statements.len() == 1 => Ok(statements.remove(0)),
        _ => Err(SqlTreeError::Invalid(
            "expected exactly one SELECT statement".to_string(),
        )),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TextSize {
    /// The most `(`, `[` and `{` that can be open at one point.
    depth: usize,
    /// Words, quoted texts and symbols, at least as many as DuckDB finds.
    tokens: usize,
}

/// Measure `sql` without knowing DuckDB's rules for comments, escapes and special quotes.
///
/// [`plain_size`] reads the few characters whose meaning is certain. A text with anything else
/// has every opening bracket counted, quoted or not, and no closing one: that can only be too much.
fn text_size(sql: &str) -> TextSize {
    plain_size(sql).unwrap_or_else(|| {
        let mut size = TextSize { depth: 0, tokens: 0 };
        let mut in_word = false;
        for b in sql.bytes() {
            let word = b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii();
            size.tokens += usize::from(!b.is_ascii_whitespace() && !(word && in_word));
            size.depth += usize::from(matches!(b, b'(' | b'[' | b'{'));
            in_word = word;
        }
        size
    })
}

/// The size of a text of plain words, numbers, operators and ordinary quotes, or `None`.
fn plain_size(sql: &str) -> Option<TextSize> {
    let bytes = sql.as_bytes();
    let (mut open, mut depth, mut tokens) = (0usize, 0usize, 0usize);
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let start = at;
        at += 1;
        match b {
            b' ' | b'\t' | b'\n' | b'\r' => continue,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' => {
                let in_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
                at += bytes[at..].iter().take_while(|b| in_word(b)).count();
                // `E'\''` and its like have rules of their own.
                let typed = ["date", "time", "timestamp", "timestamptz", "interval"];
                if matches!(bytes.get(at), Some(b'\'' | b'"'))
                    && !typed.iter().any(|word| word.eq_ignore_ascii_case(&sql[start..at]))
                {
                    return None;
                }
            }
            b'\'' | b'"' => at += bytes[at..].iter().position(|&end| end == b)? + 1,
            b'(' | b'[' | b'{' => {
                open += 1;
                depth = depth.max(open);
            }
            b')' | b']' | b'}' => open = open.saturating_sub(1),
            b'-' if bytes.get(at) == Some(&b'-') => return None,
            b'/' if bytes.get(at) == Some(&b'*') => return None,
            b'&' if matches!(bytes.get(at), Some(b'\'' | b'"')) => return None,
            b',' | b'.' | b';' | b':' | b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'/'
            | b'%' | b'|' | b'&' | b'~' | b'^' | b'?' | b'@' => {}
            _ => return None,
        }
        tokens += 1;
    }
    Some(TextSize { depth, tokens })
}

fn json_depth(json: &str) -> usize {
    let (mut depth, mut deepest) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for b in json.bytes() {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(sql: &str) -> Result<Value, SqlTreeError> {
        with_select_tree(sql, Value::clone)
    }

    #[test]
    fn parses_one_select_and_refuses_the_rest() {
        let tree = parse("SELECT a FROM t").unwrap();
        assert_eq!(tree["node"]["from_table"]["type"], "BASE_TABLE");
        assert_eq!(tree["node"]["from_table"]["table_name"], "t");
        for bad in ["SELECT FROM WHERE", "SELECT 1; SELECT 2", "DROP TABLE t", ""] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn quotes_do_not_hide_brackets() {
        let deep = format!("{}1{}", "(".repeat(300), ")".repeat(300));
        for sql in [
            format!("SELECT {deep}"),
            format!("SELECT E'\\'' || {deep} || E'\\''"),
            format!("SELECT /*'*/ {deep} /*'*/"),
            format!("SELECT $$'$$ || {deep} || $$'$$"),
            format!("SELECT 1 --'\n + {deep} --'"),
            format!("SELECT 1 #'\n + {deep} #'"),
            format!("SELECT 1 #\"\n + {deep} #\""),
            // A closing bracket in a text must not hide an open one.
            format!("SELECT E'' || {}1{}", "(')'||".repeat(300), ")".repeat(300)),
            format!("SELECT 1 #'\n + {}1{} #'", "(')'||".repeat(300), ")".repeat(300)),
        ] {
            assert_eq!(parse(&sql), Err(SqlTreeError::TooDeep), "{}", &sql[..20]);
        }
        // Brackets that are only text do not count.
        assert_eq!(text_size(&format!("SELECT '{}'", "(".repeat(300))), TextSize { depth: 0, tokens: 2 });
    }

    #[test]
    fn long_and_chained_queries_parse() {
        let ors = (0..1_000).map(|i| format!("a = {i}")).collect::<Vec<_>>();
        for sql in [
            format!("SELECT 1 FROM t WHERE {}", ors.join(" OR ")),
            vec!["SELECT a FROM t"; 200].join(" UNION ALL "),
            format!("SELECT {} FROM t", vec!["a"; 120].join(" || ")),
            format!("SELECT {} FROM t", vec!["a"; 120].join(" + ")),
            format!("SELECT {}1{}", "(".repeat(150), ")".repeat(150)),
        ] {
            with_select_tree(&sql, |_| ()).unwrap_or_else(|e| panic!("{e}: {}", &sql[..60]));
        }
    }

    #[test]
    fn deep_queries_are_refused_and_the_parser_keeps_working() {
        for sql in [
            format!("SELECT {}1", "1+".repeat(16_000)),
            format!("SELECT {}1{}", "(".repeat(15_000), ")".repeat(15_000)),
            format!("SELECT {}", "(".repeat(15_000)),
            format!("SELECT {}1", "- ".repeat(15_000)),
            format!("SELECT {}1", "NOT ".repeat(8_000)),
            format!("SELECT {}", "[{'a':(".repeat(3_000)),
        ] {
            assert!(with_select_tree(&sql, |_| ()).is_err(), "{}", &sql[..60]);
            parse("SELECT 1").unwrap();
        }
    }

    #[test]
    fn brackets_inside_quotes_do_not_count() {
        assert_eq!(text_size("SELECT '((((' , \"[[[\", f(a[1])").depth, 2);
        assert_eq!(text_size("SELECT 'it''s ((' , (1)").depth, 1);
        assert_eq!(text_size("SELECT DATE'2026-01-01', '\\((('").depth, 0);
        let text = "(".repeat(5_000);
        with_select_tree(&format!("SELECT '{text}'"), |_| ()).unwrap();
    }

    #[test]
    fn a_visitor_that_panics_does_not_stop_the_parser() {
        assert!(with_select_tree("SELECT 1", |_| -> () { panic!("test") }).is_err());
        parse("SELECT 1").unwrap();
    }

    #[test]
    fn a_parser_thread_that_is_gone_is_replaced() {
        let parser = SqlParser::for_memory(16_384);
        let (tx, rx) = mpsc::channel::<Job>();
        drop(rx);
        *parser.thread.lock().unwrap() = Some(tx);
        parser.with_select_tree("SELECT 1", |_| ()).unwrap();
    }

    /// A caller that goes away while it waits leaves nothing behind; a parse that runs keeps the
    /// turn until it ends, whoever has stopped waiting for it.
    #[tokio::test]
    async fn waiting_and_parsing_have_time_limits() {
        let mut parser = SqlParser::for_memory(256);
        parser.select_tree("SELECT 1", |_| ()).await.unwrap();
        parser.max_wait = Duration::from_millis(100);
        parser.max_parse = Duration::from_millis(100);
        let (finish_tx, finish_rx) = mpsc::channel::<()>();
        let slow = parser.select_tree("SELECT 1", move |_| drop(finish_rx.recv())).await;
        assert_eq!(slow, Err(SqlTreeError::TooSlow { seconds: 0 }));
        assert_eq!(parser.turn.available_permits(), 0, "the work has not ended");

        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&ran);
        let gone = parser.select_tree("SELECT 2", move |_| seen.store(true, std::sync::atomic::Ordering::SeqCst));
        assert!(tokio::time::timeout(Duration::from_millis(20), gone).await.is_err());
        assert_eq!(parser.select_tree("SELECT 3", |_| ()).await, Err(SqlTreeError::Busy));

        finish_tx.send(()).unwrap();
        parser.max_wait = MAX_WAIT;
        parser.max_parse = MAX_PARSE;
        assert_eq!(parser.select_tree("SELECT 4", |_| ()).await, Ok(()));
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "nobody waited for it");
    }

    /// Refused queries of the worst shapes, each at the length limit of a request, one after the
    /// other: the parser is never held for long.
    #[test]
    fn the_largest_queries_are_refused_quickly() {
        let fill = |unit: &str| format!("SELECT {}1", unit.repeat(32_000 / unit.len()));
        let calls = format!("{}1{},", "f(".repeat(199), ")".repeat(199));
        let parser = SqlParser::for_memory(16_384);
        for sql in [fill("a,"), fill("a or "), fill("[1],"), fill("f(1),"), fill(&calls), fill("lower(m) like '%x%' or ")] {
            let started = Instant::now();
            parser.with_select_tree(&sql, |_| ()).unwrap_err();
            assert!(started.elapsed() < Duration::from_millis(2_500), "{:?}: {}", started.elapsed(), &sql[..60]);
        }
        parser.with_select_tree("SELECT 1", |_| ()).unwrap();
    }

    /// The budget is shared: one query at a time. The others wait, and all of them get an answer.
    #[test]
    fn many_queries_at_once_wait_for_each_other() {
        let parser = SqlParser::for_memory(256);
        let list = (0..1_000).map(|i| format!("'10.1.{}.{}'", i / 250, i % 250)).collect::<Vec<_>>();
        let sql = format!("SELECT 1 FROM t WHERE ip IN ({})", list.join(", "));
        std::thread::scope(|scope| {
            let all: Vec<_> = (0..32)
                .map(|_| scope.spawn(|| parser.with_select_tree(&sql, |_| ())))
                .collect();
            for one in all {
                assert_eq!(one.join().unwrap(), Ok(()));
            }
        });
    }

    /// "Busy" and "too large" are different errors, and "busy" goes away by itself.
    #[test]
    fn a_busy_parser_is_not_a_query_that_is_too_large() {
        let mut parser = SqlParser::for_memory(256);
        parser.max_wait = Duration::from_millis(50);
        let (started_tx, started_rx) = mpsc::channel();
        let (finish_tx, finish_rx) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let parser = &parser;
            scope.spawn(move || {
                parser.with_select_tree("SELECT 1", move |_| {
                    started_tx.send(()).unwrap();
                    let _ = finish_rx.recv();
                })
            });
            started_rx.recv().unwrap();
            assert_eq!(parser.with_select_tree("SELECT 2", |_| ()), Err(SqlTreeError::Busy));
            finish_tx.send(()).unwrap();
        });
        assert_eq!(parser.with_select_tree("SELECT 2", |_| ()), Ok(()));

        let long = format!("SELECT {}", vec!["1"; 16_000].join(","));
        let refused = parser.with_select_tree(&long, |_| ()).unwrap_err();
        assert_eq!(refused, SqlTreeError::TooLong { tokens: 32_000, limit: 3_300 });
        assert!(refused.to_string().contains("IN lists"), "{refused}");
        let huge = format!("SELECT {}", vec!["[[1]]"; 500].join(","));
        let refused = parser.with_select_tree(&huge, |_| ()).unwrap_err();
        assert_eq!(refused, SqlTreeError::TooLarge { limit_mib: 4 });
        assert!(refused.to_string().contains("IN lists"), "{refused}");
        assert_eq!(parser.with_select_tree("SELECT 2", |_| ()), Ok(()));
    }
}
