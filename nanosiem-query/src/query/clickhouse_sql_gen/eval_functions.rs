// SPDX-License-Identifier: AGPL-3.0-or-later

/// Evaluation functions for converting eval expressions to ClickHouse SQL
///
/// Supports 100+ functions for SIEM analysis including:
/// - String manipulation
/// - Encoding/decoding (base64, hex, URL)
/// - Hashing (MD5, SHA1, SHA256)
/// - IP/network operations
/// - Domain/URL extraction
/// - Security functions (defang, refang, entropy)
/// - Date/time manipulation (ClickHouse-specific)
/// - Type conversions
/// - Conditional logic
/// - Math operations
/// - Regex operations
/// - String similarity (Levenshtein, n-gram)
/// - Array operations
use super::{escape_regex_pattern, ClickHouseSqlGenerator};
use crate::query::ast::*;
use crate::query::sql_gen::SqlGenError;

#[doc(hidden)]
pub type EvalFieldOverride<'a> = dyn Fn(&str, bool) -> Option<String> + 'a;

/// NAN-4303: the static type of a `+` operand, as far as the compiler can tell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PlusOperand {
    Number,
    Text,
    /// A stage alias, rex capture, override-resolved or schema-less field:
    /// no static type.
    Unknown,
}

/// NAN-4303: the static type of one side of `+`. Literals and schema fields
/// are typed; a nested expression takes the type its operator yields.
fn plus_operand(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> PlusOperand {
    use crate::schema::FieldType;
    match expr {
        EvalExpression::Literal(Value::Number(_) | Value::Bool(_)) => PlusOperand::Number,
        EvalExpression::Literal(Value::String(_) | Value::Ip(_) | Value::Regex(_)) => PlusOperand::Text,
        EvalExpression::Literal(Value::Interval(..)) => PlusOperand::Unknown,
        EvalExpression::Field(name) => {
            if field_override.is_some_and(|resolve| resolve(name, false).is_some())
                || gen.is_upstream_computed_field(name)
            {
                return PlusOperand::Unknown;
            }
            let field = gen.canonicalize_field(name);
            if gen.is_numeric_field(field.as_ref()) {
                return PlusOperand::Number;
            }
            match gen.profile.field_type(field.as_ref()) {
                Some(
                    FieldType::Integer
                    | FieldType::Long
                    | FieldType::Float
                    | FieldType::Boolean
                    | FieldType::Timestamp,
                ) => PlusOperand::Number,
                Some(FieldType::String | FieldType::IpAddress | FieldType::Uuid) => PlusOperand::Text,
                _ => PlusOperand::Unknown,
            }
        }
        EvalExpression::BinaryOp { left, op, right } => match op {
            BinaryOperator::Add => {
                let (l, r) = (plus_operand(gen, left, field_override), plus_operand(gen, right, field_override));
                if l == PlusOperand::Text || r == PlusOperand::Text {
                    PlusOperand::Text
                } else if l == PlusOperand::Number && r == PlusOperand::Number {
                    PlusOperand::Number
                } else {
                    PlusOperand::Unknown
                }
            }
            BinaryOperator::Concat => PlusOperand::Text,
            _ => PlusOperand::Number,
        },
        EvalExpression::FunctionCall { name, .. } => match name.to_ascii_lowercase().as_str() {
            "lower" | "tolower" | "upper" | "toupper" | "substr" | "substring" | "trim" | "ltrim"
            | "rtrim" | "replace" | "tostring" | "urldecode" | "md5" | "sha1" | "sha256" | "sha512"
            | "base64_encode" | "base64_decode" | "defang" | "extract_domain" | "printf" | "concat"
            | "mvjoin" | "strftime" | "to_char" => PlusOperand::Text,
            "len" | "length" | "tonumber" | "to_number" | "tofloat" | "to_float"
            | "tofloatorzero" | "tofloat64orzero" | "to_float_or_zero" | "toint" | "to_int"
            | "tolong" | "tointorzero" | "to_int_or_zero" | "toint64orzero" | "toint32orzero"
            | "to_int32_or_zero" | "abs" | "round" | "floor" | "ceil" | "ceiling" | "sqrt"
            | "pow" | "exp" | "ln" | "log" => PlusOperand::Number,
            _ => PlusOperand::Unknown,
        },
    }
}

/// NAN-4303: whether `expr` yields text by the same operand-type inference
/// [`string_plus_sql`] uses to choose concatenation (so the String typing of
/// an eval output matches the SQL emitted for it).
pub(super) fn expression_yields_text(gen: &ClickHouseSqlGenerator, expr: &EvalExpression) -> bool {
    plus_operand(gen, expr, None) == PlusOperand::Text
}

/// NAN-4303: `+` with a string operand concatenates, as in the familiar pipe
/// languages: `"a" + "b"` is `"ab"`, `user + "@corp"` and `"port " + 443`
/// join text. Number + number stays a numeric add. Before, `+` always cast
/// both sides to Float64, so a string operand failed the whole search
/// (`Code: 43 … Float64 + String`).
///
/// The operation is chosen from the static operand types. An operand with no
/// static type (a stage alias, a rex capture) keeps the numeric add, which
/// never errors (a non-numeric value is NULL) and keeps `stats sum(a) as x,
/// sum(b) as y | eval t = x + y | sort -t` numeric. A NULL operand makes the
/// result NULL either way.
fn string_plus_sql(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
    raw_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if op != BinaryOperator::Add
        || (plus_operand(gen, left, field_override) != PlusOperand::Text
            && plus_operand(gen, right, field_override) != PlusOperand::Text)
    {
        return Ok(None);
    }
    Ok(Some(format!("concat(toString({}), toString({}))", raw_side(left)?, raw_side(right)?)))
}

/// Convert strftime format codes to ClickHouse formatDateTime codes
/// https://clickhouse.com/docs/en/sql-reference/functions/date-time-functions#formatdatetime
fn convert_strftime_to_clickhouse(format: &str) -> String {
    let mut result = String::new();
    let mut chars = format.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '%' {
            if let Some(&next) = chars.peek() {
                chars.next(); // consume the format character
                match next {
                    // Day
                    'a' => result.push_str("%a"), // Abbreviated weekday name (Mon)
                    'A' => result.push_str("%W"), // Full weekday name (Monday) - ClickHouse uses %W
                    'd' => result.push_str("%d"), // Day of month (01-31)
                    'e' => result.push_str("%e"), // Day of month (1-31)
                    'j' => result.push_str("%j"), // Day of year (001-366)
                    'w' => result.push_str("%w"), // Weekday as number (0-6, Sunday=0)

                    // Month
                    'b' | 'h' => result.push_str("%b"), // Abbreviated month name (Jan)
                    'B' => result.push_str("%M"), // Full month name (January) - ClickHouse uses %M
                    'm' => result.push_str("%m"), // Month (01-12)

                    // Year
                    'y' => result.push_str("%y"), // Year without century (00-99)
                    'Y' => result.push_str("%Y"), // Year with century (2024)
                    'C' => result.push_str("%C"), // Century

                    // Time
                    'H' => result.push_str("%H"), // Hour 24-hour (00-23)
                    'I' => result.push_str("%I"), // Hour 12-hour (01-12)
                    // ClickHouse %M is the month NAME; minutes are %i.
                    'M' => result.push_str("%i"), // Minute (00-59)
                    'S' => result.push_str("%S"), // Second (00-59)
                    'p' => result.push_str("%p"), // AM/PM

                    // Combined
                    'c' => result.push_str("%c"), // Date and time
                    'x' => result.push_str("%F"), // Date (YYYY-MM-DD)
                    'X' => result.push_str("%T"), // Time (HH:MM:SS)
                    'F' => result.push_str("%F"), // ISO date (YYYY-MM-DD)
                    'T' => result.push_str("%T"), // ISO time (HH:MM:SS)
                    'R' => result.push_str("%R"), // Time HH:MM

                    // Timezone
                    'z' => result.push_str("%z"), // Timezone offset
                    'Z' => result.push_str("%Z"), // Timezone name

                    // Literal %
                    '%' => result.push('%'),

                    // Unsupported - pass through as-is
                    _ => {
                        result.push('%');
                        result.push(next);
                    }
                }
            } else {
                result.push('%');
            }
        } else {
            result.push(ch);
        }
    }

    result
}

/// A strftime-style format argument rendered as a ClickHouse string literal:
/// the RAW AST literal, converted to ClickHouse `formatDateTime` codes, then
/// escaped with [`crate::sql_hygiene::string_literal`]. Returns `None` when the
/// argument is not a string literal (the caller rejects it).
///
/// Byte-identical to the old strip-and-rewrap output for every literal:
/// conversion only rewrites `%X` pairs (unknown pairs pass through), and
/// escaping only touches `\` and `'`, so the two steps commute.
fn strftime_format_literal_sql(arg: &EvalExpression) -> Option<String> {
    match arg {
        EvalExpression::Literal(Value::String(raw)) => Some(crate::sql_hygiene::string_literal(
            &convert_strftime_to_clickhouse(raw),
        )),
        _ => None,
    }
}

// Helper function to get field SQL expression
fn field_to_sql_expr(field: &str, gen: &ClickHouseSqlGenerator) -> (String, bool) {
    super::field_to_sql_expr(field, gen)
}

/// Convert eval expression to SQL
pub(crate) fn eval_expression_to_sql(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
) -> Result<String, SqlGenError> {
    eval_expression_to_sql_inner(gen, expr, false, None)
}

fn scalar_min_max_to_sql(name: &str, arg_sqls: &[String]) -> Result<String, SqlGenError> {
    match (name.to_ascii_lowercase().as_str(), arg_sqls) {
        ("min", []) => Err(SqlGenError::InvalidQuery(
            "min() requires at least 1 argument".into(),
        )),
        ("max", []) => Err(SqlGenError::InvalidQuery(
            "max() requires at least 1 argument".into(),
        )),
        ("min" | "max", [arg]) => Ok(arg.clone()),
        ("min", args) => Ok(format!("least({})", args.join(", "))),
        ("max", args) => Ok(format!("greatest({})", args.join(", "))),
        _ => unreachable!("caller only passes min/max"),
    }
}

/// Convert a pipeline expression to SQL while preserving upstream-computed
/// types. Raw event fields retain the regular String -> Float64 safety casts,
/// while a downstream `where` after `stats` operates directly on typed aliases
/// so both numeric and ClickHouse DateTime subtraction keep their semantics.
pub(crate) fn typed_eval_expression_to_sql(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
) -> Result<String, SqlGenError> {
    typed_eval_expression_to_sql_inner(gen, expr, false, None)
}

/// Lower a typed eval expression while allowing one caller-owned namespace to
/// override field references. Ordinary fields and every function still flow
/// through the canonical, profile-aware eval generator.
#[doc(hidden)]
pub fn typed_eval_expression_to_sql_with_field_override(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    field_override: &EvalFieldOverride<'_>,
) -> Result<String, SqlGenError> {
    typed_eval_expression_to_sql_inner(gen, expr, false, Some(field_override))
}

fn typed_eval_expression_to_sql_inner(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    numeric_context: bool,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<String, SqlGenError> {
    // NAN-4917: guarded recursion point (one per expression level).
    crate::query::complexity::ensure_sufficient_stack(|| {
        with_eval_budget(|| {
            typed_eval_expression_to_sql_inner_unguarded(gen, expr, numeric_context, field_override)
        })
    })
}

fn typed_eval_expression_to_sql_inner_unguarded(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    numeric_context: bool,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<String, SqlGenError> {
    if let Some(sql) = datetime_operand_sql(gen, expr, numeric_context, field_override)? {
        return Ok(sql);
    }
    match expr {
        EvalExpression::Field(name) => {
            if let Some(sql) = field_override.and_then(|resolve| resolve(name, numeric_context)) {
                return Ok(sql);
            }
            if gen.is_upstream_computed_field(name) {
                Ok(field_to_sql_expr(name, gen).0)
            } else {
                eval_expression_to_sql_inner(gen, expr, numeric_context, field_override)
            }
        }
        EvalExpression::Literal(_) => {
            eval_expression_to_sql_inner(gen, expr, numeric_context, field_override)
        }
        EvalExpression::FunctionCall { name, args }
            if matches!(name.to_ascii_lowercase().as_str(), "min" | "max") =>
        {
            let arg_sqls = lower_args(args, |arg| {
                typed_eval_expression_to_sql_inner(gen, arg, numeric_context, field_override)
            })?;
            scalar_min_max_to_sql(name, &arg_sqls)
        }
        EvalExpression::FunctionCall { .. } => {
            eval_expression_to_sql_inner(gen, expr, false, field_override)
        }
        EvalExpression::BinaryOp { left, op, right } => {
            if let Some(sql) = string_plus_sql(gen, left, *op, right, field_override, |side| {
                typed_eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            let child_numeric_context = matches!(
                op,
                BinaryOperator::Add
                    | BinaryOperator::Sub
                    | BinaryOperator::Mul
                    | BinaryOperator::Div
                    | BinaryOperator::Mod
                    | BinaryOperator::Gt
                    | BinaryOperator::Lt
                    | BinaryOperator::Gte
                    | BinaryOperator::Lte
            );
            if let Some(sql) = datetime_difference_sql(gen, left, *op, right, field_override)? {
                return Ok(sql);
            }
            if let Some(sql) =
                array_field_predicate(gen, left, *op, right, field_override, |side| {
                    typed_eval_expression_to_sql_inner(gen, side, false, field_override)
                })?
            {
                return Ok(sql);
            }
            if let Some(sql) = regex_literal_comparison(left, *op, right, |side| {
                typed_eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            if let Some(sql) = string_literal_comparison(left, *op, right, |side| {
                typed_eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            if let Some(sql) = json_numeric_equality(gen, left, *op, right, field_override, |side| {
                typed_eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            let left_sql = typed_eval_expression_to_sql_inner(
                gen,
                left,
                child_numeric_context,
                field_override,
            )?;
            let right_sql = typed_eval_expression_to_sql_inner(
                gen,
                right,
                child_numeric_context,
                field_override,
            )?;
            match op {
                BinaryOperator::Contains => Ok(contains_sql(&left_sql, &right_sql)),
                BinaryOperator::Like => Ok(like_sql(&left_sql, &right_sql)),
                _ => {
                    let op_sql = match op {
                        BinaryOperator::Add => "+",
                        BinaryOperator::Sub => "-",
                        BinaryOperator::Mul => "*",
                        BinaryOperator::Div => "/",
                        BinaryOperator::Mod => "%",
                        BinaryOperator::Concat => "||",
                        BinaryOperator::Eq => "=",
                        BinaryOperator::Ne => "!=",
                        BinaryOperator::Gt => ">",
                        BinaryOperator::Lt => "<",
                        BinaryOperator::Gte => ">=",
                        BinaryOperator::Lte => "<=",
                        BinaryOperator::And => "AND",
                        BinaryOperator::Or => "OR",
                        BinaryOperator::Contains | BinaryOperator::Like => unreachable!(),
                    };
                    Ok(format!("({} {} {})", left_sql, op_sql, right_sql))
                }
            }
        }
    }
}
/// Eval functions whose result is a Date/DateTime.
fn is_datetime_function(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "now"
            | "today"
            | "relative_time"
            | "relativetime"
            | "from_epoch"
            | "fromepoch"
            | "date_add"
            | "dateadd"
            | "date_sub"
            | "datesub"
            | "date_trunc"
            | "datetrunc"
            | "timezone"
            | "at_timezone"
            | "to_timestamp"
            | "totimestamp"
            | "to_date"
            | "todate"
            | "time_bucket"
            | "timebucket"
            | "make_timestamp"
            | "maketimestamp"
            | "make_date"
            | "makedate"
    )
}

/// NAN-5427: a DateTime conversion that never throws on row data. Unlike
/// `toDateTimeOrNull` it also accepts DateTime/Date/numeric input, so it is
/// safe whatever the column type; an unparseable value or NaN/Inf becomes
/// NULL for that row. The cast goes through `DateTime64(3)` so a fractional
/// epoch (`epoch_ms / 1000`, `1700000000.5`) still converts: a direct
/// `accurateCastOrNull(x, 'DateTime')` rejects any non-integer number.
pub(crate) fn non_throwing_datetime_sql(arg: &str) -> String {
    format!("toDateTime(accurateCastOrNull({arg}, 'DateTime64(3)'))")
}

/// ClickHouse's longest input for `editDistance`; longer input throws
/// TOO_LARGE_STRING_SIZE and aborts the whole query.
const EDIT_DISTANCE_MAX_BYTES: u32 = 65_536;

/// NAN-5427: `editDistance` that yields NULL instead of throwing on an
/// oversized row value. `if` short-circuits, so the guarded call never runs.
fn guarded_edit_distance_sql(a: &str, b: &str) -> String {
    format!(
        "if(length({a}) > {EDIT_DISTANCE_MAX_BYTES} OR length({b}) > {EDIT_DISTANCE_MAX_BYTES}, \
         NULL, editDistance({a}, {b}))"
    )
}

/// Longest SQL one eval expression may expand to. Some functions repeat an
/// argument in their SQL (`edit_distance` four times), so nesting them
/// multiplies the text at every level (NAN-6307).
const MAX_EVAL_SQL_BYTES: usize = 4 * 1024 * 1024;
/// Most SQL text generated while lowering one eval expression, summed over
/// every sub-expression.
const MAX_EVAL_SQL_WORK_BYTES: usize = 256 * 1024 * 1024;
/// Most lowering steps for one eval expression. One pass over the largest
/// admitted query is far below this; only repeated passes reach it.
const MAX_EVAL_SQL_STEPS: usize = 1_000_000;

#[derive(Clone, Copy, Default)]
struct EvalBudget {
    depth: usize,
    steps: usize,
    bytes: usize,
}

thread_local! {
    static EVAL_BUDGET: std::cell::Cell<EvalBudget> =
        const { std::cell::Cell::new(EvalBudget { depth: 0, steps: 0, bytes: 0 }) };
}

fn too_complex() -> SqlGenError {
    SqlGenError::InvalidQuery(
        "This expression is too complex: its nested function calls expand to too much SQL. \
         Split it into several `eval` steps."
            .into(),
    )
}

/// Refuse SQL that repeats `sql` `copies` times when that alone passes
/// [`MAX_EVAL_SQL_BYTES`].
///
/// [`with_eval_budget`] sees a step's SQL only after it exists, so a function
/// that writes an argument once per LIST ITEM must ask here before it starts:
/// 500 copies of a 3 MiB argument is 1.5 GiB (NAN-6307).
fn check_repeated_sql(sql: &str, copies: usize) -> Result<(), SqlGenError> {
    if sql.len().saturating_mul(copies) > MAX_EVAL_SQL_BYTES {
        return Err(too_complex());
    }
    Ok(())
}

/// Lower a function's arguments, refusing once they are too long TOGETHER.
/// Each is within the budget on its own, but the function's SQL holds them all.
fn lower_args(
    args: &[EvalExpression],
    lower: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Vec<String>, SqlGenError> {
    let mut total = 0usize;
    let mut sqls = Vec::with_capacity(args.len());
    for arg in args {
        let sql = lower(arg)?;
        total = total.saturating_add(sql.len());
        if total > MAX_EVAL_SQL_BYTES {
            return Err(too_complex());
        }
        sqls.push(sql);
    }
    Ok(sqls)
}

/// Run one lowering step under the budget of the outermost expression on this
/// thread, so no nesting of functions can make the generator run or allocate
/// without bound.
fn with_eval_budget(
    lower: impl FnOnce() -> Result<String, SqlGenError>,
) -> Result<String, SqlGenError> {
    struct Leave;
    impl Drop for Leave {
        fn drop(&mut self) {
            EVAL_BUDGET.with(|b| {
                let mut now = b.get();
                now.depth = now.depth.saturating_sub(1);
                b.set(now);
            });
        }
    }
    let steps = EVAL_BUDGET.with(|b| {
        let mut now = b.get();
        if now.depth == 0 {
            now = EvalBudget::default();
        }
        now.depth += 1;
        now.steps += 1;
        b.set(now);
        now.steps
    });
    let _leave = Leave;
    if steps > MAX_EVAL_SQL_STEPS {
        return Err(too_complex());
    }
    let sql = lower()?;
    let bytes = EVAL_BUDGET.with(|b| {
        let mut now = b.get();
        now.bytes = now.bytes.saturating_add(sql.len());
        b.set(now);
        now.bytes
    });
    if sql.len() > MAX_EVAL_SQL_BYTES || bytes > MAX_EVAL_SQL_WORK_BYTES {
        return Err(too_complex());
    }
    Ok(sql)
}

/// Whether [`datetime_sql`] yields SQL for `expr`, without generating any.
///
/// Callers that only need the answer, or that need BOTH sides to be datetimes,
/// must ask here first. Generating a side and then throwing it away doubled
/// the work at every nesting level (NAN-6307).
fn is_datetime_valued(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> bool {
    let mut expr = expr;
    loop {
        match expr {
            EvalExpression::Field(name) => {
                return !(field_override.is_some_and(|resolve| resolve(name, false).is_some())
                    || gen.is_upstream_computed_field(name))
                    && field_to_sql_expr(name, gen).0
                        == field_to_sql_expr(gen.time_column(), gen).0;
            }
            EvalExpression::FunctionCall { name, .. } => return is_datetime_function(name),
            EvalExpression::BinaryOp {
                left,
                op: BinaryOperator::Add | BinaryOperator::Sub,
                right,
            } if matches!(**right, EvalExpression::Literal(Value::Interval(..))) => expr = left,
            _ => return false,
        }
    }
}

/// The DateTime SQL of a datetime-valued expression, or `None`: the event
/// time column, a datetime function, or `<datetime> ± INTERVAL …`.
fn datetime_sql(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<Option<String>, SqlGenError> {
    if !is_datetime_valued(gen, expr, field_override) {
        return Ok(None);
    }
    match expr {
        EvalExpression::Field(name) => Ok(Some(field_to_sql_expr(name, gen).0)),
        EvalExpression::FunctionCall { name, args } if is_datetime_function(name) => {
            eval_function_to_sql(gen, name, args, field_override).map(Some)
        }
        EvalExpression::BinaryOp {
            left,
            op: op @ (BinaryOperator::Add | BinaryOperator::Sub),
            right,
        } if matches!(**right, EvalExpression::Literal(Value::Interval(..))) => {
            let Some(base) = datetime_sql(gen, left, field_override)? else {
                return Ok(None);
            };
            let interval = eval_expression_to_sql_inner(gen, right, false, field_override)?;
            let op = if matches!(op, BinaryOperator::Add) { "+" } else { "-" };
            Ok(Some(format!("({base} {op} {interval})")))
        }
        _ => Ok(None),
    }
}

/// NAN-3329: a datetime operand of arithmetic or an ordering comparison is
/// epoch SECONDS as Float64 (Splunk `_time` semantics, the unit of
/// `epoch(time)`, millisecond fraction kept), on BOTH sides: `time - 1000`,
/// `now() - time` and `time > now() - INTERVAL 1 HOUR` all compare numbers.
/// The string cast made `time - 1000` NULL; casting only `time` made
/// `now() - time` a DateTime. Outside numeric context the value stays a
/// DateTime (`eval t = now() - INTERVAL 1 HOUR`).
fn datetime_operand_sql(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    numeric_context: bool,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<Option<String>, SqlGenError> {
    // A bare field outside numeric context keeps its ordinary path.
    if !numeric_context && matches!(expr, EvalExpression::Field(_)) {
        return Ok(None);
    }
    Ok(datetime_sql(gen, expr, field_override)?.map(|sql| {
        if numeric_context {
            format!("toFloat64(toDateTime64({sql}, 3, 'UTC'))")
        } else {
            sql
        }
    }))
}

/// NAN-3382: `<datetime> - <datetime>` (`now() - time`, the `_time` /
/// `timestamp` aliases, `<datetime> ± INTERVAL`) is the elapsed time in whole
/// seconds, an Int64. The difference is taken in integer milliseconds so a
/// Float64 rounding error can never drop a second; floor keeps a negative
/// (future) difference monotonic. `<datetime> - <number>` stays epoch
/// seconds (NAN-3329).
fn datetime_difference_sql(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<Option<String>, SqlGenError> {
    if op != BinaryOperator::Sub
        || !is_datetime_valued(gen, left, field_override)
        || !is_datetime_valued(gen, right, field_override)
    {
        return Ok(None);
    }
    let Some(left_sql) = datetime_sql(gen, left, field_override)? else {
        return Ok(None);
    };
    let Some(right_sql) = datetime_sql(gen, right, field_override)? else {
        return Ok(None);
    };
    Ok(Some(format!(
        "toInt64(floor((toUnixTimestamp64Milli(toDateTime64({left_sql}, 3, 'UTC')) - \
         toUnixTimestamp64Milli(toDateTime64({right_sql}, 3, 'UTC'))) / 1000))"
    )))
}

/// Convert eval expression to SQL, optionally casting for numeric context
fn eval_expression_to_sql_inner(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    numeric_context: bool,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<String, SqlGenError> {
    // NAN-4917: guarded recursion point (one per expression level).
    crate::query::complexity::ensure_sufficient_stack(|| {
        with_eval_budget(|| {
            eval_expression_to_sql_inner_unguarded(gen, expr, numeric_context, field_override)
        })
    })
}

fn eval_expression_to_sql_inner_unguarded(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    numeric_context: bool,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<String, SqlGenError> {
    if let Some(sql) = datetime_operand_sql(gen, expr, numeric_context, field_override)? {
        return Ok(sql);
    }
    match expr {
        EvalExpression::Field(name) => {
            if let Some(sql) = field_override.and_then(|resolve| resolve(name, numeric_context)) {
                return Ok(sql);
            }
            let (sql_expr, _needs_alias) = field_to_sql_expr(name, gen);
            if numeric_context && gen.is_upstream_computed_field(name) {
                // NAN-3329: a stage column may hold a time (`streamstats
                // last(time) as prev_time`); its string form is not a number,
                // so read it as epoch seconds too (`time - prev_time`).
                return Ok(format!(
                    "coalesce(toFloat64OrNull(toString({sql_expr})), toFloat64(parseDateTime64BestEffortOrNull(toString({sql_expr}), 3, 'UTC')))"
                ));
            }
            if numeric_context {
                // In numeric context (comparisons, arithmetic), cast field to Float64
                // This handles fields extracted from JSON as strings
                // toFloat64OrNull returns NULL for non-numeric strings (safer than OrZero)
                // We use assumeNotNull to handle the NULL case, defaulting to 0
                Ok(format!("toFloat64OrNull(toString({}))", sql_expr))
            } else {
                Ok(sql_expr)
            }
        }
        EvalExpression::Literal(value) => Ok(match value {
            Value::String(s) => crate::sql_hygiene::string_literal(s),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
            Value::Ip(ip) => format!("'{}'", ip),
            Value::Regex(pattern) => format!("'{}'", escape_regex_pattern(pattern)),
            Value::Interval(duration, unit) => {
                let seconds = duration.as_secs();
                match unit {
                    IntervalUnit::Microsecond => {
                        format!("INTERVAL {} MICROSECOND", seconds * 1_000_000)
                    }
                    IntervalUnit::Millisecond => {
                        format!("INTERVAL {} MILLISECOND", seconds * 1_000)
                    }
                    IntervalUnit::Second => format!("INTERVAL {} SECOND", seconds),
                    IntervalUnit::Minute => format!("INTERVAL {} MINUTE", seconds / 60),
                    IntervalUnit::Hour => format!("INTERVAL {} HOUR", seconds / 3600),
                    IntervalUnit::Day => format!("INTERVAL {} DAY", seconds / 86400),
                    IntervalUnit::Week => format!("INTERVAL {} WEEK", seconds / 604800),
                    IntervalUnit::Month => format!("INTERVAL {} MONTH", seconds / 2592000),
                    IntervalUnit::Year => format!("INTERVAL {} YEAR", seconds / 31536000),
                }
            }
        }),
        EvalExpression::BinaryOp { left, op, right } => {
            if let Some(sql) = string_plus_sql(gen, left, *op, right, field_override, |side| {
                eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            let is_numeric_op = matches!(
                op,
                BinaryOperator::Add
                    | BinaryOperator::Sub
                    | BinaryOperator::Mul
                    | BinaryOperator::Div
                    | BinaryOperator::Mod
                    | BinaryOperator::Gt
                    | BinaryOperator::Lt
                    | BinaryOperator::Gte
                    | BinaryOperator::Lte
            );

            if let Some(sql) = datetime_difference_sql(gen, left, *op, right, field_override)? {
                return Ok(sql);
            }
            if let Some(sql) =
                array_field_predicate(gen, left, *op, right, field_override, |side| {
                    eval_expression_to_sql_inner(gen, side, false, field_override)
                })?
            {
                return Ok(sql);
            }
            if let Some(sql) = regex_literal_comparison(left, *op, right, |side| {
                eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            if let Some(sql) = enum_label_comparison(gen, left, *op, right, |side| {
                eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            if let Some(sql) =
                bool_literal_comparison(gen, left, *op, right, field_override, |side| {
                    eval_expression_to_sql_inner(gen, side, false, field_override)
                })?
            {
                return Ok(sql);
            }
            if let Some(sql) = string_literal_comparison(left, *op, right, |side| {
                eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            if let Some(sql) = json_numeric_equality(gen, left, *op, right, field_override, |side| {
                eval_expression_to_sql_inner(gen, side, false, field_override)
            })? {
                return Ok(sql);
            }
            let left_sql = eval_expression_to_sql_inner(gen, left, is_numeric_op, field_override)?;
            let right_sql =
                eval_expression_to_sql_inner(gen, right, is_numeric_op, field_override)?;

            let op_sql = match op {
                BinaryOperator::Add => "+",
                BinaryOperator::Sub => "-",
                BinaryOperator::Mul => "*",
                BinaryOperator::Div => "/",
                BinaryOperator::Mod => "%",
                BinaryOperator::Concat => "||", // ClickHouse also supports ||
                BinaryOperator::Eq => "=",
                BinaryOperator::Ne => "!=",
                BinaryOperator::Gt => ">",
                BinaryOperator::Lt => "<",
                BinaryOperator::Gte => ">=",
                BinaryOperator::Lte => "<=",
                BinaryOperator::And => "AND",
                BinaryOperator::Or => "OR",
                BinaryOperator::Contains | BinaryOperator::Like => "",
            };

            match op {
                BinaryOperator::Contains => Ok(contains_sql(&left_sql, &right_sql)),
                BinaryOperator::Like => Ok(like_sql(&left_sql, &right_sql)),
                _ => Ok(format!("({} {} {})", left_sql, op_sql, right_sql)),
            }
        }
        EvalExpression::FunctionCall { name, args } => {
            eval_function_to_sql(gen, name, args, field_override)
        }
    }
}

/// An IP predicate that is false (never NULL, never a query error) for a
/// missing or non-IP value. `isIPAddressInRange` throws CANNOT_PARSE_TEXT on
/// a non-IP string, which failed the whole search when one event carried a
/// hostname in an IP field; the old `length(x) > 0` guard only caught ''.
/// The Rust post-processing evaluator implements the same.
fn guarded_ip_predicate(ip: &str, predicate: &str) -> String {
    format!(
        "ifNull((isIPv4String(toString({ip})) OR isIPv6String(toString({ip}))) AND ({predicate}), 0)"
    )
}

/// NAN-5426: whether an eval argument is an `Array(T)`, so `reverse` keeps
/// element order semantics for it: a physical array column / array stage
/// column, an eval variable assigned an array (upstream or earlier in the
/// same `eval`), or a call to an array-returning multivalue function.
pub(crate) fn is_array_valued(
    gen: &ClickHouseSqlGenerator,
    expr: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> bool {
    match expr {
        EvalExpression::FunctionCall { name, args } => match name.to_lowercase().as_str() {
            "split" | "mvappend" | "mvdedup" | "mvsort" | "mvfilter" | "mvrange" | "mvzip" => {
                true
            }
            // `reverse` keeps its argument's type.
            "reverse" => args
                .first()
                .is_some_and(|arg| is_array_valued(gen, arg, field_override)),
            _ => false,
        },
        EvalExpression::Field(name)
            if field_override.is_none_or(|resolve| resolve(name, false).is_none())
                && gen.is_upstream_eval_array(name) =>
        {
            true
        }
        _ => array_subject(gen, expr, field_override).is_some(),
    }
}

/// The array leaf a predicate subject names, if any: a raw event field the
/// schema types `Array(T)` (OCSF repeated leaves such as
/// `module.file.signatures.state`), never an eval/stats alias.
fn array_subject<'e>(
    gen: &ClickHouseSqlGenerator,
    expr: &'e EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Option<&'e str> {
    let EvalExpression::Field(name) = expr else {
        return None;
    };
    if field_override.is_some_and(|resolve| resolve(name, false).is_some()) {
        return None;
    }
    // NAN-5350: a column an upstream `table`/`rename` projected an array into
    // is a real `Array(T)` stage column, whatever it was read from.
    if gen.upstream_array(name).is_some() {
        return Some(name.as_str());
    }
    if gen.is_upstream_computed_field(name) {
        return None;
    }
    // Same test as a `stats … by` array field (NAN-4295): a physical
    // `Array(T)` column, not an upstream stage's column or a JSON-tail read.
    gen.stats_by_field_is_array(name).then_some(name.as_str())
}

/// A comparison between an `Array(T)` field and a scalar in eval / `if()` /
/// `risk` (multivalue semantics, the same as `| where`):
///
/// - `f = x`, `f = /re/`, `f CONTAINS x`, `f LIKE p`, `f > n`: true when ANY
///   element satisfies it (`arrayExists`);
/// - `f != x`, `f != /re/`: true when NO element equals / matches, so
///   `f != x` is exactly `NOT (f = x)` over the same rows.
///
/// Before this, eval compared the stringified array (`"['Valid']"`) with the
/// scalar, which never matched (or, before NAN-3041, was a ClickHouse type
/// error the search API surfaced as a 503).
fn array_field_predicate(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(
        op,
        BinaryOperator::Eq
            | BinaryOperator::Ne
            | BinaryOperator::Contains
            | BinaryOperator::Like
            | BinaryOperator::Gt
            | BinaryOperator::Lt
            | BinaryOperator::Gte
            | BinaryOperator::Lte
    ) {
        return Ok(None);
    }
    // The array may sit on either side of a symmetric operator; CONTAINS/LIKE
    // and the ordered comparisons read `array OP scalar` only.
    let (array_expr, scalar) = match (
        array_subject(gen, left, field_override),
        array_subject(gen, right, field_override),
    ) {
        (Some(_), Some(_)) => return Ok(None),
        (Some(_), None) => (left, right),
        (None, Some(_)) if matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) => (right, left),
        (None, Some(_)) => return Ok(None),
        (None, None) => return Ok(None),
    };
    let array_sql = lower_side(array_expr)?;
    let element = "toString(x)";
    let exists = |predicate: String| format!("arrayExists(x -> {predicate}, {array_sql})");
    let sql = match (op, scalar) {
        (
            BinaryOperator::Eq | BinaryOperator::Ne,
            EvalExpression::Literal(Value::Regex(pattern)),
        ) => {
            // NAN-4943: the canonical regex classification per element.
            exists(super::search_expr::regex_predicate_sql(element, pattern, false)?)
        }
        (BinaryOperator::Eq | BinaryOperator::Ne, EvalExpression::Literal(literal)) => {
            let needle = match literal {
                Value::String(text) => super::ch_lower(text),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string().to_lowercase(),
            };
            exists(format!(
                "lower({element}) = '{}'",
                super::escape_string(&needle)
            ))
        }
        (BinaryOperator::Eq | BinaryOperator::Ne, other) => {
            let other_sql = lower_side(other)?;
            exists(format!("lower({element}) = lower(toString({other_sql}))"))
        }
        (BinaryOperator::Contains, other) => {
            let other_sql = lower_side(other)?;
            exists(contains_sql("x", &other_sql))
        }
        (BinaryOperator::Like, other) => {
            let other_sql = lower_side(other)?;
            exists(like_sql("x", &other_sql))
        }
        (_, other) => {
            let op_sql = match op {
                BinaryOperator::Gt => ">",
                BinaryOperator::Lt => "<",
                BinaryOperator::Gte => ">=",
                _ => "<=",
            };
            let other_sql = lower_side(other)?;
            exists(format!(
                "toFloat64OrNull({element}) {op_sql} toFloat64OrNull(toString({other_sql}))"
            ))
        }
    };
    Ok(Some(if op == BinaryOperator::Ne {
        format!("(NOT {sql})")
    } else {
        format!("({sql})")
    }))
}

/// `CONTAINS` in eval / `if()` (NAN-3041): case-insensitive substring, the
/// same semantics as `| where f CONTAINS "x"` and search. It used to be
/// `position()`, which is case-SENSITIVE, so a rule condition
/// `command_line CONTAINS "IEX"` silently missed `iex`.
///
/// NAN-4943: a string-literal needle goes through the single nPL lowercase
/// match, `ci_like` (`lower(..) LIKE '%needle%'`, `%`/`_`/`\` literal). An
/// expression needle lowers both sides the same way (ClickHouse `lower()`,
/// ASCII only), so the result never depends on which side is a literal.
fn contains_sql(haystack: &str, needle: &str) -> String {
    match sql_string_literal_body(needle) {
        Some(body) => format!(
            "({})",
            super::ci_like(
                &format!("toString({haystack})"),
                &format!("%{}%", super::escape_like_pattern(body)),
                false
            )
        ),
        None => format!(
            "(position(lower(toString({haystack})), lower(toString({needle}))) > 0)"
        ),
    }
}

/// `LIKE` / `like()` in eval (NAN-3041): case-insensitive, the same as the
/// `| where f LIKE "…"` comparator. NAN-4943: a literal pattern goes through
/// `ci_like` (its `%`/`_` stay wildcards); an expression pattern is lowered
/// with ClickHouse `lower()` on both sides.
fn like_sql(value: &str, pattern: &str) -> String {
    match sql_string_literal_body(pattern) {
        Some(body) => format!("({})", super::ci_like(&format!("toString({value})"), body, false)),
        None => format!("(lower(toString({value})) LIKE lower(toString({pattern})))"),
    }
}

/// The text between the quotes when `sql` is exactly ONE single-quoted SQL
/// string literal as `escape_string` renders it (`\` escapes, `''` allowed),
/// else `None` (a column, a function call, a concatenation, …).
fn sql_string_literal_body(sql: &str) -> Option<&str> {
    // sql-lint: allow(the body is grammar-checked below and only reused as an already-escaped literal body)
    let body = sql.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '\'' => {
                // Only a doubled quote may appear inside the literal.
                if chars.next() != Some('\'') {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(body)
}

/// `f = /re/[i]` / `f != /re/` in eval (NAN-3041). A regex literal on either
/// side of `=`/`==`/`!=` is a regex match, as it is in `| where f=/re/`. The
/// old lowering compared the field to the pattern TEXT (`f = '(?i)re'`), so
/// the condition never matched. Like `where`, the match is case-insensitive
/// with or without the `/i` flag; `match(f, "re")` stays the case-sensitive,
/// explicit form.
fn regex_literal_comparison(
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return Ok(None);
    }
    let (subject, pattern) = match (left, right) {
        (subject, EvalExpression::Literal(Value::Regex(pattern)))
        | (EvalExpression::Literal(Value::Regex(pattern)), subject) => (subject, pattern),
        _ => return Ok(None),
    };
    // NAN-4943: the canonical regex classification — a literal regex is the
    // nPL lowercase match, anything else a case-insensitive RE2 match.
    let subject_sql = lower_side(subject)?;
    let matched = super::search_expr::regex_predicate_sql(&format!("toString({subject_sql})"), pattern, false)?;
    Ok(Some(if op == BinaryOperator::Ne {
        format!("(NOT ({matched}))")
    } else {
        format!("({matched})")
    }))
}

/// `f = "label"` in eval where `f` resolves to a fixed-table enum-int column
/// (NAN-5348: `if(protocol="udp", …)`, `status_id="failure"`): compare the
/// int, as the search term and `| where` do. The case-insensitive string fold
/// below would emit `lower(toString(<int>)) = 'udp'`, which never matches.
/// Numeric strings and pipeline-computed names keep the generic paths.
fn enum_label_comparison(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return Ok(None);
    }
    let (subject, field, label) = match (left, right) {
        (subject @ EvalExpression::Field(f), EvalExpression::Literal(Value::String(l)))
        | (EvalExpression::Literal(Value::String(l)), subject @ EvalExpression::Field(f)) => {
            (subject, f, l)
        }
        _ => return Ok(None),
    };
    if label.parse::<f64>().is_ok()
        || gen.is_computed_field(field)
        || gen.is_upstream_computed_field(field)
    {
        return Ok(None);
    }
    let Some(crate::schema::EnumIntMapping::Values(labels)) = gen.profile.enum_int_mapping(field)
    else {
        return Ok(None);
    };
    let id = super::enum_values_literal_sql(field, labels, label)?;
    let subject_sql = lower_side(subject)?;
    Ok(Some(format!(
        "({subject_sql} {} {id})",
        if op == BinaryOperator::Eq { "=" } else { "!=" }
    )))
}

/// P1-12 & 3.7: Symmetric boolean comparisons in `eval` / `if()` / `case()`.
///
/// - A schema `FieldType::Boolean` column (OCSF `Bool` such as `is_mfa`, or UDM `UInt8` such as
///   `mfa_used` / `ioc_matched`) compared against `"true"`/`"false"` or `true`/`false` compares
///   directly as `1`/`0`, NEVER `lower(col)` (ClickHouse Code 43 on `Bool`) and NEVER
///   `lower(toString(u8_col)) = 'true'` (which is `'1' = 'true'` -> false on UDM).
/// - A `Value::Bool(b)` literal compared against a String / JSON-tail / dynamic expression
///   compares via `lower(toString(subject)) = 'true'/'false'` instead of `<String> = 1`
///   (ClickHouse `NO_COMMON_TYPE` crash), matching both JSON booleans and `"true"`/`"false"` strings.
fn bool_literal_comparison(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return Ok(None);
    }
    let op_sql = if op == BinaryOperator::Eq { "=" } else { "!=" };
    let field_is_schema_bool = |name: &str| -> bool {
        if gen.is_computed_field(name)
            || gen.is_upstream_computed_field(name)
            || field_override.is_some_and(|resolve| resolve(name, false).is_some())
        {
            return false;
        }
        let canon = gen.canonicalize_field(name);
        // Gate numeric `= 1`/`= 0` strictly on ExplicitColumn booleans; unpromoted OCSF
        // `boolean_t` JsonPath fields extract as `'true'`/`'false'` Strings (avoiding CH Code 386).
        match gen.profile.resolve(canon.as_ref()) {
            crate::schema::FieldResolution::ExplicitColumn(col) => {
                gen.profile.field_type(canon.as_ref()) == Some(crate::schema::FieldType::Boolean)
                    || gen.profile.field_type(&col) == Some(crate::schema::FieldType::Boolean)
                    || super::is_boolean_field(canon.as_ref())
                    || super::is_boolean_field(&col)
            }
            _ => false,
        }
    };

    // Case 1: Schema boolean field compared against `"true"` / `"false"` string literal.
    if let (subject @ EvalExpression::Field(name), EvalExpression::Literal(Value::String(s)))
    | (EvalExpression::Literal(Value::String(s)), subject @ EvalExpression::Field(name)) =
        (left, right)
    {
        if field_is_schema_bool(name) {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("true") {
                let subject_sql = lower_side(subject)?;
                return Ok(Some(format!("({subject_sql} {op_sql} 1)")));
            }
            if trimmed.eq_ignore_ascii_case("false") {
                let subject_sql = lower_side(subject)?;
                return Ok(Some(format!("({subject_sql} {op_sql} 0)")));
            }
        }
    }

    // Case 2: Any non-literal expression compared against a `Value::Bool(b)` literal.
    let (subject, b) = match (left, right) {
        (EvalExpression::Literal(_), EvalExpression::Literal(_)) => return Ok(None),
        (subject, EvalExpression::Literal(Value::Bool(b)))
        | (EvalExpression::Literal(Value::Bool(b)), subject) => (subject, *b),
        _ => return Ok(None),
    };
    let subject_sql = lower_side(subject)?;
    if let EvalExpression::Field(name) = subject {
        if field_is_schema_bool(name)
            || (!gen.is_computed_field(name)
                && !gen.is_upstream_computed_field(name)
                && field_override.is_none_or(|resolve| resolve(name, false).is_none())
                && gen.profile.is_numeric_field(gen.canonicalize_field(name).as_ref()))
        {
            let int_lit = if b { 1 } else { 0 };
            return Ok(Some(format!("({subject_sql} {op_sql} {int_lit})")));
        }
    }
    let bool_str = if b { "true" } else { "false" };
    Ok(Some(format!(
        "(lower(toString({subject_sql})) {op_sql} '{bool_str}')"
    )))
}

/// NAN-5895: `==` / `!=` between an untyped JSON path (`unmapped.x`) and a
/// numeric literal compares numbers. The path's value is its text, and a bare
/// `<String> = 5` was a ClickHouse NO_COMMON_TYPE error; the ordered
/// comparisons already cast (numeric context). A value that is no number gives
/// NULL, as `| where unmapped.x=5` and the search term do.
fn json_numeric_equality(
    gen: &ClickHouseSqlGenerator,
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    field_override: Option<&EvalFieldOverride<'_>>,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return Ok(None);
    }
    let (subject, number) = match (left, right) {
        (EvalExpression::Field(name), number @ EvalExpression::Literal(Value::Number(_)))
        | (number @ EvalExpression::Literal(Value::Number(_)), EvalExpression::Field(name)) => (name, number),
        _ => return Ok(None),
    };
    if field_override.is_some_and(|resolve| resolve(subject, false).is_some())
        || !(gen.reads_event_json_path(subject) || gen.is_upstream_json_text(subject))
    {
        return Ok(None);
    }
    let subject_sql = lower_side(&EvalExpression::Field(subject.clone()))?;
    Ok(Some(format!(
        "(toFloat64OrNull(toString({subject_sql})) {} {})",
        if op == BinaryOperator::Eq { "=" } else { "!=" },
        lower_side(number)?
    )))
}

/// `f = "x"` / `f != "x"` in eval (NAN-3041): case-insensitive against a
/// quoted string, exactly like `| where f="x"` and the search term. A rule
/// could not move `process.name="WINWORD.EXE"` from `where` into `if()`
/// without it silently missing `winword.exe`. Only a comparison between an
/// expression and a string LITERAL is folded; field-to-field and numeric
/// comparisons keep their typed semantics.
fn string_literal_comparison(
    left: &EvalExpression,
    op: BinaryOperator,
    right: &EvalExpression,
    lower_side: impl Fn(&EvalExpression) -> Result<String, SqlGenError>,
) -> Result<Option<String>, SqlGenError> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return Ok(None);
    }
    let (subject, literal) = match (left, right) {
        (EvalExpression::Literal(_), EvalExpression::Literal(_)) => return Ok(None),
        (subject, EvalExpression::Literal(Value::String(literal)))
        | (EvalExpression::Literal(Value::String(literal)), subject) => (subject, literal),
        _ => return Ok(None),
    };
    let subject_sql = lower_side(subject)?;
    Ok(Some(format!(
        "(lower(toString({subject_sql})) {} '{}')",
        if op == BinaryOperator::Eq { "=" } else { "!=" },
        super::escape_string(&super::ch_lower(literal))
    )))
}

/// `in(expr, v1, v2, …)` — also the lowering of `expr IN (v1, v2, …)`
/// (NAN-3041). String members compare case-insensitively, exactly like
/// `| where f IN ("a", "b")`; all-numeric members compare as numbers.
fn in_sql(args: &[EvalExpression], arg_sqls: &[String]) -> Result<String, SqlGenError> {
    if arg_sqls.len() < 2 {
        return Err(SqlGenError::InvalidQuery(
            "in() requires a value and at least one candidate: in(field, \"a\", \"b\")".into(),
        ));
    }
    let subject = &arg_sqls[0];
    let members = &args[1..];
    let literal = |member: &EvalExpression| matches!(member, EvalExpression::Literal(_));
    if members.iter().all(literal) {
        let all_numeric = members
            .iter()
            .all(|member| matches!(member, EvalExpression::Literal(Value::Number(_))));
        if all_numeric {
            return Ok(format!("({subject} IN ({}))", arg_sqls[1..].join(", ")));
        }
        let lowered = members
            .iter()
            .map(|member| match member {
                EvalExpression::Literal(Value::String(s)) => {
                    format!("'{}'", super::escape_string(&super::ch_lower(s)))
                }
                EvalExpression::Literal(Value::Number(n)) => format!("'{n}'"),
                EvalExpression::Literal(Value::Bool(b)) => format!("'{b}'"),
                EvalExpression::Literal(Value::Ip(ip)) => format!("'{ip}'"),
                EvalExpression::Literal(other) => {
                    format!(
                        "'{}'",
                        super::escape_string(&other.to_string().to_lowercase())
                    )
                }
                _ => unreachable!("guarded by all(literal)"),
            })
            .collect::<Vec<_>>();
        return Ok(format!(
            "(lower(toString({subject})) IN ({}))",
            lowered.join(", ")
        ));
    }
    // Non-constant members: ClickHouse needs a constant IN set, so compare
    // pairwise (still case-insensitive for strings).
    check_repeated_sql(subject, members.len())?;
    let legs = arg_sqls[1..]
        .iter()
        .map(|member| format!("lower(toString({subject})) = lower(toString({member}))"))
        .collect::<Vec<_>>();
    Ok(format!("({})", legs.join(" OR ")))
}

/// The one SQL argument of a single-argument function, or a clear error.
fn single_arg<'a>(arg_sqls: &'a [String], name: &str) -> Result<&'a str, SqlGenError> {
    match arg_sqls {
        [arg] => Ok(arg),
        _ => Err(SqlGenError::InvalidQuery(format!(
            "{name}() requires 1 argument"
        ))),
    }
}

/// Convert eval function call to ClickHouse SQL
/// Supports security-focused helper functions for SIEM analysts
fn eval_function_to_sql(
    gen: &ClickHouseSqlGenerator,
    name: &str,
    args: &[EvalExpression],
    field_override: Option<&EvalFieldOverride<'_>>,
) -> Result<String, SqlGenError> {
    let arg_sqls = lower_args(args, |arg| {
        eval_expression_to_sql_inner(gen, arg, false, field_override)
    })?;

    match name.to_lowercase().as_str() {
        // ============================================================
        // String Functions
        // ============================================================
        "lower" | "tolower" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("lower() requires 1 argument".into()))?;
            Ok(format!("lower({})", arg))
        }
        "upper" | "toupper" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("upper() requires 1 argument".into()))?;
            Ok(format!("upper({})", arg))
        }
        "len" | "length" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("len() requires 1 argument".into()))?;
            Ok(format!("length({})", arg))
        }
        "substr" | "substring" => {
            // NAN-5426: character offsets (`substringUTF8`), not byte offsets.
            // The byte form split a multibyte character and returned invalid
            // UTF-8, which failed the whole response. `toString` keeps numeric,
            // FixedString and Enum inputs valid for the UTF-8 function.
            match arg_sqls.len() {
                2 => {
                    // ClickHouse substring is 1-indexed, but we accept 0-indexed
                    // Convert: substr(str, 0, len) -> substringUTF8(str, 1, len)
                    Ok(format!(
                        "substringUTF8(toString({}), {} + 1)",
                        arg_sqls[0], arg_sqls[1]
                    ))
                }
                3 => {
                    // Convert: substr(str, start, len) -> substringUTF8(str, start+1, len)
                    Ok(format!(
                        "substringUTF8(toString({}), {} + 1, {})",
                        arg_sqls[0], arg_sqls[1], arg_sqls[2]
                    ))
                }
                _ => Err(SqlGenError::InvalidQuery(
                    "substr() requires 2 or 3 arguments".into(),
                )),
            }
        }
        "replace" => {
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "replace() requires 3 arguments".into(),
                ));
            }
            Ok(format!(
                "replaceAll({}, {}, {})",
                arg_sqls[0], arg_sqls[1], arg_sqls[2]
            ))
        }
        "trim" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("trim() requires 1 argument".into()))?;
            Ok(format!("trimBoth({})", arg))
        }
        "ltrim" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("ltrim() requires 1 argument".into()))?;
            Ok(format!("trimLeft({})", arg))
        }
        "rtrim" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("rtrim() requires 1 argument".into()))?;
            Ok(format!("trimRight({})", arg))
        }
        "reverse" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("reverse() requires 1 argument".into()))?;
            // NAN-5426: an array (multivalue field, `split(...)`) reverses its
            // elements; text reverses by character, never by byte.
            if is_array_valued(gen, &args[0], field_override) {
                Ok(format!("reverse({})", arg))
            } else {
                Ok(format!("reverseUTF8(toString({}))", arg))
            }
        }
        "split" => {
            // ClickHouse: splitByString(separator, string)
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "split() requires 2 arguments".into(),
                ));
            }
            // Array functions reject Nullable input (every lean OCSF leaf is
            // Nullable): split a NULL to [] instead of failing the search.
            Ok(format!("splitByString({}, {})", arg_sqls[1], arg_sqls[0]))
        }
        "concat" => Ok(format!("concat({})", arg_sqls.join(", "))),

        // ============================================================
        // Encoding/Decoding Functions (Security Essential)
        // ============================================================
        "base64_encode" | "base64encode" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("base64_encode() requires 1 argument".into())
            })?;
            Ok(format!("base64Encode({})", arg))
        }
        "base64_decode" | "base64decode" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("base64_decode() requires 1 argument".into())
            })?;
            // NAN-3326: the non-throwing form. `base64Decode` aborts the whole
            // search on the first malformed value (truncated / mis-padded
            // PowerShell blobs are common); a hunter needs that row to yield
            // NULL and the rest to decode.
            // NAN-5426: decoded bytes are arbitrary; replace invalid UTF-8 so
            // one row cannot fail the whole response.
            Ok(format!("toValidUTF8(nullIf(tryBase64Decode(toString({arg})), ''))"))
        }
        "hex_encode" | "hexencode" | "tohex" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("hex_encode() requires 1 argument".into())
            })?;
            Ok(format!("hex({})", arg))
        }
        "hex_decode" | "hexdecode" | "fromhex" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("hex_decode() requires 1 argument".into())
            })?;
            // NAN-5426: see base64_decode.
            Ok(format!("toValidUTF8(unhex({}))", arg))
        }
        "url_encode" | "urlencode" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("url_encode() requires 1 argument".into())
            })?;
            Ok(format!("encodeURLComponent({})", arg))
        }
        "url_decode" | "urldecode" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("url_decode() requires 1 argument".into())
            })?;
            // NAN-5426: `%FF` decodes to a lone invalid byte; see base64_decode.
            Ok(format!("toValidUTF8(decodeURLComponent({}))", arg))
        }

        // ============================================================
        // Hashing Functions (Security Essential)
        // ============================================================
        "md5" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("md5() requires 1 argument".into()))?;
            Ok(format!("lower(hex(MD5({})))", arg))
        }
        "sha1" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("sha1() requires 1 argument".into()))?;
            Ok(format!("lower(hex(SHA1({})))", arg))
        }
        "sha256" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("sha256() requires 1 argument".into()))?;
            Ok(format!("lower(hex(SHA256({})))", arg))
        }

        // ============================================================
        // IP/Network Functions (Security Essential)
        // ============================================================
        "cidr_match" | "cidrmatch" => {
            // Check if IP is in CIDR range(s)
            // 2-arg form: cidrmatch(cidr, ip) — legacy nPL convention
            // Multi-arg form: cidr_match(ip, cidr1, cidr2, ...) — alternate convention
            if arg_sqls.len() == 2 {
                // NAN-2020: accept BOTH cidr_match(ip, cidr) (modern order) and
                // the legacy cidrmatch(cidr, ip). The CIDR is the argument that
                // contains '/'; the other is the IP. The previous branch hardcoded
                // the legacy (cidr, ip) order, so `cidr_match(src_ip, "10.0.0.0/8")`
                // emitted isIPAddressInRange('10.0.0.0/8', src_ip) — ClickHouse
                // then read the CIDR as the address (Code 60) and 500'd every
                // `where cidr_match(...)` / `if(cidr_match(...))`.
                let (ip, cidr) = if arg_sqls[0].contains('/') && !arg_sqls[1].contains('/') {
                    (&arg_sqls[1], &arg_sqls[0]) // legacy cidrmatch(cidr, ip)
                } else {
                    // modern cidr_match(ip, cidr) — also the default when neither
                    // or both args look like a CIDR (ip-first is the documented form)
                    (&arg_sqls[0], &arg_sqls[1])
                };
                Ok(guarded_ip_predicate(
                    ip,
                    &format!("isIPAddressInRange(toString({ip}), {cidr})"),
                ))
            } else if arg_sqls.len() > 2 {
                // Multi-CIDR: cidr_match(ip, cidr1, cidr2, ...) → OR chain
                let ip = &arg_sqls[0];
                check_repeated_sql(ip, arg_sqls.len())?;
                let checks: Vec<String> = arg_sqls[1..]
                    .iter()
                    .map(|cidr| format!("isIPAddressInRange(toString({ip}), {cidr})"))
                    .collect();
                Ok(guarded_ip_predicate(ip, &checks.join(" OR ")))
            } else {
                return Err(SqlGenError::InvalidQuery(
                    "cidr_match() requires at least 2 arguments".into(),
                ));
            }
        }
        "is_private_ip" | "isprivateip" | "is_rfc1918" => {
            // Check if IP is in private ranges (RFC1918)
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("is_private_ip() requires 1 argument".into())
            })?;
            Ok(guarded_ip_predicate(arg, &format!(
                "isIPAddressInRange(toString({arg}), '10.0.0.0/8') OR isIPAddressInRange(toString({arg}), '172.16.0.0/12') OR isIPAddressInRange(toString({arg}), '192.168.0.0/16')"
            )))
        }
        "is_public_ip" | "ispublicip" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("is_public_ip() requires 1 argument".into())
            })?;
            Ok(guarded_ip_predicate(arg, &format!(
                "NOT (isIPAddressInRange(toString({arg}), '10.0.0.0/8') OR isIPAddressInRange(toString({arg}), '172.16.0.0/12') OR isIPAddressInRange(toString({arg}), '192.168.0.0/16') OR isIPAddressInRange(toString({arg}), '127.0.0.0/8'))"
            )))
        }
        "is_loopback" | "isloopback" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("is_loopback() requires 1 argument".into())
            })?;
            Ok(guarded_ip_predicate(
                arg,
                &format!("isIPAddressInRange(toString({arg}), '127.0.0.0/8')"),
            ))
        }
        "ipv4_to_int" | "ip_to_int" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("ipv4_to_int() requires 1 argument".into())
            })?;
            // Invalid input is 0, never a query error.
            Ok(format!("IPv4StringToNumOrDefault(toString({}))", arg))
        }
        "int_to_ipv4" | "int_to_ip" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("int_to_ipv4() requires 1 argument".into())
            })?;
            Ok(format!("IPv4NumToString({})", arg))
        }

        // ============================================================
        // Domain/URL Extraction Functions (Security Essential)
        // ============================================================
        "extract_domain" | "extractdomain" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_domain() requires 1 argument".into())
            })?;
            Ok(format!("domain({})", arg))
        }
        "extract_tld" | "extracttld" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_tld() requires 1 argument".into())
            })?;
            Ok(format!("topLevelDomain({})", arg))
        }
        "extract_path" | "extractpath" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_path() requires 1 argument".into())
            })?;
            Ok(format!("path({})", arg))
        }
        "extract_protocol" | "extractprotocol" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_protocol() requires 1 argument".into())
            })?;
            Ok(format!("protocol({})", arg))
        }
        "extract_query_string" | "extractquerystring" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_query_string() requires 1 argument".into())
            })?;
            Ok(format!("queryString({})", arg))
        }

        // ============================================================
        // Security-Specific Functions
        // ============================================================
        "defang" => {
            // Defang URLs/IPs for safe sharing
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("defang() requires 1 argument".into()))?;
            Ok(format!(
                    "replaceAll(replaceAll(replaceAll({}, 'http', 'hxxp'), '.', '[.]'), '://', '[://]')",
                    arg
                ))
        }
        "refang" => {
            // Refang defanged URLs/IPs
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("refang() requires 1 argument".into()))?;
            Ok(format!(
                    "replaceAll(replaceAll(replaceAll({}, 'hxxp', 'http'), '[.]', '.'), '[://]', '://')",
                    arg
                ))
        }
        "entropy" => {
            // Shannon entropy over the character array of the argument:
            //   H = -Σ p(c) * log2(p(c)) for each distinct character c.
            // extractAll(str, '.') splits into individual characters (regex . = any char);
            // arrayReduce applies ClickHouse's `entropy` aggregate over that array in
            // one pass. Must stay INLINE (no subquery): an earlier scalar-subquery form
            // failed Code 48 on real columns because the column could not be correlated
            // into the derived table (NAN-1144). The previous inline lowering recomputed
            // countEqual per distinct character — O(chars × distinct) array traversals
            // per row, ~17GiB attempted at 4.1M rows (NAN-1632 3.1). Equivalence
            // verified on real data incl. empty/single-char/unicode inputs (fp noise
            // ≤4.44e-16); empty strings yield 0 (entropy over an empty array).
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("entropy() requires 1 argument".into()))?;
            Ok(format!("arrayReduce('entropy', extractAll({}, '.'))", arg))
        }

        // ============================================================
        // Time Functions
        // ============================================================
        "now" => Ok("now()".to_string()),
        "strftime" | "to_char" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "strftime() requires 2 arguments (timestamp, format)".into(),
                ));
            }
            // Security review 2026-11-08 (NAN-5010): read the RAW format literal
            // from the AST and escape it; never strip quotes off lowered SQL and
            // re-wrap it. ClickHouse needs a constant format anyway.
            let format_sql = strftime_format_literal_sql(&args[1]).ok_or_else(|| {
                SqlGenError::InvalidQuery(
                    "strftime() format (2nd argument) must be a string literal".into(),
                )
            })?;
            Ok(format!("formatDateTime({}, {})", arg_sqls[0], format_sql))
        }
        "relative_time" | "relativetime" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "relative_time() requires 2 arguments".into(),
                ));
            }
            Ok(format!("{} + {}", arg_sqls[0], arg_sqls[1]))
        }
        "epoch" | "to_epoch" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("epoch() requires 1 argument".into()))?;
            // NAN-5427: a non-datetime argument (a string field) is parsed by
            // `toUnixTimestamp`, which throws on one unparseable row and aborts
            // the whole query. Cast it without throwing; a known datetime keeps
            // the direct form.
            if is_datetime_valued(gen, &args[0], field_override) {
                Ok(format!("toUnixTimestamp({})", arg))
            } else {
                Ok(format!("toUnixTimestamp({})", non_throwing_datetime_sql(arg)))
            }
        }
        "from_epoch" | "fromepoch" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("from_epoch() requires 1 argument".into())
            })?;
            Ok(format!("fromUnixTimestamp({})", arg))
        }

        // ============================================================
        // Enhanced Date/Time Functions (PPL-compatible)
        // ============================================================
        "date_add" | "dateadd" => {
            // date_add(date, interval) - add time interval to date
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "date_add() requires 2 arguments (date, interval)".into(),
                ));
            }
            Ok(format!("{} + {}", arg_sqls[0], arg_sqls[1]))
        }
        "date_sub" | "datesub" => {
            // date_sub(date, interval) - subtract time interval from date
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "date_sub() requires 2 arguments (date, interval)".into(),
                ));
            }
            Ok(format!("{} - {}", arg_sqls[0], arg_sqls[1]))
        }
        // NAN-4284: the documented `time_diff(t1, t2)` -- whole seconds from
        // t2 to t1 (`time_diff(time, prev)` is the gap since the previous
        // event), the two-argument `date_diff`.
        "time_diff" | "timediff" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "time_diff() requires 2 arguments (t1, t2)".into(),
                ));
            }
            Ok(format!("dateDiff('second', {}, {})", arg_sqls[1], arg_sqls[0]))
        }
        "date_diff" | "datediff" => {
            // date_diff supports two forms:
            // - date_diff(date1, date2) - difference in seconds
            // - dateDiff('unit', date1, date2) - difference in specified unit
            match arg_sqls.len() {
                2 => Ok(format!(
                    "dateDiff('second', {}, {})",
                    arg_sqls[1], arg_sqls[0]
                )),
                3 => Ok(format!(
                    "dateDiff({}, {}, {})",
                    arg_sqls[0], arg_sqls[1], arg_sqls[2]
                )),
                _ => Err(SqlGenError::InvalidQuery(
                    "date_diff() requires 2 or 3 arguments".into(),
                )),
            }
        }
        "date_trunc" | "datetrunc" => {
            // date_trunc(unit, timestamp) - truncate timestamp to unit
            // Map to ClickHouse toStartOf* functions based on unit
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "date_trunc() requires 2 arguments (unit, timestamp)".into(),
                ));
            }
            // The unit is the first arg, clean it up (remove quotes if present)
            // sql-lint: allow(the unit is matched against a fixed allowlist and never emitted)
            let unit = arg_sqls[0].trim_matches('\'').to_lowercase();
            let ts = &arg_sqls[1];
            match unit.as_str() {
                "second" => Ok(format!("toStartOfSecond({})", ts)),
                "minute" => Ok(format!("toStartOfMinute({})", ts)),
                "hour" => Ok(format!("toStartOfHour({})", ts)),
                "day" => Ok(format!("toStartOfDay({})", ts)),
                "week" => Ok(format!("toStartOfWeek({})", ts)),
                "month" => Ok(format!("toStartOfMonth({})", ts)),
                "quarter" => Ok(format!("toStartOfQuarter({})", ts)),
                "year" => Ok(format!("toStartOfYear({})", ts)),
                // NAN-2008 (F8): reject any other unit instead of interpolating
                // it. The old fallthrough emitted `INTERVAL 1 <unit>` with the
                // user-controlled unit UNQUOTED — a direct SQL-injection point
                // (e.g. `date_trunc("second) OR 1=1 -- ", ts)`). Every supported
                // unit maps to a fixed `toStartOf*` token above; anything else is
                // rejected, exactly like `date_part` below.
                other => Err(SqlGenError::InvalidQuery(format!(
                    "date_trunc() unsupported unit '{}' (supported: second, minute, \
                     hour, day, week, month, quarter, year)",
                    other
                ))),
            }
        }
        "date_part" | "datepart" => {
            // date_part(part, timestamp) - extract a calendar/clock component from a timestamp.
            // args[0] MUST be a string literal naming the part; dispatch it to the matching
            // ClickHouse to* function applied to the lowered timestamp expression (arg_sqls[1]).
            // ClickHouse `extract` is a REGEX function (see the "extract" arm below), so date_part
            // must NOT lower to extract(...) — doing so returned Code 43 on every part (NAN-1144).
            if args.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "date_part() requires 2 arguments (part, timestamp)".into(),
                ));
            }
            let part = match &args[0] {
                EvalExpression::Literal(Value::String(s)) => s.to_lowercase(),
                _ => {
                    return Err(SqlGenError::InvalidQuery(
                        "date_part() requires a string literal part name as the first argument \
                         (e.g. \"hour\", \"day\", \"month\")"
                            .into(),
                    ));
                }
            };
            let ts = &arg_sqls[1];
            match part.as_str() {
                "hour" => Ok(format!("toHour({})", ts)),
                "minute" => Ok(format!("toMinute({})", ts)),
                "second" => Ok(format!("toSecond({})", ts)),
                "day" => Ok(format!("toDayOfMonth({})", ts)),
                "month" => Ok(format!("toMonth({})", ts)),
                "year" => Ok(format!("toYear({})", ts)),
                "week" => Ok(format!("toISOWeek({})", ts)),
                "dayofweek" => Ok(format!("toDayOfWeek({})", ts)),
                "dayofyear" => Ok(format!("toDayOfYear({})", ts)),
                other => Err(SqlGenError::InvalidQuery(format!(
                    "date_part() unsupported part '{}' (supported: hour, minute, second, \
                     day, month, year, week, dayofweek, dayofyear)",
                    other
                ))),
            }
        }
        "extract" => {
            // ClickHouse-native regex extract: extract(haystack, pattern) returns the first
            // capture group. This is distinct from date_part (above) — the two were previously
            // aliased together, which broke date_part. Keep the regex form intact (NAN-1144).
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "extract() requires 2 arguments (string, pattern)".into(),
                ));
            }
            Ok(format!("extract({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        "year" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("year() requires 1 argument".into()))?;
            Ok(format!("toYear({})", arg))
        }
        "month" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("month() requires 1 argument".into()))?;
            Ok(format!("toMonth({})", arg))
        }
        "day" | "dayofmonth" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("day() requires 1 argument".into()))?;
            Ok(format!("toDayOfMonth({})", arg))
        }
        "hour" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("hour() requires 1 argument".into()))?;
            Ok(format!("toHour({})", arg))
        }
        "minute" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("minute() requires 1 argument".into()))?;
            Ok(format!("toMinute({})", arg))
        }
        "second" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("second() requires 1 argument".into()))?;
            Ok(format!("toSecond({})", arg))
        }
        "dayofweek" | "dow" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("dayofweek() requires 1 argument".into())
            })?;
            Ok(format!("toDayOfWeek({})", arg))
        }
        "dayofyear" | "doy" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("dayofyear() requires 1 argument".into())
            })?;
            Ok(format!("toDayOfYear({})", arg))
        }
        "week" | "weekofyear" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("week() requires 1 argument".into()))?;
            Ok(format!("toWeek({})", arg))
        }
        "quarter" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("quarter() requires 1 argument".into()))?;
            Ok(format!("toQuarter({})", arg))
        }
        "age" => {
            // age(timestamp1, timestamp2) - interval between timestamps
            match arg_sqls.len() {
                1 => Ok(format!("dateDiff('second', {}, now())", arg_sqls[0])),
                2 => Ok(format!(
                    "dateDiff('second', {}, {})",
                    arg_sqls[1], arg_sqls[0]
                )),
                _ => Err(SqlGenError::InvalidQuery(
                    "age() requires 1 or 2 arguments".into(),
                )),
            }
        }
        "timezone" | "at_timezone" => {
            // timezone(zone, timestamp) - convert timestamp to timezone
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "timezone() requires 2 arguments (zone, timestamp)".into(),
                ));
            }
            Ok(format!("toTimeZone({}, {})", arg_sqls[1], arg_sqls[0]))
        }
        // NAN-5427: row values are untrusted text. The throwing forms
        // (`toDateTime`, `parseDateTime`, `toDate`) abort the whole query on
        // one unparseable value; these yield NULL for that row instead.
        "to_timestamp" | "totimestamp" => match arg_sqls.len() {
            1 => Ok(non_throwing_datetime_sql(&arg_sqls[0])),
            2 => Ok(format!("parseDateTimeOrNull({}, {})", arg_sqls[0], arg_sqls[1])),
            _ => Err(SqlGenError::InvalidQuery(
                "to_timestamp() requires 1 or 2 arguments".into(),
            )),
        },
        "to_date" | "todate" => match arg_sqls.len() {
            1 => Ok(format!("accurateCastOrNull({}, 'Date')", arg_sqls[0])),
            2 => {
                // Honor the explicit format instead of dropping it (the old
                // parseDateTimeBestEffort ignored arg 1, silently misparsing ambiguous
                // dates — NAN-1144). args[1] must be a string literal so we can statically
                // translate strftime codes to ClickHouse codes via the shared helper.
                // Read the RAW literal from `args` (arg_sqls[1] is the already-quoted SQL form).
                let format_sql = strftime_format_literal_sql(&args[1]).ok_or_else(|| {
                    SqlGenError::InvalidQuery(
                        "to_date() format (2nd argument) must be a string literal".into(),
                    )
                })?;
                // parseDateTimeOrNull honors the explicit format and returns NULL on rows that
                // don't match (no whole-query failure); wrap in toDate so the 2-arg form returns
                // a Date like the 1-arg form. Result type is Nullable(Date).
                Ok(format!(
                    "toDate(parseDateTimeOrNull({}, {}))",
                    arg_sqls[0], format_sql
                ))
            }
            _ => Err(SqlGenError::InvalidQuery(
                "to_date() requires 1 or 2 arguments".into(),
            )),
        },
        "isocalendar" => {
            // isocalendar(timestamp) - returns ISO week date as array [year, week, day]
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("isocalendar() requires 1 argument".into())
            })?;
            Ok(format!(
                "[toISOYear({}), toISOWeek({}), toDayOfWeek({})]",
                arg, arg, arg
            ))
        }
        "earliest" => {
            // earliest(timestamp1, timestamp2, ...) - return earliest timestamp
            if arg_sqls.is_empty() {
                return Err(SqlGenError::InvalidQuery(
                    "earliest() requires at least 1 argument".into(),
                ));
            }
            Ok(format!("least({})", arg_sqls.join(", ")))
        }
        "latest" => {
            // latest(timestamp1, timestamp2, ...) - return latest timestamp
            if arg_sqls.is_empty() {
                return Err(SqlGenError::InvalidQuery(
                    "latest() requires at least 1 argument".into(),
                ));
            }
            Ok(format!("greatest({})", arg_sqls.join(", ")))
        }
        "time_bucket" | "timebucket" => {
            // time_bucket(interval, timestamp) - bucket timestamp into intervals
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "time_bucket() requires 2 arguments (interval, timestamp)".into(),
                ));
            }
            // Use toStartOfInterval for ClickHouse
            Ok(format!(
                "toStartOfInterval({}, {})",
                arg_sqls[1], arg_sqls[0]
            ))
        }
        "make_timestamp" | "maketimestamp" => {
            // make_timestamp(year, month, day, hour, minute, second)
            // Build via makeDateTime (numeric constructor) rather than
            // toDateTime(concat(...)): the concat form emits an unpadded string like
            // '2024-1-1 12:30:0' that toDateTime cannot parse (Code 6 CANNOT_PARSE_TEXT),
            // so every make_timestamp call errored. Mirrors make_time's coercion so both
            // numeric literals and string-typed field refs work; year needs a wider cast
            // (toUInt8OrNull caps at 255 and would null out 2024).
            if arg_sqls.len() != 6 {
                return Err(SqlGenError::InvalidQuery("make_timestamp() requires 6 arguments (year, month, day, hour, minute, second)".into()));
            }
            Ok(format!(
                "makeDateTime(toUInt16OrNull(toString({})), toUInt8OrNull(toString({})), \
                 toUInt8OrNull(toString({})), toUInt8OrNull(toString({})), \
                 toUInt8OrNull(toString({})), toUInt8OrNull(toString({})))",
                arg_sqls[0], arg_sqls[1], arg_sqls[2], arg_sqls[3], arg_sqls[4], arg_sqls[5]
            ))
        }
        "make_date" | "makedate" => {
            // make_date(year, month, day)
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "make_date() requires 3 arguments (year, month, day)".into(),
                ));
            }
            // NAN-5427: numeric constructor, like make_timestamp. The
            // `toDate(concat(...))` form threw on unpadded or non-numeric parts.
            // `makeDate` rolls an invalid date over (Feb 31 -> Mar 2, month 13
            // -> 1970-01-01); keep it only when it round-trips, else NULL.
            let (y, m, d) = (
                format!("toUInt16OrNull(toString({}))", arg_sqls[0]),
                format!("toUInt8OrNull(toString({}))", arg_sqls[1]),
                format!("toUInt8OrNull(toString({}))", arg_sqls[2]),
            );
            let date = format!("makeDate({y}, {m}, {d})");
            Ok(format!(
                "if(toYear({date}) = {y} AND toMonth({date}) = {m} AND toDayOfMonth({date}) = {d}, \
                 {date}, NULL)"
            ))
        }
        "make_time" | "maketime" => {
            // make_time(hour, minute, second) -> a usable time-of-day value.
            // ClickHouse has no standalone time type and toTime(String) fails (Code 43 on
            // CH 26.4: toTimeWithFixedDate only accepts Date/DateTime — NAN-1144). Build a
            // DateTime on the epoch date carrying the requested HH:MM:SS via makeDateTime,
            // which is downstream-usable with toHour/toMinute/toSecond/formatDateTime.
            // Components are coerced with toUInt8OrNull(toString(...)) so both numeric literals
            // and string-typed field refs work (makeDateTime rejects String args), degrading
            // invalid input to NULL (Nullable(DateTime)) rather than erroring the whole query.
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "make_time() requires 3 arguments (hour, minute, second)".into(),
                ));
            }
            Ok(format!(
                "makeDateTime(1970, 1, 1, toUInt8OrNull(toString({})), \
                 toUInt8OrNull(toString({})), toUInt8OrNull(toString({})))",
                arg_sqls[0], arg_sqls[1], arg_sqls[2]
            ))
        }
        "today" => Ok("today()".to_string()),
        "yesterday" => Ok("yesterday()".to_string()),
        "start_of_hour" | "startofhour" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_hour() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfHour({})", arg))
        }
        "start_of_day" | "startofday" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_day() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfDay({})", arg))
        }
        "start_of_week" | "startofweek" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_week() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfWeek({})", arg))
        }
        "start_of_month" | "startofmonth" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_month() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfMonth({})", arg))
        }
        "start_of_quarter" | "startofquarter" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_quarter() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfQuarter({})", arg))
        }
        "start_of_year" | "startofyear" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("start_of_year() requires 1 argument".into())
            })?;
            Ok(format!("toStartOfYear({})", arg))
        }

        // ============================================================
        // Type Conversion Functions
        // ============================================================
        "tonumber" | "to_number" | "tofloat" | "to_float" | "tofloatorzero"
        | "tofloat64orzero" | "to_float_or_zero" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("tonumber() requires 1 argument".into())
            })?;
            // Convert to string first to handle all types (including UInt16, etc.)
            Ok(format!("toFloat64OrZero(toString({}))", arg))
        }
        "tostring" | "to_string" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("tostring() requires at least 1 argument".into())
            })?;
            // A 2-arg `tostring(value, format)` previously dropped the format and
            // stringified the whole value (NAN-1340) — e.g. `tostring(timestamp,
            // "%H")` produced the full timestamp string, not the hour. Splunk's
            // `tostring` format is hex/commas/duration (strftime is `strftime()`),
            // but migrating users routinely conflate the two; honor an strftime-style
            // format (contains `%`) by delegating to the strftime path. This is a
            // strict superset of Splunk behavior (Splunk would return the raw value).
            // Security review 2026-11-08 (NAN-5010): only a string LITERAL that
            // contains `%` takes the strftime path, built from the raw literal.
            let strftime_format = match args.get(1) {
                Some(fmt @ EvalExpression::Literal(Value::String(raw))) if raw.contains('%') => {
                    strftime_format_literal_sql(fmt)
                }
                _ => None,
            };
            match strftime_format {
                Some(format_sql) => Ok(format!("formatDateTime({}, {})", arg, format_sql)),
                None => Ok(format!("toString({})", arg)),
            }
        }
        "toint" | "to_int" | "tointorzero" | "to_int_or_zero" | "toint64orzero" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("toint() requires 1 argument".into()))?;
            Ok(format!("toInt64OrZero(toString({}))", arg))
        }
        "toint32orzero" | "to_int32_or_zero" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("toInt32OrZero() requires 1 argument".into())
            })?;
            Ok(format!("toInt32OrZero(toString({}))", arg))
        }

        // ============================================================
        // Conditional Functions
        // ============================================================
        "in" => match args
            .first()
            .and_then(|a| array_subject(gen, a, field_override))
        {
            // `arr IN (...)`: any element is a member (multivalue semantics).
            Some(_) => {
                let mut element_sqls = arg_sqls.clone();
                let numeric_members = args.len() > 1
                    && args[1..]
                        .iter()
                        .all(|m| matches!(m, EvalExpression::Literal(Value::Number(_))));
                element_sqls[0] = if numeric_members {
                    "toFloat64OrNull(toString(x))".to_string()
                } else {
                    "x".to_string()
                };
                Ok(format!(
                    "arrayExists(x -> {}, {})",
                    in_sql(args, &element_sqls)?,
                    arg_sqls[0]
                ))
            }
            None => in_sql(args, &arg_sqls),
        },
        "if" | "iif" => {
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "if() requires 3 arguments".into(),
                ));
            }
            Ok(format!(
                "if({}, {}, {})",
                arg_sqls[0], arg_sqls[1], arg_sqls[2]
            ))
        }
        "coalesce" | "nvl" => {
            if arg_sqls.is_empty() {
                return Err(SqlGenError::InvalidQuery(
                    "coalesce() requires at least 1 argument".into(),
                ));
            }
            if gen.profile.id() == crate::schema::SchemaId::Ocsf && arg_sqls.len() > 1 {
                // NAN-5277: on OCSF '' is absent (see `isnull` below), so
                // coalesce skips it too: every argument but the last is
                // NULL when empty. `if(…, NULL, x)` keeps x's type (a numeric
                // 0 stays a value). The last argument is the fallback as given.
                let (last, rest) = arg_sqls.split_last().expect("len > 1");
                let rest: Vec<String> = rest
                    .iter()
                    .map(|a| format!("if(toString({a}) = '', NULL, {a})"))
                    .collect();
                return Ok(format!("coalesce({}, {})", rest.join(", "), last));
            }
            Ok(format!("coalesce({})", arg_sqls.join(", ")))
        }
        "nullif" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "nullif() requires 2 arguments".into(),
                ));
            }
            Ok(format!("nullIf({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        // Unary `NOT expr` in eval (the parser lowers it to `not(expr)`).
        // ClickHouse `NOT` is three-valued: NOT NULL is NULL.
        "not" => {
            if arg_sqls.len() != 1 {
                return Err(SqlGenError::InvalidQuery("NOT requires exactly 1 operand".into()));
            }
            Ok(format!("(NOT {})", arg_sqls[0]))
        }
        "isnull" | "is_null" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("isnull() requires 1 argument".into()))?;
            if let [EvalExpression::Field(field)] = args {
                if (!gen.is_upstream_computed_field(field) && gen.profile.is_array_field(field))
                    || gen.upstream_array_operand(field, field).is_some()
                {
                    return Ok(format!("empty({arg})"));
                }
            }
            if gen.profile.id() == crate::schema::SchemaId::Ocsf {
                // NAN-5277: OCSF columns are non-Nullable (an absent string is
                // '') and unmapped-tail reads default to '', so a bare
                // `isNull` was always false on OCSF data. An empty string is
                // absent there. A numeric 0 stays a value.
                return Ok(format!("(isNull({arg}) OR toString({arg}) = '')"));
            }
            Ok(format!("isNull({})", arg))
        }
        "isnotnull" | "is_not_null" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("isnotnull() requires 1 argument".into())
            })?;
            if let [EvalExpression::Field(field)] = args {
                if (!gen.is_upstream_computed_field(field) && gen.profile.is_array_field(field))
                    || gen.upstream_array_operand(field, field).is_some()
                {
                    return Ok(format!("notEmpty({arg})"));
                }
            }
            if gen.profile.id() == crate::schema::SchemaId::Ocsf {
                // NAN-5277: the complement of the OCSF `isnull` above.
                return Ok(format!("(isNotNull({arg}) AND toString({arg}) != '')"));
            }
            Ok(format!("isNotNull({})", arg))
        }
        // NAN-3313: Splunk type tests. They were in the `where` boolean-function
        // allowlist but had no SQL arm, so they parsed and then failed. NULL
        // is never a number/int/string/bool.
        "isnum" => {
            let arg = single_arg(&arg_sqls, "isnum")?;
            Ok(format!("isNotNull(toFloat64OrNull(toString({arg})))"))
        }
        "isint" => {
            let arg = single_arg(&arg_sqls, "isint")?;
            Ok(format!("isNotNull(toInt64OrNull(toString({arg})))"))
        }
        "isstr" => {
            // Type test, not a content test: `"5"` is a string, `5` is not.
            let arg = single_arg(&arg_sqls, "isstr")?;
            Ok(format!(
                "(isNotNull({arg}) AND match(toTypeName({arg}), '^(LowCardinality[(])?(Nullable[(])?(Fixed)?String'))"
            ))
        }
        "isbool" => {
            let arg = single_arg(&arg_sqls, "isbool")?;
            // NAN-4933: a schema boolean stored as UInt8 (UDM `mfa_used`,
            // `ioc_matched`) is a boolean by type, not by its ClickHouse
            // column type (`Bool` only on OCSF).
            if let [EvalExpression::Field(field)] = args {
                if !gen.is_upstream_computed_field(field)
                    && field_override.is_none_or(|resolve| resolve(field, false).is_none())
                    && gen.profile.field_type(gen.canonicalize_field(field).as_ref())
                        == Some(crate::schema::FieldType::Boolean)
                {
                    return Ok(format!("isNotNull({arg})"));
                }
            }
            Ok(format!(
                "(isNotNull({arg}) AND match(toTypeName({arg}), '^(Nullable[(])?Bool'))"
            ))
        }
        "searchmatch" => {
            // searchmatch("<search terms>"): true when the row matches the
            // search expression, with base-search semantics (wildcards,
            // case-insensitive equality, keywords).
            let text = match args {
                [EvalExpression::Literal(Value::String(s))] => s,
                _ => {
                    return Err(SqlGenError::InvalidQuery(
                        "searchmatch() requires 1 quoted search string".into(),
                    ))
                }
            };
            // Parse errors get their own message; the shared helper (also used
            // by the field collectors) yields the expression itself.
            if let Err(e) = crate::query::parse_query(text) {
                return Err(SqlGenError::InvalidQuery(format!("searchmatch(): {}", e.message)));
            }
            let call = EvalExpression::FunctionCall {
                name: name.to_string(),
                args: args.to_vec(),
            };
            let Some(expr) = crate::query::searchmatch_search_expr(&call) else {
                return Err(SqlGenError::InvalidQuery(
                    "searchmatch() takes search terms only, not piped commands".into(),
                ));
            };
            // The inner text is invisible to every AST walk (source-scope /
            // RBAC gates, subsearch and post-processing classifiers), so only
            // row-local terms are allowed: no subsearches, IOC feed lookups or
            // nested function filters.
            fn row_local(expr: &SearchExpr) -> bool {
                match expr {
                    SearchExpr::Keyword(_)
                    | SearchExpr::FieldFilter { .. }
                    | SearchExpr::InList { .. } => true,
                    SearchExpr::And(l, r) | SearchExpr::Or(l, r) => row_local(l) && row_local(r),
                    SearchExpr::Not(e) | SearchExpr::Group(e) => row_local(e),
                    _ => false,
                }
            }
            if !row_local(&expr) {
                return Err(SqlGenError::InvalidQuery(
                    "searchmatch() supports field=value, keyword, IN (...), AND/OR/NOT terms only"
                        .into(),
                ));
            }
            Ok(format!("({})", gen.generate_search_expr(&expr)?))
        }
        "case" => {
            // case(condition1, value1, condition2, value2, ..., [default]) →
            // ClickHouse multiIf(cond1, val1, cond2, val2, ..., default)
            // multiIf requires odd number of args (pairs + default)
            if arg_sqls.is_empty() {
                return Err(SqlGenError::InvalidQuery(
                    "case() requires at least one argument".into(),
                ));
            }

            if arg_sqls.len() % 2 == 0 {
                // Even number: pairs without explicit default
                // Add NULL as default for ClickHouse multiIf
                let mut args = arg_sqls.clone();
                args.push("NULL".to_string());
                Ok(format!("multiIf({})", args.join(", ")))
            } else {
                // Odd number: pairs + explicit default
                Ok(format!("multiIf({})", arg_sqls.join(", ")))
            }
        }
        "null" => {
            // nPL null() -> ClickHouse NULL keyword
            Ok("NULL".to_string())
        }
        "true" => {
            // PPL true() -> ClickHouse 1 (or true)
            Ok("1".to_string())
        }
        "false" => {
            // PPL false() -> ClickHouse 0 (or false)
            Ok("0".to_string())
        }

        // ============================================================
        // Math Functions
        // ============================================================
        // Splunk's eval-context min()/max() are scalar functions, distinct
        // from stats aggregations. One argument is an identity operation;
        // multiple arguments map to ClickHouse least()/greatest().
        "min" | "max" => scalar_min_max_to_sql(name, &arg_sqls),
        "abs" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("abs() requires 1 argument".into()))?;
            Ok(format!("abs({})", arg))
        }
        "ceil" | "ceiling" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("ceil() requires 1 argument".into()))?;
            Ok(format!("ceil({})", arg))
        }
        "floor" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("floor() requires 1 argument".into()))?;
            Ok(format!("floor({})", arg))
        }
        "round" => match arg_sqls.len() {
            1 => Ok(format!("round({})", arg_sqls[0])),
            2 => Ok(format!("round({}, {})", arg_sqls[0], arg_sqls[1])),
            _ => Err(SqlGenError::InvalidQuery(
                "round() requires 1 or 2 arguments".into(),
            )),
        },
        "log" | "ln" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("log() requires 1 argument".into()))?;
            Ok(format!("log({})", arg))
        }
        "log10" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("log10() requires 1 argument".into()))?;
            Ok(format!("log10({})", arg))
        }
        "pow" | "power" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "pow() requires 2 arguments".into(),
                ));
            }
            Ok(format!("pow({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        "sqrt" => {
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("sqrt() requires 1 argument".into()))?;
            Ok(format!("sqrt({})", arg))
        }

        // ============================================================
        // Regex Functions
        // ============================================================
        "like" => {
            // like(field, pattern) → field LIKE pattern
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "like() requires 2 arguments (string, pattern)".into(),
                ));
            }
            Ok(like_sql(&arg_sqls[0], &arg_sqls[1]))
        }
        "match" | "regex_match" => {
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "match() requires 2 arguments (string, pattern)".into(),
                ));
            }
            // NAN-1640: deliberately a bare match() — eval args are arbitrary
            // expressions (case-SENSITIVE semantics, pattern may itself be an
            // expression), so the anchored prefix/suffix rewrite + text-index
            // guard in build_optimized_regex_sql does not apply here.
            Ok(format!("match({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        "regex_extract" | "extract_regex" => {
            // regex_extract(string, pattern) - returns first capture group
            // regex_extract(string, pattern, group_num) - returns specific capture group
            match arg_sqls.len() {
                    2 => Ok(format!("extract({}, {})", arg_sqls[0], arg_sqls[1])),
                    3 => {
                        // Use extractGroups to get all groups, then index into the array
                        // ClickHouse arrays are 1-indexed, and extractGroups returns [group1, group2, ...]
                        // So user's group 1 = array[1], group 2 = array[2], etc.
                        Ok(format!("extractGroups({}, {})[{}]", arg_sqls[0], arg_sqls[1], arg_sqls[2]))
                    }
                    _ => Err(SqlGenError::InvalidQuery("regex_extract() requires 2 or 3 arguments: regex_extract(string, pattern[, group_num])".into())),
                }
        }
        "regex_replace" => {
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "regex_replace() requires 3 arguments".into(),
                ));
            }
            Ok(format!(
                "replaceRegexpOne({}, {}, {})",
                arg_sqls[0], arg_sqls[1], arg_sqls[2]
            ))
        }
        "regex_replace_all" => {
            if arg_sqls.len() != 3 {
                return Err(SqlGenError::InvalidQuery(
                    "regex_replace_all() requires 3 arguments".into(),
                ));
            }
            Ok(format!(
                "replaceRegexpAll({}, {}, {})",
                arg_sqls[0], arg_sqls[1], arg_sqls[2]
            ))
        }

        // ============================================================
        // String Similarity Functions (Phishing/Typosquatting Detection)
        // ============================================================
        "levenshtein" | "levenshtein_distance" | "edit_distance" => {
            // Edit distance between two strings - great for typosquatting detection
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "levenshtein() requires 2 arguments".into(),
                ));
            }
            Ok(guarded_edit_distance_sql(&arg_sqls[0], &arg_sqls[1]))
        }
        "levenshtein_normalized" | "edit_distance_normalized" => {
            // Normalized edit distance (0-1 range) - easier to set thresholds
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "levenshtein_normalized() requires 2 arguments".into(),
                ));
            }
            // Normalize by max length of the two strings
            Ok(format!(
                "({} / greatest(length({}), length({}), 1))",
                guarded_edit_distance_sql(&arg_sqls[0], &arg_sqls[1]),
                arg_sqls[0],
                arg_sqls[1]
            ))
        }
        "ngram_distance" | "ngramdistance" => {
            // N-gram based distance (0-1, lower = more similar)
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "ngram_distance() requires 2 arguments".into(),
                ));
            }
            Ok(format!("ngramDistance({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        "ngram_search" | "ngramsearch" => {
            // N-gram search score (0-1, higher = needle found in haystack)
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "ngram_search() requires 2 arguments (haystack, needle)".into(),
                ));
            }
            Ok(format!("ngramSearch({}, {})", arg_sqls[0], arg_sqls[1]))
        }
        "trigram_distance" | "trigramdistance" => {
            // Trigram (3-gram) distance - common for fuzzy matching
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "trigram_distance() requires 2 arguments".into(),
                ));
            }
            Ok(format!("ngramDistance({}, {})", arg_sqls[0], arg_sqls[1]))
        }

        // ============================================================
        // Domain Analysis Functions (Threat Hunting)
        // ============================================================
        "extract_root_domain" | "extractrootdomain" | "registered_domain" => {
            // Extract registered domain (eTLD+1): www.mail.google.com -> google.com
            // Handles complex TLDs like .co.uk, .com.au properly
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_root_domain() requires 1 argument".into())
            })?;
            Ok(format!("cutToFirstSignificantSubdomain({})", arg))
        }
        "extract_subdomain" | "extractsubdomain" | "first_subdomain" => {
            // Extract the first significant subdomain: www.mail.google.com -> mail
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("extract_subdomain() requires 1 argument".into())
            })?;
            Ok(format!("firstSignificantSubdomain({})", arg))
        }
        "domain_depth" | "subdomain_count" => {
            // Count subdomain levels, ignoring a leading www: www.mail.google.com -> 3
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("domain_depth() requires 1 argument".into())
            })?;
            Ok(format!(
                "length(splitByChar('.', domainWithoutWWW({})))",
                arg
            ))
        }

        // ============================================================
        // Array/Aggregation Functions (for eval context)
        // ============================================================
        "array_length" | "arraylength" => {
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("array_length() requires 1 argument".into())
            })?;
            Ok(format!("length({})", arg))
        }
        "array_join" | "arrayjoin" => {
            // Join array elements into string
            if arg_sqls.len() < 1 {
                return Err(SqlGenError::InvalidQuery(
                    "array_join() requires at least 1 argument".into(),
                ));
            }
            if arg_sqls.len() == 1 {
                Ok(format!("arrayStringConcat({}, ',')", arg_sqls[0]))
            } else {
                Ok(format!(
                    "arrayStringConcat({}, {})",
                    arg_sqls[0], arg_sqls[1]
                ))
            }
        }
        "array_contains" | "arraycontains" | "has" => {
            // Check if array/string contains element
            // ClickHouse `has()` only works on Array types, but many fields (e.g. ioc_tags)
            // are stored as comma-separated strings in ext JSON. Use positionCaseInsensitive()
            // which works on any string type and returns non-zero (truthy) if found.
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "array_contains() requires 2 arguments (array, element)".into(),
                ));
            }
            Ok(format!("positionCaseInsensitive(toString({}), {})", arg_sqls[0], arg_sqls[1]))
        }

        // ============================================================
        // Multivalue Functions
        // ============================================================
        "mvjoin" => {
            // Join multivalue field with separator: mvjoin(field, sep) → arrayStringConcat(field, sep)
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "mvjoin() requires 2 arguments (field, separator)".into(),
                ));
            }
            Ok(format!(
                "arrayStringConcat({}, {})",
                arg_sqls[0], arg_sqls[1]
            ))
        }
        "mvfind" => {
            // Find index of first match in multivalue: mvfind(field, pattern) →
            // indexOf(arrayMap(x -> match(x, pattern), field), 1) — 1-based position of
            // the first matching element, 0 if none.
            // Must be arrayMap, not arrayFilter: arrayFilter returns the matching String
            // elements, so indexOf(<String array>, 1) compares String vs the integer 1 →
            // Code 386 NO_COMMON_TYPE and the whole query errored. arrayMap yields a 0/1
            // UInt8 array whose first `1` is exactly the first-match position.
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "mvfind() requires 2 arguments (field, pattern)".into(),
                ));
            }
            Ok(format!(
                "indexOf(arrayMap(x -> match(x, {}), {}), 1)",
                arg_sqls[1], arg_sqls[0]
            ))
        }
        "mvcount" => {
            // Count elements in multivalue field: mvcount(field) → length(field)
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("mvcount() requires 1 argument".into()))?;
            Ok(format!("length({})", arg))
        }
        "mvindex" => {
            // Get element at index from multivalue field: mvindex(field, idx) → field[idx+1] (ClickHouse is 1-based)
            if arg_sqls.len() != 2 {
                return Err(SqlGenError::InvalidQuery(
                    "mvindex() requires 2 arguments (field, index)".into(),
                ));
            }
            Ok(format!("{}[{} + 1]", arg_sqls[0], arg_sqls[1]))
        }
        "mvfilter" => {
            // mvfilter(predicate) cannot be correctly lowered at this layer. Splunk evaluates
            // `predicate` per-element of the multivalue field referenced inside it; that is an
            // arrayFilter lambda whose variable is bound INSIDE the predicate
            // (e.g. arrayFilter(x -> match(x, '^-'), parts)). But by the time we reach this arm
            // the predicate has been lowered to scalar SQL with the source field baked in as a
            // bare column, so we can recover neither the source array nor the per-element binding.
            // The old emission `arrayFilter(x -> <pred>, x)` left the source array `x` unbound and
            // crashed at runtime with Code 47 (UNKNOWN_IDENTIFIER) — i.e. it generated Ok but the
            // query always failed in ClickHouse (NAN-1144). Reject up front with an actionable
            // message instead of emitting broken SQL. (Arity is validated first to preserve the
            // historical single-argument contract.)
            let _pred = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("mvfilter() requires 1 argument".into())
            })?;
            Err(SqlGenError::InvalidQuery(
                "mvfilter() is not supported: a multivalue predicate cannot be translated to \
                 ClickHouse at this layer because the source array and the per-element binding \
                 cannot be recovered from the lowered predicate. Rewrite it as an explicit array \
                 filter (e.g. arrayFilter/arrayExists over a split() field) or filter with \
                 `where match(field, \"...\")` instead."
                    .into(),
            ))
        }
        "mvdedup" => {
            // Deduplicate multivalue field: mvdedup(field) → arrayDistinct(field)
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("mvdedup() requires 1 argument".into()))?;
            Ok(format!("arrayDistinct({})", arg))
        }
        "mvsort" => {
            // Sort multivalue field: mvsort(field) → arraySort(field)
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("mvsort() requires 1 argument".into()))?;
            Ok(format!("arraySort({})", arg))
        }
        "mvappend" => {
            // Append values to multivalue: mvappend(val1, val2, ...) → array(val1, val2, ...)
            if arg_sqls.is_empty() {
                return Err(SqlGenError::InvalidQuery(
                    "mvappend() requires at least 1 argument".into(),
                ));
            }
            Ok(format!("array({})", arg_sqls.join(", ")))
        }
        "mvzip" => {
            // Zip two multivalue fields: mvzip(mv1, mv2, delim) → arrayMap((x,y) -> concat(x,delim,y), mv1, mv2)
            if arg_sqls.len() < 2 {
                return Err(SqlGenError::InvalidQuery(
                    "mvzip() requires at least 2 arguments".into(),
                ));
            }
            let delim = if arg_sqls.len() > 2 {
                &arg_sqls[2]
            } else {
                &"','".to_string()
            };
            Ok(format!(
                "arrayMap((x, y) -> concat(toString(x), {}, toString(y)), {}, {})",
                delim, arg_sqls[0], arg_sqls[1]
            ))
        }
        "mvrange" => {
            // Generate numeric range: mvrange(start, end, step) → range(start, end, step)
            if arg_sqls.len() < 2 {
                return Err(SqlGenError::InvalidQuery(
                    "mvrange() requires at least 2 arguments (start, end)".into(),
                ));
            }
            if arg_sqls.len() == 2 {
                Ok(format!("range({}, {})", arg_sqls[0], arg_sqls[1]))
            } else {
                Ok(format!(
                    "range({}, {}, {})",
                    arg_sqls[0], arg_sqls[1], arg_sqls[2]
                ))
            }
        }
        "exact" => {
            // Pass through — exact() is a hint for case-sensitive comparison;
            // ClickHouse already does that for `=`, so the function is a no-op.
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("exact() requires 1 argument".into()))?;
            Ok(arg.clone())
        }
        "ip_version" => {
            // Detect IP version: ip_version(ip) → if(isIPv4String(ip), 4, if(isIPv6String(ip), 6, 0))
            let arg = arg_sqls.first().ok_or_else(|| {
                SqlGenError::InvalidQuery("ip_version() requires 1 argument".into())
            })?;
            Ok(format!(
                "if(isIPv4String(toString({})), 4, if(isIPv6String(toString({})), 6, 0))",
                arg, arg
            ))
        }
        "tolong" => {
            // Convert to integer: tolong(x) → toInt64OrNull(x)
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("tolong() requires 1 argument".into()))?;
            Ok(format!("toInt64OrNull(toString({}))", arg))
        }
        "typeof" | "type" => {
            // Get type name: typeof(x) → toTypeName(x)
            let arg = arg_sqls
                .first()
                .ok_or_else(|| SqlGenError::InvalidQuery("typeof() requires 1 argument".into()))?;
            Ok(format!("toTypeName({})", arg))
        }

        // Reject unknown functions — never pass through to the database
        _ => {
            return Err(SqlGenError::InvalidQuery(format!(
                "Unknown eval function '{}'. Use a supported function.",
                name
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generate SQL for `date_trunc(<unit>, timestamp)`.
    fn date_trunc(unit: &str) -> Result<String, SqlGenError> {
        let gen = ClickHouseSqlGenerator::new();
        let expr = EvalExpression::FunctionCall {
            name: "date_trunc".to_string(),
            args: vec![
                EvalExpression::Literal(Value::String(unit.to_string())),
                EvalExpression::Field("timestamp".to_string()),
            ],
        };
        eval_expression_to_sql(&gen, &expr)
    }

    fn cidr(name: &str, args: Vec<EvalExpression>) -> String {
        let gen = ClickHouseSqlGenerator::new();
        eval_expression_to_sql(
            &gen,
            &EvalExpression::FunctionCall {
                name: name.to_string(),
                args,
            },
        )
        .expect("cidr codegen")
    }

    /// NAN-2020: the 2-arg cidr form must emit `isIPAddressInRange(<ip>, <cidr>)` —
    /// the CIDR (the '/'-bearing arg) in the PREFIX position — for BOTH modern
    /// `cidr_match(ip, cidr)` and legacy `cidrmatch(cidr, ip)`. The old code
    /// hardcoded (cidr, ip) order and produced `isIPAddressInRange('10.0.0.0/8',
    /// src_ip)`, which ClickHouse rejected (Code 60) → 500 on `where cidr_match`.
    #[test]
    fn cidr_match_2arg_puts_cidr_in_prefix_position() {
        let ip = || EvalExpression::Field("src_ip".to_string());
        let net = || EvalExpression::Literal(Value::String("10.0.0.0/8".to_string()));

        let modern = cidr("cidr_match", vec![ip(), net()]); // cidr_match(ip, cidr)
        assert!(
            modern.contains("isIPAddressInRange(toString(src_ip),"),
            "ip must be the address arg: {modern}"
        );
        assert!(
            !modern.contains("isIPAddressInRange('10.0.0.0/8'"),
            "cidr must NOT be the address arg (swapped): {modern}"
        );
        assert!(
            modern.contains("isIPv4String(toString(src_ip))"),
            "the IP-validity guard must be on the ip arg: {modern}"
        );

        let legacy = cidr("cidrmatch", vec![net(), ip()]); // cidrmatch(cidr, ip)
        assert!(
            legacy.contains("isIPAddressInRange(toString(src_ip),"),
            "legacy order must still resolve ip as address: {legacy}"
        );
    }

    /// The multi-CIDR (3+ arg) form already treated arg0 as the IP — unchanged.
    #[test]
    fn cidr_match_multi_cidr_ip_first() {
        let sql = cidr(
            "cidr_match",
            vec![
                EvalExpression::Field("src_ip".to_string()),
                EvalExpression::Literal(Value::String("10.0.0.0/8".to_string())),
                EvalExpression::Literal(Value::String("192.168.0.0/16".to_string())),
            ],
        );
        assert!(
            sql.contains("isIPAddressInRange(toString(src_ip),"),
            "{sql}"
        );
        assert!(!sql.contains("isIPAddressInRange('10.0.0.0/8'"), "{sql}");
    }

    /// NAN-2008 (F8): a crafted unit must be REJECTED, never interpolated into
    /// the generated SQL. The old fallthrough emitted `INTERVAL 1 <unit>` with
    /// the unit unquoted, so a payload could break out of the function call.
    #[test]
    fn date_trunc_rejects_injection_unit() {
        for unit in [
            "second) OR 1=1 -- ",
            "second), count() FROM system.tables -- ",
            "day); DROP",
            "SECOND UNION SELECT",
            "microsecond", // previously interpolated via the fallthrough
            "",
        ] {
            let out = date_trunc(unit);
            assert!(out.is_err(), "unit {unit:?} must be rejected, got {out:?}");
        }
    }

    /// The eight supported units keep their exact `toStartOf*` golden SQL — the
    /// fix only removes the interpolating fallthrough, nothing else.
    #[test]
    fn date_trunc_legit_units_unchanged() {
        let gen = ClickHouseSqlGenerator::new();
        let ts = eval_expression_to_sql(&gen, &EvalExpression::Field("timestamp".to_string()))
            .unwrap();
        for (unit, func) in [
            ("second", "toStartOfSecond"),
            ("minute", "toStartOfMinute"),
            ("hour", "toStartOfHour"),
            ("day", "toStartOfDay"),
            ("week", "toStartOfWeek"),
            ("month", "toStartOfMonth"),
            ("quarter", "toStartOfQuarter"),
            ("year", "toStartOfYear"),
        ] {
            assert_eq!(date_trunc(unit).unwrap(), format!("{}({})", func, ts));
        }
    }

    #[test]
    fn field_override_keeps_ordinary_fields_on_profile_aware_lowering() {
        let expression = EvalExpression::BinaryOp {
            left: Box::new(EvalExpression::Field("source_port".into())),
            op: BinaryOperator::Sub,
            right: Box::new(EvalExpression::Field("destination_port".into())),
        };
        let no_override = |_: &str, _: bool| None;

        let udm = typed_eval_expression_to_sql_with_field_override(
            &ClickHouseSqlGenerator::new(),
            &expression,
            &no_override,
        )
        .unwrap();
        assert!(udm.contains("src_port"), "{udm}");
        assert!(udm.contains("dest_port"), "{udm}");
        assert!(!udm.contains("source_port"), "{udm}");
        assert!(!udm.contains("destination_port"), "{udm}");

        let ocsf = ClickHouseSqlGenerator::new()
            .with_profile(std::sync::Arc::new(crate::schema::OcsfProfile::new()));
        let ocsf_sql =
            typed_eval_expression_to_sql_with_field_override(&ocsf, &expression, &no_override)
                .unwrap();
        assert!(ocsf_sql.contains("src_endpoint.port"), "{ocsf_sql}");
        assert!(ocsf_sql.contains("dst_endpoint.port"), "{ocsf_sql}");
        assert!(!ocsf_sql.contains("source_port"), "{ocsf_sql}");
        assert!(!ocsf_sql.contains("destination_port"), "{ocsf_sql}");
    }

    #[test]
    fn field_override_applies_inside_functions_without_bypassing_allowlist() {
        let pseudo = EvalExpression::FunctionCall {
            name: "to_epoch".into(),
            args: vec![EvalExpression::Field("first_seen".into())],
        };
        let override_first_seen = |field: &str, _: bool| {
            (field == "first_seen").then(|| "PREVALENCE_FIRST_SEEN_CASE".to_string())
        };
        let sql = typed_eval_expression_to_sql_with_field_override(
            &ClickHouseSqlGenerator::new(),
            &pseudo,
            &override_first_seen,
        )
        .unwrap();
        assert_eq!(
            sql,
            "toUnixTimestamp(toDateTime(accurateCastOrNull(PREVALENCE_FIRST_SEEN_CASE, 'DateTime64(3)')))"
        );

        let forbidden = EvalExpression::FunctionCall {
            name: "sleepEachRow".into(),
            args: vec![EvalExpression::Field("first_seen".into())],
        };
        assert!(typed_eval_expression_to_sql_with_field_override(
            &ClickHouseSqlGenerator::new(),
            &forbidden,
            &override_first_seen,
        )
        .is_err());
    }

    #[test]
    fn nan6432_or_zero_conversion_aliases_lower_to_non_throwing_clickhouse_sql() {
        let gen = ClickHouseSqlGenerator::new()
            .with_profile(std::sync::Arc::new(crate::schema::OcsfProfile::new()));
        let field = EvalExpression::Field("http_response.code".into());

        for name in ["toIntOrZero", "toInt64OrZero", "to_int_or_zero", "toint", "to_int"] {
            let sql = eval_expression_to_sql(
                &gen,
                &EvalExpression::FunctionCall {
                    name: name.into(),
                    args: vec![field.clone()],
                },
            )
            .unwrap();
            assert!(
                sql.starts_with("toInt64OrZero(toString("),
                "{name} expected toInt64OrZero(toString(...)), got: {sql}"
            );
        }

        for name in ["toInt32OrZero", "to_int32_or_zero"] {
            let sql = eval_expression_to_sql(
                &gen,
                &EvalExpression::FunctionCall {
                    name: name.into(),
                    args: vec![field.clone()],
                },
            )
            .unwrap();
            assert!(
                sql.starts_with("toInt32OrZero(toString("),
                "{name} expected toInt32OrZero(toString(...)), got: {sql}"
            );
        }

        for name in [
            "toFloat",
            "to_float",
            "toFloatOrZero",
            "toFloat64OrZero",
            "to_float_or_zero",
            "tonumber",
            "to_number",
        ] {
            let sql = eval_expression_to_sql(
                &gen,
                &EvalExpression::FunctionCall {
                    name: name.into(),
                    args: vec![field.clone()],
                },
            )
            .unwrap();
            assert!(
                sql.starts_with("toFloat64OrZero(toString("),
                "{name} expected toFloat64OrZero(toString(...)), got: {sql}"
            );
        }
    }
}
