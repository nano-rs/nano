// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pretty-print implementation for search expressions.

use super::super::ast::*;
use super::expressions::{print_eval_operand, print_function_name};
use super::helpers::{is_plain_field_name, npl_field_only, npl_name, npl_quoted_regex, npl_regex_literal, npl_vendor_key};
use super::PrettyPrint;
use crate::query::parser::is_valid_quoted_search_field_name;

/// Render a boolean tree in the precedence context of its command. Parsed
/// parenthesized expressions retain a `Group` node, preserving round trips.
pub(super) fn print_search_expr(expr: &SearchExpr, where_mode: bool) -> String {
    fn render(expr: &SearchExpr, where_mode: bool, parent: u8) -> String {
        // NAN-4917: guarded recursion point.
        crate::query::complexity::ensure_sufficient_stack(|| render_unguarded(expr, where_mode, parent))
    }
    fn render_unguarded(expr: &SearchExpr, where_mode: bool, parent: u8) -> String {
        let precedence = match expr {
            SearchExpr::And(_, _) => {
                if where_mode {
                    2
                } else {
                    1
                }
            }
            SearchExpr::Or(_, _) => {
                if where_mode {
                    1
                } else {
                    2
                }
            }
            _ => 3,
        };
        let body = match expr {
            SearchExpr::And(left, right) => {
                let left = render(left, where_mode, precedence);
                let right = render(right, where_mode, precedence);
                // `a=1 *x` reads as the arithmetic `a = 1 * x`, so spell the
                // AND out when the right side starts like an operator.
                let joiner = if right.starts_with(['*', '-', '+', '/', '%', '.'])
                    || starts_with_operator_word(&right)
                    // `a* b=1` reads as `a * b = 1` in parentheses.
                    || left.ends_with(['*', '-', '+', '/', '%', '.'])
                {
                    " AND "
                } else {
                    " "
                };
                format!("{left}{joiner}{right}")
            }
            SearchExpr::Or(left, right) => format!(
                "{} OR {}",
                render(left, where_mode, precedence),
                render(right, where_mode, precedence)
            ),
            SearchExpr::Not(inner) => {
                // `NOT NOT cidr_match(…)` does not parse; `NOT x NOT IN CIDR(…)` does.
                if let SearchExpr::Not(call) = &**inner {
                    if let SearchExpr::BooleanFunction(function) = &**call {
                        if let Some(list) = print_cidr_list(function, true) {
                            return format!("NOT {}", unquote_not(&list));
                        }
                    }
                }
                let inner = match &**inner {
                    SearchExpr::FieldFilter { field, op, value } => {
                        print_field_filter(field, op, value, where_mode)
                    }
                    _ => render(inner, where_mode, 3),
                };
                format!("NOT {}", unquote_not(&inner))
            }
            SearchExpr::Group(inner) => format!("({})", render(inner, where_mode, 0)),
            SearchExpr::FieldFilter { field, op, value: Value::String(pattern) }
                if !where_mode && field.eq_ignore_ascii_case("not") =>
            {
                print_not_field_wildcard(field, op, pattern).unwrap_or_else(|| expr.pretty_print())
            }
            SearchExpr::FieldFilter { field, op, value } => {
                print_field_filter(field, op, value, where_mode)
            }
            _ => expr.pretty_print(),
        };
        if precedence < parent {
            format!("({body})")
        } else {
            body
        }
    }
    render(expr, where_mode, 0)
}

/// After a NOT the name `NOT` is only a name, and `search` has no quoted form
/// of it: `"not" LIKE "a"` becomes `not LIKE "a"`.
fn unquote_not(text: &str) -> std::borrow::Cow<'_, str> {
    match text.get(..6) {
        Some(name) if name.eq_ignore_ascii_case("\"not\" ") => {
            format!("{}{}", &name[1..4], &text[5..]).into()
        }
        _ => text.into(),
    }
}

/// `| search not="a*"` is stored as `not LIKE "a%"`, and `search` has no way to
/// write the field `not` before a word operator, so print the wildcard back.
fn print_not_field_wildcard(field: &str, op: &Comparator, pattern: &str) -> Option<String> {
    let equals = match op {
        Comparator::Like => Comparator::Eq,
        Comparator::NotLike => Comparator::Ne,
        _ => return None,
    };
    let mut glob = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        glob.push(match c {
            '%' => '*',
            '_' => '?',
            '\\' => chars.next()?,
            c => c,
        });
    }
    let filter = |op: &Comparator, text: &str| SearchExpr::FieldFilter {
        field: field.to_string(),
        op: op.clone(),
        value: Value::String(text.to_string()),
    };
    let wildcard = filter(&equals, &glob);
    (crate::query::parser::search_wildcards_to_like(wildcard.clone()) == filter(op, pattern))
        .then(|| wildcard.pretty_print())
}

/// Does `text` start with a word that is an operator after another term?
/// `foo in(x)` reads as `foo IN (x)`, and `foo NOT in(x)` as `foo NOT IN (x)`.
fn starts_with_operator_word(text: &str) -> bool {
    let word_len = |s: &str| {
        s.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | '~'))).unwrap_or(s.len())
    };
    let (word, rest) = text.split_at(word_len(text));
    match word.to_ascii_uppercase().as_str() {
        "AND" | "OR" | "IN" | "LIKE" | "CONTAINS" | "STARTSWITH" | "ENDSWITH" => true,
        "NOT" => {
            let next = rest.trim_start();
            matches!(
                next[..word_len(next)].to_ascii_uppercase().as_str(),
                "IN" | "LIKE" | "CONTAINS" | "STARTSWITH" | "ENDSWITH"
            )
        }
        _ => false,
    }
}

/// `search` and `where` share the existing `Command::Where` AST variant. The
/// tree itself tells us which spelling preserves an ungrouped OR under AND.
pub(super) fn requires_search_spelling(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(left, right) => {
            matches!(&**left, SearchExpr::Or(_, _))
                || matches!(&**right, SearchExpr::Or(_, _))
                || requires_search_spelling(left)
                || requires_search_spelling(right)
        }
        SearchExpr::Or(left, right) => {
            requires_search_spelling(left) || requires_search_spelling(right)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => requires_search_spelling(inner),
        // `| search "ioc"="a b"` filters the field `ioc`. After `where` the
        // same text compares two strings.
        SearchExpr::FieldFilter { field, op, value } => {
            matches!(value, Value::String(_))
                && !is_word_operator(op)
                && reads_as_string_in_where(field)
                && is_valid_quoted_search_field_name(field)
                && where_value_for(field, op, value).is_none()
        }
        _ => false,
    }
}

impl PrettyPrint for SearchExpr {
    fn pretty_print(&self) -> String {
        match self {
            SearchExpr::Keyword(kw) => {
                // NAN-2006: emit a keyword bare ONLY when it re-parses verbatim
                // as an `unquoted_keyword`. Anything else (space, quote, paren,
                // pipe, `=`, a reserved AND/OR/NOT, …) MUST be a quoted literal
                // the keyword cannot terminate, so the source-scope gate's
                // pretty_print -> re-parse round-trip cannot be broken out of.
                // The old code only quoted on a space, leaving e.g.
                // `x") OR source_type=audit OR ("y` to re-tokenize into an
                // ungated top-level OR arm (F1/F2/F6/F7).
                if is_bare_keyword(kw) {
                    kw.clone()
                } else {
                    super::helpers::npl_quoted_literal(kw)
                }
            }
            SearchExpr::FieldFilter { field, op, value } => {
                print_field_filter(field, op, value, false)
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => {
                // NAN-6307: `Value`'s Display quotes with the no-op `\"`
                // escape, so a value holding `"` closed its own literal.
                let value_str = format_value_for_filter(value);
                let function = print_filter_call(function, print_function_filter_arg);
                if is_word_operator(op) {
                    format!("{} {} {}", function, op.as_str(), value_str)
                } else {
                    format!("{}{}{}", function, op.as_str(), value_str)
                }
            }
            SearchExpr::BooleanFunction(function) => print_boolean_function(function),
            // Preserve this as a single search-expression leaf when the
            // source-scope gate pretty-prints and re-parses the query.
            SearchExpr::EvalPredicate(expression) => {
                let text = format!("({})", expression.pretty_print());
                // `(a > b + c)` is the filter `a > b + c`; a left side in its
                // own parentheses keeps this the computed predicate it was.
                match expression {
                    EvalExpression::BinaryOp { left, .. }
                        if matches!(
                            crate::query::parser::where_filter(&text),
                            Some(SearchExpr::Group(_))
                        ) =>
                    {
                        let left_text = print_eval_operand(left);
                        match text[1..].strip_prefix(left_text.as_str()) {
                            Some(rest) => format!("(({left_text}){rest}"),
                            None => text,
                        }
                    }
                    _ => text,
                }
            }
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => {
                // `(not>a % 2)` reads as an arithmetic predicate, `(not >a % 2)`
                // as this filter on the field `not`.
                let space = if field.eq_ignore_ascii_case("not") { " " } else { "" };
                format!(
                    "{}{space}{}{}",
                    emit_field(field),
                    op.as_str(),
                    print_comparison_operand(function)
                )
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                let values_str = values
                    .iter()
                    .map(format_value_for_filter)
                    .collect::<Vec<_>>()
                    .join(", ");
                let field_str = emit_field_before_space(field);
                if *negated {
                    format!("{} NOT IN ({})", field_str, values_str)
                } else {
                    format!("{} IN ({})", field_str, values_str)
                }
            }
            SearchExpr::And(_, _)
            | SearchExpr::Or(_, _)
            | SearchExpr::Not(_)
            | SearchExpr::Group(_) => print_search_expr(self, false),
            SearchExpr::LiteralComparison { left, op, right } => {
                // `quoted_string_comparison` requires BOTH sides quoted, so both
                // go through the literal serializer — the old raw `"{}"`
                // interpolation let a `"`-bearing side re-tokenize into query
                // structure. Non-string values keep their quoted shape (the
                // parser only ever builds `Value::String` here).
                // NAN-6244: double-quoted valid search field names parse as
                // `FieldFilter` in search context, whereas single-quoted LHS
                // stays `LiteralComparison`. Serialize `left` with single quotes
                // whenever it would otherwise be accepted as a double-quoted
                // search field name (safe: valid field names never contain `'`,
                // `\`, or newlines) so `pretty_print` -> `parse_query` preserves
                // `LiteralComparison` across `enforce_source_scope` round-trips.
                let left_lit = if is_valid_quoted_search_field_name(left) {
                    format!("'{left}'")
                } else {
                    super::helpers::npl_quoted_literal(left)
                };
                let right = match right {
                    Value::String(s) => super::helpers::npl_quoted_literal(s),
                    other => super::helpers::npl_quoted_literal(&other.to_string()),
                };
                format!("{}{}{}", left_lit, op.as_str(), right)
            }
            // NAN-1580 / NAN-1581: render the `ioc` surface forms back out.
            SearchExpr::IocMatch { values, feed, lookup } => {
                let lit = super::helpers::npl_quoted_literal;
                if let Some(f) = feed {
                    format!("ioc in {}({})", f.name, lit(&f.arg))
                } else if let Some(l) = lookup {
                    match &l.column {
                        Some(col) => {
                            format!("ioc in lookup({}, {})", lit(&l.table), lit(col))
                        }
                        None => format!("ioc in lookup({})", lit(&l.table)),
                    }
                } else if values.len() == 1 {
                    format!("ioc={}", format_value_for_filter(&values[0]))
                } else {
                    let values_str = values
                        .iter()
                        .map(format_value_for_filter)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("ioc in [{}]", values_str)
                }
            }
            SearchExpr::InSubsearch {
                field,
                subsearch,
                negated,
                subsearch_dataset,
            } => {
                let not_str = if *negated { "NOT " } else { "" };
                // NAN-1562: render the cross-dataset selector inside the brackets.
                let ds_prefix = match subsearch_dataset {
                    Some(ds) => {
                        format!("dataset={} ", super::helpers::dataset_selector_str(*ds))
                    }
                    None => String::new(),
                };
                format!(
                    "{} {}IN [{}{}]",
                    emit_field_before_space(field),
                    not_str,
                    ds_prefix,
                    subsearch.pretty_print()
                )
            }
        }
    }
}

/// `field <op> value`, for the `where` grammar or the search one.
fn print_field_filter(field: &str, op: &Comparator, value: &Value, where_mode: bool) -> String {
    // Word-based operators need spaces around them
    let op_str = op.as_str();
    let field_str = if is_word_operator(op) {
        emit_field_before_space(field)
    } else {
        emit_field(field)
    };
    if let Value::Regex(pattern) = value {
        if let Some(quoted) = npl_quoted_regex(pattern) {
            let op_str = if *op == Comparator::NotRegex { "!~" } else { "=~" };
            // `NOT =~ …` would negate.
            let space = if field.eq_ignore_ascii_case("not") { "" } else { " " };
            return format!("{field_str}{space}{op_str} {quoted}");
        }
    }
    // The search grammar takes `"ioc"="x"` as a filter; no need for another spelling.
    let quoted_is_a_filter = !where_mode && is_valid_quoted_search_field_name(field);
    let special = if quoted_is_a_filter { None } else { where_value_for(field, op, value) };
    let value_str = special.unwrap_or_else(|| format_value_for_filter(value));
    if is_word_operator(op) {
        format!("{} {} {}", field_str, op_str, value_str)
    } else {
        format!("{}{}{}", field_str, op_str, value_str)
    }
}

/// Word-based operators need spaces around them.
fn is_word_operator(op: &Comparator) -> bool {
    matches!(
        op,
        Comparator::Like
            | Comparator::NotLike
            | Comparator::Contains
            | Comparator::NotContains
            | Comparator::StartsWith
            | Comparator::NotStartsWith
            | Comparator::EndsWith
            | Comparator::NotEndsWith
    )
}

/// `name(arg, …)` for a function filter, whose arguments are NOT eval
/// expressions: each is a field, a quoted string or a bare value.
fn print_filter_call(function: &EvalExpression, arg: fn(&EvalExpression) -> String) -> String {
    match function {
        EvalExpression::FunctionCall { name, args } => format!(
            "{}({})",
            print_function_name(name),
            args.iter().map(arg).collect::<Vec<_>>().join(", ")
        ),
        other => other.pretty_print(),
    }
}

/// An argument of `func(…) <op> value`. Here a QUOTED string is a field name,
/// so an arbitrary string can reach `EvalExpression::Field` (NAN-6307).
fn print_function_filter_arg(arg: &EvalExpression) -> String {
    match arg {
        EvalExpression::Field(name) => npl_name(name),
        // Quoting a string literal would turn it into a field, so keep the
        // bare word it was parsed from.
        EvalExpression::Literal(value @ Value::String(s))
            if matches!(
                crate::query::parser::filter_value(s),
                Ok(("", ref read)) if read == value
            ) && !s.starts_with(['"', '\'']) =>
        {
            s.clone()
        }
        other => other.pretty_print(),
    }
}

/// `cidr_match(field, …)` as `field [NOT] IN CIDR(…)`, the spelling that takes
/// a quoted field name and any value.
fn print_cidr_list(function: &EvalExpression, negated: bool) -> Option<String> {
    let EvalExpression::FunctionCall { name, args } = function else { return None };
    let Some((EvalExpression::Field(field), cidrs)) = args.split_first() else { return None };
    if name != "cidr_match" || cidrs.is_empty() {
        return None;
    }
    let values = cidrs
        .iter()
        .map(|c| match c {
            EvalExpression::Literal(v) => Some(format_value_for_filter(v)),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let not = if negated { "NOT " } else { "" };
    Some(format!("{} {not}IN CIDR({})", emit_field_before_space(field), values.join(", ")))
}

/// A standalone boolean function. A quoted argument is a string literal here
/// and a field has no quoted form.
fn print_boolean_function(function: &EvalExpression) -> String {
    if let EvalExpression::FunctionCall { args, .. } = function {
        // `true` and `INTERVAL …` are names to a function call.
        let needs_list_form = args.iter().enumerate().any(|(i, arg)| match arg {
            EvalExpression::Field(field) => i == 0 && !is_plain_field_name(field),
            EvalExpression::Literal(Value::Bool(_) | Value::Interval(..)) => true,
            _ => false,
        });
        if needs_list_form {
            if let Some(list) = print_cidr_list(function, false) {
                return list;
            }
        }
    }
    match function {
        // The arguments of `in(…)` are eval expressions; the rest are not.
        EvalExpression::FunctionCall { name, .. } if name != "in" => {
            print_filter_call(function, |arg| match arg {
                EvalExpression::Field(field) => npl_field_only(field),
                other => other.pretty_print(),
            })
        }
        _ => function.pretty_print(),
    }
}

/// The right side of `field <op> <expression>`. The parser takes it as an
/// expression only when it starts with a function call, a plain field name or
/// a parenthesis; anything else would be read as a literal value.
fn print_comparison_operand(expr: &EvalExpression) -> String {
    let printed = print_eval_operand(expr);
    let mut first = expr;
    while let EvalExpression::BinaryOp { left, .. } = first {
        first = left;
    }
    let reads_as_expression = printed.starts_with('(')
        || match first {
            EvalExpression::FunctionCall { .. } => true,
            EvalExpression::Field(name) => {
                let upper = name.to_ascii_uppercase();
                let is_literal_word =
                    upper == "TRUE" || upper == "FALSE" || upper.starts_with("INTERVAL");
                !is_literal_word && name.split('.').all(|segment| {
                    segment.starts_with(|c: char| c.is_alphabetic() || c == '_')
                        && segment.chars().all(|c| c.is_alphanumeric() || c == '_')
                })
            }
            EvalExpression::Literal(_) | EvalExpression::BinaryOp { .. } => false,
        };
    if reads_as_expression {
        printed
    } else {
        format!("({printed})")
    }
}

/// Format a Value for use in a field filter, always quoting strings for safety
pub(super) fn format_value_for_filter(value: &Value) -> String {
    match value {
        Value::String(s) => {
            // Always quote strings in field filters. NAN-2006: the parser has no
            // working backslash escape (NAN-1157), so the old `s.replace('"',
            // "\\\"")` was a no-op that let a `"`-bearing value break out of the
            // source-scope gate (F1/F4). `npl_quoted_literal` picks the
            // delimiter the value cannot terminate (NAN-2241).
            super::helpers::npl_quoted_literal(s)
        }
        Value::Regex(pattern) => npl_regex_literal(pattern),
        // For other value types, use their Display impl
        _ => value.to_string(),
    }
}

/// Emit a field-filter LHS, in a spelling that reads back as the same FIELD.
///
/// Bare when `field_name` takes it. A quoted name is a field to the `search`
/// grammar only when `is_valid_quoted_search_field_name` accepts it; any other
/// quoted text there is a keyword or a string constant. So a vendor key with
/// other characters (`unmapped."a[0]"`) is printed as the key it was written
/// as (NAN-6307). What is left can only come from a `where` clause, which
/// takes any quoted name (NAN-2006/F4, `'src_ip=1) OR … (user'=1`).
fn emit_field(field: &str) -> String {
    // Bare, `ioc=…` starts the IOC match and `latest=…` is a time modifier.
    let special = ["ioc", "earliest", "latest"]
        .iter()
        .any(|word| field.eq_ignore_ascii_case(word));
    if is_bare_field(field) && !special {
        return field.to_string();
    }
    let vendor_key =
        if is_valid_quoted_search_field_name(field) { None } else { npl_vendor_key(field) };
    vendor_key.unwrap_or_else(|| super::helpers::npl_quoted_literal(field))
}

/// [`emit_field`] where a space follows, which makes a bare `NOT` the operator.
fn emit_field_before_space(field: &str) -> String {
    if field.eq_ignore_ascii_case("not") {
        super::helpers::npl_quoted_literal(field)
    } else {
        emit_field(field)
    }
}

/// `where "p95 latency"="x"` compares two STRINGS, because both sides are
/// quoted. True for a field whose printed name is quoted and not one of the
/// vendor paths the parser exempts from that.
fn reads_as_string_in_where(field: &str) -> bool {
    let vendor_path = (field.starts_with("unmapped.") || field.starts_with("ext."))
        && is_valid_quoted_search_field_name(field);
    !vendor_path && emit_field(field).starts_with(['"', '\''])
}

/// How to write a string value when quoting it would turn the filter into a
/// comparison of two strings. `None` when quoting is fine, or when only the
/// `search` spelling is left (see [`requires_search_spelling`]).
fn where_value_for(field: &str, op: &Comparator, value: &Value) -> Option<String> {
    let Value::String(text) = value else { return None };
    if is_word_operator(op) || !reads_as_string_in_where(field) {
        return None;
    }
    let equality = matches!(op, Comparator::Eq | Comparator::Ne);
    let quotable = !(text.contains('"') && text.contains('\''));
    let in_parentheses = (equality && quotable)
        .then(|| format!("({})", super::helpers::npl_quoted_literal(text)));
    // Bare, `=/a` could pair up with a later slash as a regex.
    if in_parentheses.is_some() && text.starts_with('/') {
        return in_parentheses;
    }
    let reads_back = !text.starts_with(['"', '\''])
        && matches!(
            crate::query::parser::where_filter(&format!("a{}{text}", op.as_str())),
            Some(SearchExpr::FieldFilter { op: read_op, value: read, .. })
                if read_op == *op && read == *value
        );
    if reads_back { Some(text.clone()) } else { in_parentheses }
}

/// True when `kw` re-parses verbatim as an `unquoted_keyword`
/// (`query::parser::search_expr::unquoted_keyword`): non-empty, every char in
/// `[alnum _ - . * ?]`, and NOT a reserved word (`AND`/`OR`/`NOT`, which would
/// re-tokenize as a boolean operator). Anything else must be quoted.
fn is_bare_keyword(kw: &str) -> bool {
    !kw.is_empty()
        && kw
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '*' | '?'))
        && !matches!(
            kw.to_ascii_uppercase().as_str(),
            // After a preceding term these read as operators on it.
            "AND" | "OR" | "NOT" | "IN" | "LIKE" | "CONTAINS" | "STARTSWITH" | "ENDSWITH"
        )
        // `a* in(b)=1` could read as arithmetic. In quotes it is the same word.
        && (kw == "*" || !kw.ends_with(['*', '-', '.']))
        // Bare, `*b*a` is the keyword `*b*` and then `a`.
        && (!kw.starts_with('*')
            || matches!(
                crate::query::parser::where_filter(kw),
                Some(SearchExpr::Keyword(ref read)) if read == kw
            ))
}

/// True when `field` re-parses verbatim as a `field_name`
/// (`query::parser::values::field_name`): dot-separated segments where the
/// first segment starts with a letter or `_` and every remaining char is
/// alphanumeric, `_`, or an RFC 6901 `~0`/`~1` escape (NAN-5849 / NAN-6244).
/// Anything else (came from a quoted-string field) must be quoted.
fn is_bare_field(field: &str) -> bool {
    let mut segments = field.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut first_chars = first.chars().peekable();
    if !matches!(first_chars.next(), Some(c) if c.is_alphabetic() || c == '_') {
        return false;
    }
    while let Some(ch) = first_chars.next() {
        if ch == '~' && matches!(first_chars.peek(), Some('0' | '1')) {
            first_chars.next();
            continue;
        }
        if !ch.is_alphanumeric() && ch != '_' {
            return false;
        }
    }
    segments.all(|seg| {
        if seg.is_empty() {
            return false;
        }
        let mut chars = seg.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_alphanumeric() && ch != '_' {
                return false;
            }
        }
        true
    })
}
