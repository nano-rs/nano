//! XML parsing utilities. Exports functions and configuration structs
//! that are sufficient to process a `roxmltree::Node`.

use crate::compiler::prelude::*;
use regex::{Regex, RegexBuilder};
// Re-export `roxmltree` to match the public API of `process_node`.
use roxmltree::NodeType;
pub use roxmltree::{Document, Node};
use rust_decimal::prelude::Zero;
use std::sync::LazyLock;
use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
};

/// A lazily initialized regular expression that matches excess whitespace between XML/HTML tags.
///
/// This regex helps in cleaning up formatted or pretty-printed XML/HTML by removing unnecessary
/// spaces, newlines, or indentation between tags. It specifically looks for occurrences where
/// a `>` (closing tag or self-closing tag) is immediately followed by whitespace (spaces, tabs,
/// or newlines) and then a `<` (opening tag).
///
/// ## Notes
/// - This regex is compiled once and reused, improving performance.
/// - The `multi_line(true)` flag (if used with `RegexBuilder`) ensures it applies across multiple lines.
/// - This is particularly useful for XML minification or normalization before processing.
pub static XML_RE: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r">\s+?<")
        .multi_line(true)
        .build()
        .expect("trim regex failed")
});

pub static DEFAULT_TRIM: Value = Value::Boolean(true);
pub static DEFAULT_INCLUDE_ATTR: Value = Value::Boolean(true);
pub static DEFAULT_ATTR_PREFIX: Value = Value::from_static_str("@");
pub static DEFAULT_TEXT_KEY: Value = Value::from_static_str("text");
pub static DEFAULT_ALWAYS_USE_TEXT_KEY: Value = Value::Boolean(false);
pub static DEFAULT_PARSE_BOOL: Value = Value::Boolean(true);
pub static DEFAULT_PARSE_NULL: Value = Value::Boolean(true);
pub static DEFAULT_PARSE_NUMBER: Value = Value::Boolean(true);

/// The deepest element nesting `parse_xml` accepts (nano change, NAN-6313).
///
/// `Document::parse` and [`process_node`] call themselves once per level, and so
/// do the drop, clone and encoding of the nested [`Value`] they produce. Without
/// a limit a small document with thousands of nested tags overflows the thread's
/// stack, which aborts the whole process. Real log records nest a handful of levels.
///
/// Measured with attributes and several children on every level: 64 levels fit a
/// 64 KiB stack in a release build and need 1.25 MiB of the default 2 MiB thread
/// stack in an unoptimized one.
pub const MAX_XML_DEPTH: usize = 64;

/// Configuration to determine which XML options will be used when
/// parsing a roxmltree `Node`.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // Each flag controls an independent parsing behavior.
pub struct ParseXmlConfig<'a> {
    /// Include XML attributes. Default: true,
    pub include_attr: bool,
    /// XML attribute prefix, e.g. `<a href="test">` -> `{a: { "@href": "test }}`. Default: "@".
    pub attr_prefix: Cow<'a, str>,
    /// Key to use for text nodes when attributes are included. Default: "text".
    pub text_key: Cow<'a, str>,
    /// Always use text default (instead of flattening). Default: false.
    pub always_use_text_key: bool,
    /// Parse "true" or "false" as booleans. Default: true.
    pub parse_bool: bool,
    /// Parse "null" as null. Default: true.
    pub parse_null: bool,
    /// Parse numeric values as integers/floats. Default: true.
    pub parse_number: bool,
}

/// Used to keep Clippy's `too_many_argument` check happy.
#[derive(Debug, Default)]
pub struct ParseOptions {
    pub trim: Option<Value>,
    pub include_attr: Option<Value>,
    pub attr_prefix: Option<Value>,
    pub text_key: Option<Value>,
    pub always_use_text_key: Option<Value>,
    pub parse_bool: Option<Value>,
    pub parse_null: Option<Value>,
    pub parse_number: Option<Value>,
}

/// Parses an XML string into a structured `Resolved` format based on the provided `ParseOptions`.
///
/// This function processes an XML document, applying transformations and extracting elements
/// according to the given parsing options.
///
/// # Parameters
/// - `value`: A [`vrl::value::Value`](`crate::value::Value`) containing the XML string to be parsed.
/// - `options`: A `ParseOptions` struct that defines parsing behaviors, including:
///   - `trim`: Whether to remove excess whitespace between XML elements (default: `true`).
///   - `include_attr`: Whether to include XML attributes in the output (default: `true`).
///   - `attr_prefix`: The prefix used for attribute keys (default: `"@"`).
///   - `text_key`: The key used for text content within an element (default: `"text"`).
///   - `always_use_text_key`: Whether text values should always be wrapped in a text key (default: `false`).
///   - `parse_bool`: Whether to attempt parsing boolean values (default: `true`).
///   - `parse_null`: Whether to attempt parsing null values (default: `true`).
///   - `parse_number`: Whether to attempt parsing numeric values (default: `true`).
///
/// # Returns
/// - `Ok(Resolved)`: The structured representation of the parsed XML.
/// - `Err(String)`: If XML parsing fails or an error occurs during processing.
///
/// # Errors
/// - Returns an error if the input is not valid XML or if any step in processing fails.
#[allow(clippy::needless_pass_by_value)] // The public parser interface consumes its input value.
pub fn parse_xml(value: Value, options: ParseOptions) -> Resolved {
    let string = value.try_bytes_utf8_lossy()?;
    let trim = options
        .trim
        .unwrap_or_else(|| DEFAULT_TRIM.clone())
        .try_boolean()?;
    let include_attr = options
        .include_attr
        .unwrap_or_else(|| DEFAULT_INCLUDE_ATTR.clone())
        .try_boolean()?;
    let attr_prefix = Cow::from(
        options
            .attr_prefix
            .unwrap_or_else(|| DEFAULT_ATTR_PREFIX.clone())
            .try_bytes_utf8_lossy()?
            .into_owned(),
    );
    let text_key = Cow::from(
        options
            .text_key
            .unwrap_or_else(|| DEFAULT_TEXT_KEY.clone())
            .try_bytes_utf8_lossy()?
            .into_owned(),
    );
    let always_use_text_key = options
        .always_use_text_key
        .unwrap_or_else(|| DEFAULT_ALWAYS_USE_TEXT_KEY.clone())
        .try_boolean()?;
    let parse_bool = options
        .parse_bool
        .unwrap_or_else(|| DEFAULT_PARSE_BOOL.clone())
        .try_boolean()?;
    let parse_null = options
        .parse_null
        .unwrap_or_else(|| DEFAULT_PARSE_NULL.clone())
        .try_boolean()?;
    let parse_number = options
        .parse_number
        .unwrap_or_else(|| DEFAULT_PARSE_NUMBER.clone())
        .try_boolean()?;
    let config = ParseXmlConfig {
        include_attr,
        attr_prefix,
        text_key,
        always_use_text_key,
        parse_bool,
        parse_null,
        parse_number,
    };
    // Trim whitespace around XML elements, if applicable.
    let parse = if trim { trim_xml(&string) } else { string };
    if exceeds_depth(&parse, MAX_XML_DEPTH) {
        return Err(format!(
            "unable to parse xml: elements are nested more than {MAX_XML_DEPTH} levels deep"
        )
        .into());
    }
    let doc = Document::parse(&parse).map_err(|e| format!("unable to parse xml: {e}"))?;
    let value = process_node(doc.root(), &config);
    Ok(value)
}

/// Whether `xml` opens more than `limit` elements inside each other.
///
/// Reads the text with a loop before `Document::parse`, because that parser also
/// calls itself once per level. It only counts tags; it does not validate. On
/// well-formed input the count is exact. At the first malformed construct
/// `Document::parse` stops too, so what follows it cannot matter.
fn exceeds_depth(xml: &str, limit: usize) -> bool {
    let bytes = xml.as_bytes();
    let mut depth = 0_usize;
    let mut pos = 0;
    while let Some(offset) = xml[pos..].find('<') {
        let tag = pos + offset;
        let rest = &xml[tag..];
        let skip_to = |open: usize, close: &str| {
            rest[open..]
                .find(close)
                .map(|end| tag + open + end + close.len())
        };
        let next = if rest.starts_with("<!--") {
            skip_to(4, "-->")
        } else if rest.starts_with("<![CDATA[") {
            skip_to(9, "]]>")
        } else if rest.starts_with("<?") {
            skip_to(2, "?>")
        } else if rest.starts_with("</") {
            depth = depth.saturating_sub(1);
            skip_to(2, ">")
        } else {
            // A `>` or `/` inside a quoted attribute value does not end the tag.
            let mut quote = None;
            let end = bytes[tag + 1..].iter().position(|&byte| match quote {
                Some(open) => {
                    if byte == open {
                        quote = None;
                    }
                    false
                }
                None => {
                    if byte == b'"' || byte == b'\'' {
                        quote = Some(byte);
                    }
                    byte == b'>'
                }
            });
            end.map(|end| {
                let close = tag + 1 + end;
                if bytes[close - 1] != b'/' {
                    depth += 1;
                }
                close + 1
            })
        };
        if depth > limit {
            return true;
        }
        match next {
            Some(next) => pos = next,
            None => return false,
        }
    }
    false
}

/// Processes an XML `Node` and returns a VRL `Value`.
///
/// # Panics
///
/// Panics if the node structure violates `roxmltree`'s invariants for element
/// and text nodes.
#[must_use]
pub fn process_node(node: Node, config: &ParseXmlConfig) -> Value {
    // Helper to recurse over a `Node`s children, and build an object.
    let recurse = |node: Node| -> ObjectMap {
        let mut map = BTreeMap::new();

        // Expand attributes, if required.
        if config.include_attr {
            for attr in node.attributes() {
                map.insert(
                    format!("{}{}", config.attr_prefix, attr.name()).into(),
                    attr.value().into(),
                );
            }
        }

        for n in node.children().filter(|n| n.is_element() || n.is_text()) {
            let name = match n.node_type() {
                NodeType::Element => n.tag_name().name().into(),
                NodeType::Text => KeyString::from(config.text_key.as_ref()),
                _ => unreachable!("shouldn't be other XML nodes"),
            };

            // Transform the node into a VRL `Value`.
            let value = process_node(n, config);

            // If the key already exists, add it. Otherwise, insert.
            match map.entry(name) {
                Entry::Occupied(mut entry) => {
                    let v = entry.get_mut();

                    // Push a value onto the existing array, or wrap in a `Value::Array`.
                    match v {
                        Value::Array(v) => v.push(value),
                        v => {
                            let prev = std::mem::replace(v, Value::Array(Vec::with_capacity(2)));
                            if let Value::Array(v) = v {
                                v.extend_from_slice(&[prev, value]);
                            }
                        }
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(value);
                }
            }
        }

        map
    };

    match node.node_type() {
        NodeType::Root => Value::Object(recurse(node)),

        NodeType::Element => {
            match (
                config.always_use_text_key,
                node.attributes().len().is_zero(),
            ) {
                // If the node has attributes, *always* recurse to expand default keys.
                (_, false) if config.include_attr => Value::Object(recurse(node)),
                // If a text key should be used, always recurse.
                (true, true) => Value::Object(recurse(node)),
                // Otherwise, check the node count to determine what to do.
                _ => match node.children().count() {
                    // For a single node, 'flatten' the object if necessary.
                    1 => {
                        // Expect a single element.
                        let node = node.children().next().expect("expected 1 XML node");

                        // If the node is an element, treat it as an object.
                        if node.is_element() {
                            let mut map = BTreeMap::new();

                            map.insert(node.tag_name().name().into(), process_node(node, config));

                            Value::Object(map)
                        } else {
                            // Otherwise, 'flatten' the object by continuing processing.
                            process_node(node, config)
                        }
                    }
                    // For 2+ nodes, expand.
                    _ => Value::Object(recurse(node)),
                },
            }
        }
        NodeType::Text => process_text(node.text().expect("expected XML text node"), config),
        _ => unreachable!("shouldn't be other XML nodes"),
    }
}

/// Process a text node, and return the correct `Value` type based on config.
fn process_text<'a>(text: &'a str, config: &ParseXmlConfig<'a>) -> Value {
    match text {
        // Parse nulls.
        "" | "null" if config.parse_null => Value::Null,
        // Parse bools.
        "true" if config.parse_bool => true.into(),
        "false" if config.parse_bool => false.into(),
        // String numbers.
        _ if !config.parse_number => text.into(),
        // Parse numbers, falling back to string.
        _ => {
            // Attempt an integer first (effectively a subset of float).
            if let Ok(v) = text.parse::<i64>() {
                return v.into();
            }

            // Then a float.
            if let Ok(v) = text.parse::<f64>() {
                return Value::from_f64_or_zero(v);
            }

            // Fall back to string.
            text.into()
        }
    }
}

#[inline]
fn trim_xml(xml: &str) -> Cow<'_, str> {
    XML_RE.replace_all(xml, "><")
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn nested(levels: usize) -> Value {
        format!("{}x{}", "<a>".repeat(levels), "</a>".repeat(levels)).into()
    }

    #[test]
    fn accepts_nesting_up_to_the_limit() {
        // The default thread stack, set here so RUST_MIN_STACK cannot hide a regression.
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| assert!(parse_xml(nested(MAX_XML_DEPTH), ParseOptions::default()).is_ok()))
            .unwrap()
            .join()
            .unwrap();
        assert!(parse_xml(nested(MAX_XML_DEPTH + 1), ParseOptions::default()).is_err());
    }

    // The two deepest shapes. Attributes and several children per level take the
    // deepest call path in `process_node`. The same tag repeated on every level
    // makes an array on every level, so the value nests twice as deep as the XML.
    // The value is also cloned, encoded and dropped here, because each of those
    // walks the nesting too.
    #[test]
    fn full_records_at_the_limit_fit_the_default_stack() {
        // The innermost element is the last level.
        let levels = MAX_XML_DEPTH - 1;
        let shape = |open: &str, inner: &str, close: &str| {
            format!("{}{inner}{}", open.repeat(levels), close.repeat(levels))
        };
        for record in [
            shape(
                "<a b='1' c='two'><z>1</z><z d='3'>2</z><y/>t",
                "x",
                "u<w>9</w></a>",
            ),
            shape("<a b='1' c='two'><a/>", "<a>x</a>", "</a>"),
        ] {
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let value = parse_xml(record.into(), ParseOptions::default()).unwrap();
                    assert_eq!(value.clone(), value);
                    assert!(
                        serde_json::to_string(&value)
                            .unwrap()
                            .contains("\"@c\":\"two\"")
                    );
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }

    #[test]
    fn siblings_do_not_count_as_depth() {
        let wide = format!("<r>{}</r>", "<a><b>x</b></a>".repeat(5_000));
        assert!(parse_xml(wide.into(), ParseOptions::default()).is_ok());
        let late = format!(
            "<r><a/><b>x</b>{}x{}</r>",
            "<a>".repeat(MAX_XML_DEPTH),
            "</a>".repeat(MAX_XML_DEPTH)
        );
        assert!(parse_xml(late.into(), ParseOptions::default()).is_err());
    }

    #[test]
    fn only_real_open_tags_count() {
        let many = |piece: &str| format!("<r>{}</r>", piece.repeat(MAX_XML_DEPTH * 4));
        for piece in [
            "<a/>",
            "<a b='>' c=\"/>\"/>",
            "<a b=\"'>\">x</a>",
            "<!-- <a> -->",
            "<![CDATA[<a><b>]]>",
            "<?pi <a> ?>",
        ] {
            assert!(!exceeds_depth(&many(piece), MAX_XML_DEPTH), "{piece}");
            assert!(
                parse_xml(many(piece).into(), ParseOptions::default()).is_ok(),
                "{piece}"
            );
        }
        for piece in ["<a b='/'>", "<a b='/>'>", "<!-- </a> --><a>", "<é>"] {
            assert!(exceeds_depth(&many(piece), MAX_XML_DEPTH), "{piece}");
        }
        for broken in ["<", "<a", "<a b='", "<!--", "<![CDATA[", "<?", "</", "é<é"] {
            assert!(!exceeds_depth(broken, MAX_XML_DEPTH), "{broken}");
        }
    }

    // The process would abort, not fail, if any step recursed per level.
    #[test]
    fn very_deep_nesting_is_an_error_on_a_small_stack() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                for levels in [1_000, 100_000, 1_000_000] {
                    assert!(parse_xml(nested(levels), ParseOptions::default()).is_err());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
