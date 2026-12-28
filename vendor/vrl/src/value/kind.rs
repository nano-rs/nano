//! The `kind` module has all relevant types related to progressive type checking.

mod builder;
mod collection;
mod comparison;
mod conversion;
mod crud;
mod debug;

pub mod merge;

pub use crud::*;

use std::collections::BTreeMap;

pub use collection::{Collection, Field, Index, Unknown};

use super::Value;

/// The type (kind) of a given value.
///
/// This struct tracks the known states a type can have. By allowing one type to have multiple
/// states, the type definition can be progressively refined.
#[derive(Debug, Clone, Eq, PartialOrd)]
pub struct Kind {
    // NOTE: The internal API uses `Option` over `bool` for primitive types, as it makes internal
    // usage of the API easier to work with. There is no impact on the memory size of the type.
    bytes: Option<()>,
    integer: Option<()>,
    float: Option<()>,
    boolean: Option<()>,
    timestamp: Option<()>,
    regex: Option<()>,
    null: Option<()>,
    undefined: Option<()>,
    // NOTE: The collections are boxed to keep `Kind` small. Without the indirection, each
    // collection inlines a `BTreeMap` plus an `Unknown`, making `Kind` large enough to trip
    // `clippy::result_large_err` when it appears in `Result` error variants.
    array: Option<Box<Collection<Index>>>,
    object: Option<Box<Collection<Field>>>,
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_any() {
            return f.write_str("any");
        }

        // For collections, we expand to a more descriptive representation only
        // if the type can only be this collection.
        if self.is_exact() {
            if let Some(object) = &self.object {
                return object.fmt(f);
            } else if let Some(array) = &self.array {
                return array.fmt(f);
            }
        }

        let mut kinds = vec![];

        if self.contains_bytes() {
            kinds.push("string");
        }
        if self.contains_integer() {
            kinds.push("integer");
        }
        if self.contains_float() {
            kinds.push("float");
        }
        if self.contains_boolean() {
            kinds.push("boolean");
        }
        if self.contains_timestamp() {
            kinds.push("timestamp");
        }
        if self.contains_regex() {
            kinds.push("regex");
        }
        if self.contains_null() {
            kinds.push("null");
        }
        if self.contains_undefined() {
            kinds.push("undefined");
        }
        if self.contains_array() {
            kinds.push("array");
        }
        if self.contains_object() {
            kinds.push("object");
        }

        if kinds.is_empty() {
            return f.write_str("never");
        }

        let len = kinds.len();
        for (i, kind) in kinds.into_iter().enumerate() {
            if i != 0 {
                if i == len - 1 {
                    f.write_str(" or ")?;
                } else {
                    f.write_str(", ")?;
                }
            }
            kind.fmt(f)?;
        }

        Ok(())
    }
}

impl PartialEq for Kind {
    fn eq(&self, other: &Self) -> bool {
        // Canonicalization leaves the scalar states alone, and identical representations have
        // identical canonical forms: only allocate when collections differ in representation.
        if !self.same_scalars(other) {
            return false;
        }
        if self.same_repr(other) {
            return true;
        }
        let a = self.canonicalize();
        let b = other.canonicalize();

        if a.bytes != b.bytes {
            return false;
        }
        if a.integer != b.integer {
            return false;
        }
        if a.float != b.float {
            return false;
        }
        if a.boolean != b.boolean {
            return false;
        }
        if a.timestamp != b.timestamp {
            return false;
        }
        if a.regex != b.regex {
            return false;
        }
        if a.null != b.null {
            return false;
        }
        if a.undefined != b.undefined {
            return false;
        }
        if a.array != b.array {
            return false;
        }
        if a.object != b.object {
            return false;
        }
        true
    }
}

impl Kind {
    fn same_scalars(&self, other: &Self) -> bool {
        self.bytes == other.bytes
            && self.integer == other.integer
            && self.float == other.float
            && self.boolean == other.boolean
            && self.timestamp == other.timestamp
            && self.regex == other.regex
            && self.null == other.null
            && self.undefined == other.undefined
    }

    /// Structural equality without canonicalization (sufficient, not necessary, for `==`).
    pub(in crate::value::kind) fn same_repr(&self, other: &Self) -> bool {
        fn opt<T: Ord + Clone>(a: Option<&Collection<T>>, b: Option<&Collection<T>>) -> bool {
            match (a, b) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same_repr(b),
                _ => false,
            }
        }
        self.same_scalars(other)
            && opt(self.array.as_deref(), other.array.as_deref())
            && opt(self.object.as_deref(), other.object.as_deref())
    }

    /// Returns a Kind type in a standard / simple representation.
    #[must_use]
    pub fn canonicalize(&self) -> Self {
        let mut output = self.clone();

        if let Some(object) = &mut output.object {
            **object = object.canonicalize();
        }
        if let Some(array) = &mut output.array {
            **array = array.canonicalize();
        }
        output
    }
}

impl From<&Value> for Kind {
    fn from(value: &Value) -> Self {
        match value {
            Value::Bytes(_) | Value::String(_) => Self::bytes(),
            Value::Integer(_) => Self::integer(),
            Value::Float(_) => Self::float(),
            Value::Boolean(_) => Self::boolean(),
            Value::Timestamp(_) => Self::timestamp(),
            Value::Regex(_) => Self::regex(),
            Value::Null => Self::null(),

            Value::Object(object) => Self::object(
                object
                    .iter()
                    .map(|(k, v)| (k.clone().into(), v.into()))
                    .collect::<BTreeMap<_, _>>(),
            ),

            Value::Array(array) => Self::array(
                array
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (i.into(), v.into()))
                    .collect::<BTreeMap<_, _>>(),
            ),
        }
    }
}

impl From<Value> for Kind {
    fn from(value: Value) -> Self {
        (&value).into()
    }
}

// nano (NAN-6180): not upstream. See vendor/README.md.
#[cfg(test)]
mod structural_equality_tests {
    use super::*;

    /// Kinds built from `inner`: every way a collection can hold a child kind, known or unknown.
    fn wrap(inner: &[Kind]) -> Vec<Kind> {
        let mut kinds = vec![
            Kind::object(Collection::empty()),
            Kind::object(Collection::any()),
            Kind::object(Collection::json()),
            Kind::array(Collection::empty()),
            Kind::array(Collection::any()),
        ];
        for kind in inner {
            let object = |known: &[&str], unknown: Kind| {
                let known = known.iter().map(|k| ((*k).into(), kind.clone()));
                Collection::from_parts(known.collect::<BTreeMap<_, _>>(), unknown)
            };
            kinds.push(Kind::object(object(&["a"], Kind::undefined())));
            kinds.push(Kind::object(object(&["a", "b"], Kind::undefined())));
            // A known field that only repeats the unknown one: a different representation of the
            // same type, so equality has to canonicalize.
            kinds.push(Kind::object(object(&["a"], kind.clone())));
            kinds.push(Kind::object(object(&[], kind.clone())));
            kinds.push(Kind::object(object(&["a"], Kind::any())));
            kinds.push(Kind::object(object(&["a"], Kind::undefined())).or_null());
            kinds.push(Kind::array(Collection::from_unknown(kind.clone())));
            kinds.push(Kind::array(Collection::from_parts(
                BTreeMap::from([(0.into(), kind.clone())]),
                kind.clone(),
            )));
        }
        kinds
    }

    fn kinds() -> Vec<Kind> {
        let scalars = vec![
            Kind::never(),
            Kind::undefined(),
            Kind::bytes(),
            Kind::integer().or_undefined(),
            Kind::json(),
            Kind::any(),
        ];
        let one = wrap(&scalars);
        let two = wrap(&one[..one.len().min(24)]);
        scalars.into_iter().chain(one).chain(two).collect()
    }

    /// `Kind::eq` as upstream 0.38.0 wrote it. Children compare with the patched `eq`, which the
    /// same test covers one level down.
    fn upstream_eq(a: &Kind, b: &Kind) -> bool {
        let (a, b) = (a.canonicalize(), b.canonicalize());
        a.same_scalars(&b) && a.array == b.array && a.object == b.object
    }

    #[test]
    fn equality_agrees_with_canonical_equality() {
        let kinds = kinds();
        let (mut equal, mut only_canonical) = (0, 0);
        for a in &kinds {
            for b in &kinds {
                let want = upstream_eq(a, b);
                assert_eq!(a == b, want, "{a:?} == {b:?}");
                assert!(want || !a.same_repr(b), "{a:?} same_repr {b:?}");
                equal += usize::from(want);
                only_canonical += usize::from(want && !a.same_repr(b));
            }
        }
        assert!(equal > kinds.len() && only_canonical > 0, "{equal} {only_canonical}");
    }

    /// `LocalEnv::merge` and `ExternalEnv::merge` skip the union when both sides share one `Arc`.
    #[test]
    fn union_with_itself_changes_nothing() {
        for kind in kinds() {
            assert_eq!(kind.union(kind.clone()), kind, "{kind:?}");
        }
    }
}
