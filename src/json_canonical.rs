//! Canonical JSON projection used by legacy provider and gateway boundaries.
//!
//! Before the ACP dependency graph enabled `serde_json`'s `preserve_order`
//! feature, `serde_json::Map` was a sorted `BTreeMap`, so every object
//! serialized through `serde_json::to_string` produced recursively sorted
//! keys. Persisted idempotency hashes, provider request fingerprints, and the
//! provider wire adapters all recorded that byte stream.
//!
//! `preserve_order` switches the map to insertion order. This module restores
//! the historical projection at the boundaries that own a byte contract:
//! object keys are sorted at every depth, array order and scalar values are
//! preserved, and JSON text is re-encoded only through the same serde encoder
//! that produced the historical bytes.

use serde_json::{Map, Value};

/// Recursively sorts object keys while preserving array order and scalar
/// values.
///
/// This is exactly the projection `serde_json` applied when its map was a
/// `BTreeMap`: object insertion order is irrelevant at any depth, arrays keep
/// their order, and scalars are untouched.
pub(crate) fn canonicalize_json_keys(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut canonical = Map::new();
            for (key, nested) in object {
                canonical.insert(key.clone(), canonicalize_json_keys(nested));
            }
            canonical.sort_keys();
            Value::Object(canonical)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_keys).collect()),
        scalar => scalar.clone(),
    }
}

/// Serializes one value with recursively sorted object keys.
///
/// Number formatting, string escaping, and array order match the historical
/// `serde_json::to_string` bytes because the same encoder is used after the
/// key projection.
pub(crate) fn to_canonical_string(value: &Value) -> serde_json::Result<String> {
    serde_json::to_string(&canonicalize_json_keys(value))
}

/// Re-encodes one JSON document as canonical text.
///
/// Returns `None` when the text is not JSON; callers keep their own refusal or
/// pass-through semantics for non-JSON payloads such as form bodies.
pub(crate) fn canonicalize_json_text(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    to_canonical_string(&value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn object_keys_are_sorted_recursively() {
        let value = json!({
            "z": 1,
            "a": {"beta": true, "alpha": "x"},
            "m": [{"y": 2, "b": 3}],
        });

        assert_eq!(
            to_canonical_string(&value).expect("canonical json"),
            r#"{"a":{"alpha":"x","beta":true},"m":[{"b":3,"y":2}],"z":1}"#
        );
    }

    #[test]
    fn reordered_nested_keys_converge_but_array_order_stays_significant() {
        let first: Value = serde_json::from_str(
            r#"{"z":1,"a":{"beta":true,"alpha":"x"},"items":[{"z":2,"a":1},{"b":"keep-order"}]}"#,
        )
        .expect("first payload");
        let second: Value = serde_json::from_str(
            r#"{"items":[{"a":1,"z":2},{"b":"keep-order"}],"a":{"alpha":"x","beta":true},"z":1}"#,
        )
        .expect("second payload");

        let first = to_canonical_string(&first).expect("first canonical");
        let second = to_canonical_string(&second).expect("second canonical");
        assert_eq!(first, second);

        // Negative control: canonicalization must not reorder arrays, so the
        // same elements in a different order remain a different document.
        let reordered: Value =
            serde_json::from_str(r#"{"items":[{"b":"keep-order"},{"a":1,"z":2}]}"#)
                .expect("reordered array");
        let expected: Value = serde_json::from_str(
            r#"{"items":[{"z":2,"a":1},{"b":"keep-order"}],"a":{"beta":true,"alpha":"x"},"z":1}"#,
        )
        .expect("expected array");
        assert_ne!(
            to_canonical_string(&reordered).expect("reordered canonical"),
            to_canonical_string(&expected).expect("expected canonical"),
            "array order must remain significant"
        );
    }

    #[test]
    fn scalars_and_escapes_keep_their_serde_form() {
        let value = json!({
            "text": "line\n\"quoted\"\u{1f600}",
            "number": 1.5,
            "flag": false,
            "nothing": null,
        });

        assert_eq!(
            to_canonical_string(&value).expect("canonical json"),
            r#"{"flag":false,"nothing":null,"number":1.5,"text":"line\n\"quoted\"😀"}"#
        );
    }

    #[test]
    fn canonicalize_json_text_returns_none_for_non_json() {
        assert_eq!(canonicalize_json_text("grant_type=refresh_token"), None);
        assert_eq!(
            canonicalize_json_text(r#"{"b":2,"a":1}"#).as_deref(),
            Some(r#"{"a":1,"b":2}"#)
        );
    }
}
