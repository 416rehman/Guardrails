// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde_json::{Map, Value};

const LIST_MARKER: &str = "[]";

/// Sets `path` in `target`, creating the maps on the way. A segment ending in `[]` is a list
/// holding one map.
pub fn insert_dotted_value(target: &mut Map<String, Value>, path: &str, value: Value) {
    let Some((head, rest)) = path.split_once('.') else {
        target.insert(path.to_owned(), value);
        return;
    };
    let (name, listed) = match head.strip_suffix(LIST_MARKER) {
        Some(name) => (name, true),
        None => (head, false),
    };
    let slot = target
        .entry(name.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if listed {
        if !slot.is_array() {
            *slot = Value::Array(vec![Value::Object(Map::new())]);
        }
        if let Some(Value::Object(inner)) = slot.as_array_mut().and_then(|list| list.first_mut()) {
            insert_dotted_value(inner, rest, value);
        }
        return;
    }
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    if let Some(inner) = slot.as_object_mut() {
        insert_dotted_value(inner, rest, value);
    }
}

/// Whether the map holding the last segment of `path` already exists in `target`.
pub(crate) fn parent_exists(target: &Map<String, Value>, path: &str) -> bool {
    let Some((head, rest)) = path.split_once('.') else {
        return true;
    };
    let name = head.strip_suffix(LIST_MARKER).unwrap_or(head);
    let child = match target.get(name) {
        Some(Value::Array(list)) => list.first(),
        other => other,
    };
    child
        .and_then(Value::as_object)
        .is_some_and(|inner| parent_exists(inner, rest))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn dotted_paths_create_maps_and_one_item_lists() {
        let mut root = Map::new();
        insert_dotted_value(&mut root, "a.b", json!(1));
        insert_dotted_value(&mut root, "a.c[].d", json!("x"));
        insert_dotted_value(&mut root, "a.c[].e", json!(true));
        assert_eq!(
            Value::Object(root),
            json!({"a": {"b": 1, "c": [{"d": "x", "e": true}]}})
        );
    }

    #[test]
    fn parent_exists_follows_maps_and_lists() {
        let mut root = Map::new();
        insert_dotted_value(&mut root, "a.c[].d", json!("x"));
        assert!(parent_exists(&root, "a.c[].z"));
        assert!(parent_exists(&root, "top"));
        assert!(!parent_exists(&root, "b.z"));
        assert!(!parent_exists(&root, "a.q.z"));
    }
}
