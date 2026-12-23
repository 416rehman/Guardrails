// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The TOML subset the organisation policy repository files use: `key = value` pairs and
//! `[[table]]` arrays. Values are JSON scalars or arrays of scalars, which TOML reads the same
//! way, so one typed document renders and parses without a TOML dependency in this crate.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::org_bundle::OrgBundleError;

pub(super) fn render<T: Serialize>(path: &str, doc: &T) -> Result<String, OrgBundleError> {
    let Value::Object(root) = serde_json::to_value(doc).map_err(|e| unrepresentable(path, &e))?
    else {
        return Err(OrgBundleError::Unrepresentable {
            path: path.to_owned(),
            detail: "a document is a table of keys".into(),
        });
    };
    let mut out = String::new();
    for (key, value) in root.iter().filter(|(_, v)| !is_table_array(v)) {
        write_pair(path, &mut out, key, value)?;
    }
    for (key, value) in root.iter().filter(|(_, v)| is_table_array(v)) {
        for table in value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
        {
            out.push_str(&format!("\n[[{key}]]\n"));
            for (field, field_value) in table {
                write_pair(path, &mut out, field, field_value)?;
            }
        }
    }
    Ok(out)
}

pub(super) fn parse<T: DeserializeOwned>(path: &str, text: &str) -> Result<T, OrgBundleError> {
    let mut root = Map::new();
    let mut table: Option<(String, Map<String, Value>)> = None;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            flush_table(path, &mut root, table.take())?;
            let name = name.trim();
            if !is_bare_key(name) {
                return Err(malformed(
                    path,
                    format!("`{name}` is not a bare table name"),
                ));
            }
            table = Some((name.to_owned(), Map::new()));
            continue;
        }
        let (key, value) = parse_pair(path, line)?;
        let target = match table.as_mut() {
            Some((_, fields)) => fields,
            None => &mut root,
        };
        if target.insert(key.clone(), value).is_some() {
            return Err(malformed(path, format!("duplicate key `{key}`")));
        }
    }
    flush_table(path, &mut root, table.take())?;
    serde_json::from_value(Value::Object(root)).map_err(|e| malformed(path, e.to_string()))
}

fn is_bare_key(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_table_array(value: &Value) -> bool {
    matches!(value, Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_object))
}

fn write_pair(
    path: &str,
    out: &mut String,
    key: &str,
    value: &Value,
) -> Result<(), OrgBundleError> {
    if value.is_null() {
        return Ok(());
    }
    if !is_bare_key(key) {
        return Err(OrgBundleError::Unrepresentable {
            path: path.to_owned(),
            detail: format!("`{key}` is not a bare TOML key"),
        });
    }
    let encoded = serde_json::to_string(value).map_err(|e| unrepresentable(path, &e))?;
    out.push_str(&format!(
        "{key} = {}\n",
        encoded.replace('\u{7f}', "\\u007f")
    ));
    Ok(())
}

fn parse_pair(path: &str, line: &str) -> Result<(String, Value), OrgBundleError> {
    let (key, raw) = line
        .split_once('=')
        .ok_or_else(|| malformed(path, format!("`{line}` is not `key = value`")))?;
    let key = key.trim();
    if !is_bare_key(key) {
        return Err(malformed(path, format!("`{key}` is not a bare key")));
    }
    let value: Value = serde_json::from_str(raw.trim()).map_err(|_| {
        malformed(
            path,
            format!("the value of `{key}` is not a quoted string, number, boolean or array"),
        )
    })?;
    if value.is_object() || value.is_null() {
        return Err(malformed(
            path,
            format!("the value of `{key}` is not a scalar or array"),
        ));
    }
    Ok((key.to_owned(), value))
}

fn flush_table(
    path: &str,
    root: &mut Map<String, Value>,
    table: Option<(String, Map<String, Value>)>,
) -> Result<(), OrgBundleError> {
    let Some((name, fields)) = table else {
        return Ok(());
    };
    match root
        .entry(name.clone())
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        Value::Array(items) => {
            items.push(Value::Object(fields));
            Ok(())
        }
        _ => Err(malformed(
            path,
            format!("`{name}` is both a key and a table array"),
        )),
    }
}

fn unrepresentable(path: &str, err: &serde_json::Error) -> OrgBundleError {
    OrgBundleError::Unrepresentable {
        path: path.to_owned(),
        detail: err.to_string(),
    }
}

fn malformed(path: &str, detail: String) -> OrgBundleError {
    OrgBundleError::Malformed {
        path: path.to_owned(),
        detail,
    }
}
