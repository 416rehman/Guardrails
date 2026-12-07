// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded recursive RFC 8259 JSON parser into `serde_json::Value` without `serde_json::from_*`.

use serde_json::{Map, Number, Value};

use crate::limits::ServerRestLimits;

/// Bounds one parse enforces; read from `[server.rest]` in `contracts/limits.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonBounds {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_items: usize,
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    bounds: JsonBounds,
}

impl JsonBounds {
    /// Bounds for a request body.
    #[must_use]
    pub fn request(rest: &ServerRestLimits) -> Self {
        Self {
            max_bytes: rest.max_body_bytes,
            max_depth: rest.json_max_depth,
            max_items: rest.json_max_collection_items,
        }
    }

    /// Bounds for the error body one of our own handlers produced.
    #[must_use]
    pub fn error_body(rest: &ServerRestLimits) -> Self {
        Self {
            max_bytes: rest.mcp_error_body_max_bytes,
            ..Self::request(rest)
        }
    }
}

impl<'a> JsonCursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        for &expected in lit {
            match self.next() {
                Some(b) if b == expected => {}
                _ => return Err("invalid JSON literal".to_string()),
            }
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth >= self.bounds.max_depth {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        let Some(first) = self.peek() else {
            return Err("unexpected end of JSON".to_string());
        };
        match first {
            b'{' => self.parse_object(depth.saturating_add(1)),
            b'[' => self.parse_array(depth.saturating_add(1)),
            b'"' => self.parse_string().map(Value::String),
            b't' => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected JSON token at offset {}", self.pos)),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, String> {
        self.next();
        self.skip_ws();
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err("expected ':' after object key".to_string());
            }
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err("duplicate key in JSON object".to_string());
            }
            if map.len() >= self.bounds.max_items {
                return Err("JSON object key count exceeds limit".to_string());
            }
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, String> {
        self.next();
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(Value::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            if items.len() >= self.bounds.max_items {
                return Err("JSON array length exceeds limit".to_string());
            }
            items.push(val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        loop {
            let Some(b) = self.next() else {
                return Err("unterminated JSON string".to_string());
            };
            match b {
                b'"' => return Ok(out),
                b'\\' => self.push_escape(&mut out)?,
                0x00..=0x1F => return Err("unescaped control character in JSON string".to_string()),
                _ if b < 0x80 => out.push(char::from(b)),
                _ => self.push_utf8_char(&mut out)?,
            }
        }
    }

    fn push_utf8_char(&mut self, out: &mut String) -> Result<(), String> {
        let start = self.pos.saturating_sub(1);
        while matches!(self.peek(), Some(nb) if nb >= 0x80 && (nb & 0xC0) == 0x80) {
            self.pos = self.pos.saturating_add(1);
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid UTF-8 offset in JSON string".to_string())?;
        let chunk =
            std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
        out.push_str(chunk);
        Ok(())
    }

    fn push_escape(&mut self, out: &mut String) -> Result<(), String> {
        let esc = self
            .next()
            .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
        match esc {
            b'"' | b'\\' | b'/' => out.push(char::from(esc)),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                        return Err("missing low surrogate in JSON escape".to_string());
                    }
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err("invalid low surrogate in JSON escape".to_string());
                    }
                    let combined = 0x1_0000_u32.saturating_add(
                        ((u32::from(code).saturating_sub(0xD800)) << 10)
                            | (u32::from(low).saturating_sub(0xDC00)),
                    );
                    let ch = char::from_u32(combined)
                        .ok_or_else(|| "invalid Unicode scalar in JSON escape".to_string())?;
                    out.push(ch);
                } else {
                    let ch = char::from_u32(u32::from(code))
                        .ok_or_else(|| "invalid Unicode scalar in JSON escape".to_string())?;
                    out.push(ch);
                }
            }
            _ => return Err("unsupported JSON escape sequence".to_string()),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next()
                .ok_or_else(|| "truncated \\u escape in JSON".to_string())?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err("invalid hex digit in \\u escape".to_string()),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.next();
        }
        if self.peek() == Some(b'0') {
            self.next();
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("leading zero not permitted in JSON number".to_string());
            }
        } else {
            let mut has_digit = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
                has_digit = true;
            }
            if !has_digit {
                return Err("invalid JSON number".to_string());
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.next();
            let mut frac_digits = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
                frac_digits = true;
            }
            if !frac_digits {
                return Err("invalid JSON fractional number".to_string());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.next();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.next();
            }
            let mut exp_digits = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
                exp_digits = true;
            }
            if !exp_digits {
                return Err("invalid JSON exponent".to_string());
            }
        }
        let raw_slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "number slice out of bounds".to_string())?;
        let raw = std::str::from_utf8(raw_slice).map_err(|_| "non-UTF8 JSON number".to_string())?;
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(Value::Number(Number::from(n)));
            }
            if let Ok(n) = raw.parse::<u64>() {
                return Ok(Value::Number(Number::from(n)));
            }
        }
        let f: f64 = raw.parse().map_err(|_| "invalid JSON float".to_string())?;
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| "non-finite JSON number".to_string())
    }
}

pub fn parse_json_bytes(bytes: &[u8], bounds: JsonBounds) -> Result<Value, String> {
    if bytes.len() > bounds.max_bytes {
        return Err(format!("JSON payload exceeds {} bytes", bounds.max_bytes));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "JSON payload is not UTF-8".to_string())?;
    let mut parser = JsonCursor {
        bytes: text.as_bytes(),
        pos: 0,
        bounds,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(val)
}

pub fn obj_opt_str(obj: &Map<String, Value>, camel: &str, snake: &str) -> Option<String> {
    obj.get(camel)
        .or_else(|| obj.get(snake))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

pub fn obj_opt_bool(obj: &Map<String, Value>, camel: &str, snake: &str) -> Option<bool> {
    obj.get(camel)
        .or_else(|| obj.get(snake))
        .and_then(Value::as_bool)
}

pub fn obj_strict_opt_str(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<String>, String> {
    let Some(val) = obj.get(camel).or_else(|| obj.get(snake)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str()
        .map(|s| Some(s.to_owned()))
        .ok_or_else(|| format!("expected string for `{camel}`"))
}

pub fn obj_strict_opt_bool(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<bool>, String> {
    let Some(val) = obj.get(camel).or_else(|| obj.get(snake)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_bool()
        .map(Some)
        .ok_or_else(|| format!("expected boolean for `{camel}`"))
}

pub fn obj_strict_opt_i64(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<i64>, String> {
    let Some(val) = obj.get(camel).or_else(|| obj.get(snake)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_i64()
        .map(Some)
        .ok_or_else(|| format!("expected integer for `{camel}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPTH: usize = 16;
    const ITEMS: usize = 4096;

    fn bounds(max_bytes: usize) -> JsonBounds {
        JsonBounds {
            max_bytes,
            max_depth: DEPTH,
            max_items: ITEMS,
        }
    }

    #[test]
    fn enforces_byte_depth_and_collection_bounds() {
        assert!(parse_json_bytes(b"{}", bounds(1)).is_err());
        let ok_depth = "[".repeat(DEPTH) + &"]".repeat(DEPTH);
        assert!(parse_json_bytes(ok_depth.as_bytes(), bounds(1024)).is_ok());
        let too_deep = "[".repeat(DEPTH.saturating_add(1)) + &"]".repeat(DEPTH.saturating_add(1));
        assert!(parse_json_bytes(too_deep.as_bytes(), bounds(1024)).is_err());

        let too_many_items = format!("[{}]", vec!["1"; ITEMS.saturating_add(1)].join(","));
        assert!(parse_json_bytes(too_many_items.as_bytes(), bounds(65536)).is_err());
        let too_many_keys = format!(
            "{{{}}}",
            (0..=ITEMS)
                .map(|i| format!("\"k{i}\":1"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(parse_json_bytes(too_many_keys.as_bytes(), bounds(131072)).is_err());
    }

    #[test]
    fn validates_surrogates_escapes_numbers_and_field_helpers() {
        assert_eq!(
            parse_json_bytes(br#""\uD83D\uDE00""#, bounds(128)).unwrap(),
            Value::String("\u{1F600}".into())
        );
        assert!(parse_json_bytes(br#""\uD83D""#, bounds(128)).is_err());
        assert!(parse_json_bytes(br#""\uD83D\u0041""#, bounds(128)).is_err());
        assert!(parse_json_bytes(br#""\x41""#, bounds(128)).is_err());
        assert!(parse_json_bytes(b"01", bounds(128)).is_err());
        assert!(parse_json_bytes(b"-01", bounds(128)).is_err());
        assert_eq!(
            parse_json_bytes(b"-0.5e2", bounds(128)).unwrap(),
            serde_json::json!(-50.0)
        );

        let Value::Object(obj) = parse_json_bytes(
            br#"{"camelKey":"a","snake_key":true,"duration_minutes":15}"#,
            bounds(256),
        )
        .unwrap() else {
            panic!("expected object");
        };
        assert_eq!(obj_opt_str(&obj, "camelKey", "snake"), Some("a".into()));
        assert_eq!(obj_opt_bool(&obj, "snakeKey", "snake_key"), Some(true));
        assert_eq!(
            obj_strict_opt_i64(&obj, "durationMinutes", "duration_minutes"),
            Ok(Some(15))
        );
        assert!(parse_json_bytes(br#"{"dup":1,"dup":2}"#, bounds(256)).is_err());
    }
}
