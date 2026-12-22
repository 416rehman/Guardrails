// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Bounded iterative RFC 8259 JSON parser enforcing size, UTF-8, depth, unique keys, and collection limits.

use serde_json::{Map, Number, Value};

use crate::proto3_json::ProtoJsonError;

enum ContainerScope {
    Object {
        map: Map<String, Value>,
        pending_key: Option<String>,
    },
    Array {
        items: Vec<Value>,
    },
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    max_items: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8], max_depth: usize, max_items: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            max_depth,
            max_items,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.pos).copied()?;
        self.pos = self.pos.saturating_add(1);
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Result<Value, ProtoJsonError> {
        let mut stack: Vec<ContainerScope> = Vec::new();
        loop {
            self.skip_ws();
            let Some(first) = self.peek() else {
                return Err(ProtoJsonError::MalformedJson(
                    "unexpected end of JSON input".to_owned(),
                ));
            };
            let value = match first {
                b'{' => {
                    self.check_depth(&stack)?;
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos = self.pos.saturating_add(1);
                        Value::Object(Map::new())
                    } else {
                        let map = Map::new();
                        let key = self.parse_member_key(&map)?;
                        stack.push(ContainerScope::Object {
                            map,
                            pending_key: Some(key),
                        });
                        continue;
                    }
                }
                b'[' => {
                    self.check_depth(&stack)?;
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos = self.pos.saturating_add(1);
                        Value::Array(Vec::new())
                    } else {
                        stack.push(ContainerScope::Array { items: Vec::new() });
                        continue;
                    }
                }
                _ => self.parse_primitive(first)?,
            };
            if let Some(root) = self.finish_value(value, &mut stack)? {
                return Ok(root);
            }
        }
    }

    fn check_depth(&self, stack: &[ContainerScope]) -> Result<(), ProtoJsonError> {
        if stack.len() >= self.max_depth {
            return Err(ProtoJsonError::DepthExceeded(self.max_depth));
        }
        Ok(())
    }

    fn parse_member_key(&mut self, map: &Map<String, Value>) -> Result<String, ProtoJsonError> {
        if map.len() >= self.max_items {
            return Err(ProtoJsonError::MalformedJson(format!(
                "JSON object key count exceeds maximum of {}",
                self.max_items
            )));
        }
        self.skip_ws();
        let key = self.parse_string()?;
        if map.contains_key(&key) {
            return Err(ProtoJsonError::DuplicateKey { key });
        }
        self.skip_ws();
        if self.bump() != Some(b':') {
            return Err(ProtoJsonError::MalformedJson(
                "expected `:` after JSON object key".to_owned(),
            ));
        }
        Ok(key)
    }

    fn finish_value(
        &mut self,
        mut current: Value,
        stack: &mut Vec<ContainerScope>,
    ) -> Result<Option<Value>, ProtoJsonError> {
        loop {
            let Some(top) = stack.last_mut() else {
                self.skip_ws();
                if self.pos != self.bytes.len() {
                    return Err(ProtoJsonError::MalformedJson(
                        "trailing characters after JSON value".to_owned(),
                    ));
                }
                return Ok(Some(current));
            };
            match top {
                ContainerScope::Object { map, pending_key } => {
                    let key = pending_key.take().ok_or_else(|| {
                        ProtoJsonError::MalformedJson(
                            "missing object key for JSON value".to_owned(),
                        )
                    })?;
                    if map.contains_key(&key) {
                        return Err(ProtoJsonError::DuplicateKey { key });
                    }
                    if map.len() >= self.max_items {
                        return Err(ProtoJsonError::MalformedJson(format!(
                            "JSON object key count exceeds maximum of {}",
                            self.max_items
                        )));
                    }
                    map.insert(key, current);
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => {
                            let next_key = self.parse_member_key(map)?;
                            *pending_key = Some(next_key);
                            return Ok(None);
                        }
                        Some(b'}') => {
                            let Some(ContainerScope::Object { map, .. }) = stack.pop() else {
                                return Err(ProtoJsonError::MalformedJson(
                                    "invalid object scope state".to_owned(),
                                ));
                            };
                            current = Value::Object(map);
                        }
                        _ => {
                            return Err(ProtoJsonError::MalformedJson(
                                "malformed JSON delimiter".to_owned(),
                            ));
                        }
                    }
                }
                ContainerScope::Array { items } => {
                    if items.len() >= self.max_items {
                        return Err(ProtoJsonError::MalformedJson(format!(
                            "JSON array length exceeds maximum of {}",
                            self.max_items
                        )));
                    }
                    items.push(current);
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => {
                            if items.len() >= self.max_items {
                                return Err(ProtoJsonError::MalformedJson(format!(
                                    "JSON array length exceeds maximum of {}",
                                    self.max_items
                                )));
                            }
                            return Ok(None);
                        }
                        Some(b']') => {
                            let Some(ContainerScope::Array { items }) = stack.pop() else {
                                return Err(ProtoJsonError::MalformedJson(
                                    "invalid array scope state".to_owned(),
                                ));
                            };
                            current = Value::Array(items);
                        }
                        _ => {
                            return Err(ProtoJsonError::MalformedJson(
                                "malformed JSON delimiter".to_owned(),
                            ));
                        }
                    }
                }
            }
        }
    }

    fn parse_primitive(&mut self, first: u8) -> Result<Value, ProtoJsonError> {
        match first {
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
            _ => Err(ProtoJsonError::MalformedJson(
                "unexpected JSON token".to_owned(),
            )),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), ProtoJsonError> {
        let end = self.pos.saturating_add(literal.len());
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| ProtoJsonError::MalformedJson("truncated JSON literal".to_owned()))?;
        if slice != literal {
            return Err(ProtoJsonError::MalformedJson(
                "invalid JSON literal".to_owned(),
            ));
        }
        self.pos = end;
        Ok(())
    }

    fn parse_number(&mut self) -> Result<Value, ProtoJsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => {
                return Err(ProtoJsonError::MalformedJson(
                    "invalid JSON number integer".to_owned(),
                ));
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoJsonError::MalformedJson(
                    "invalid JSON fraction digits".to_owned(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtoJsonError::MalformedJson(
                    "invalid JSON exponent digits".to_owned(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| ProtoJsonError::MalformedJson("invalid JSON number slice".to_owned()))?;
        let raw = std::str::from_utf8(slice)
            .map_err(|_| ProtoJsonError::MalformedJson("non-UTF-8 JSON number".to_owned()))?;
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(Value::Number(Number::from(n)));
            }
            if let Ok(n) = raw.parse::<u64>() {
                return Ok(Value::Number(Number::from(n)));
            }
        }
        let f: f64 = raw
            .parse()
            .map_err(|_| ProtoJsonError::MalformedJson("invalid JSON float".to_owned()))?;
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| ProtoJsonError::MalformedJson("non-finite JSON number".to_owned()))
    }

    fn parse_string(&mut self) -> Result<String, ProtoJsonError> {
        if self.bump() != Some(b'"') {
            return Err(ProtoJsonError::MalformedJson(
                "expected opening quote in JSON string".to_owned(),
            ));
        }
        let mut out = String::new();
        loop {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
            }
            if self.pos > start {
                let segment = self.bytes.get(start..self.pos).ok_or_else(|| {
                    ProtoJsonError::MalformedJson("invalid JSON string slice".to_owned())
                })?;
                let text = std::str::from_utf8(segment).map_err(|_| {
                    ProtoJsonError::MalformedJson("non-UTF-8 JSON string".to_owned())
                })?;
                out.push_str(text);
            }
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => out.push(self.parse_escape()?),
                _ => {
                    return Err(ProtoJsonError::MalformedJson(
                        "unterminated or control character in JSON string".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_escape(&mut self) -> Result<char, ProtoJsonError> {
        match self.bump() {
            Some(b'"') => Ok('"'),
            Some(b'\\') => Ok('\\'),
            Some(b'/') => Ok('/'),
            Some(b'b') => Ok('\x08'),
            Some(b'f') => Ok('\x0c'),
            Some(b'n') => Ok('\n'),
            Some(b'r') => Ok('\r'),
            Some(b't') => Ok('\t'),
            Some(b'u') => self.parse_unicode_escape(),
            _ => Err(ProtoJsonError::MalformedJson(
                "invalid JSON string escape".to_owned(),
            )),
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, ProtoJsonError> {
        let code = self.read_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                return Err(ProtoJsonError::MalformedJson(
                    "unpaired UTF-16 high surrogate".to_owned(),
                ));
            }
            let low = self.read_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(ProtoJsonError::MalformedJson(
                    "invalid UTF-16 low surrogate".to_owned(),
                ));
            }
            let hi = u32::from(code).saturating_sub(0xD800);
            let lo = u32::from(low).saturating_sub(0xDC00);
            let scalar = 0x1_0000_u32.saturating_add((hi << 10) | lo);
            return char::from_u32(scalar).ok_or_else(|| {
                ProtoJsonError::MalformedJson("invalid surrogate code point".to_owned())
            });
        }
        if (0xDC00..=0xDFFF).contains(&code) {
            return Err(ProtoJsonError::MalformedJson(
                "unexpected UTF-16 low surrogate".to_owned(),
            ));
        }
        char::from_u32(u32::from(code))
            .ok_or_else(|| ProtoJsonError::MalformedJson("invalid unicode scalar".to_owned()))
    }

    fn read_hex4(&mut self) -> Result<u16, ProtoJsonError> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self.bump().ok_or_else(|| {
                ProtoJsonError::MalformedJson("truncated unicode escape".to_owned())
            })?;
            let nibble = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => {
                    return Err(ProtoJsonError::MalformedJson(
                        "invalid hex escape digit".to_owned(),
                    ));
                }
            };
            acc = (acc << 4) | nibble;
        }
        Ok(acc)
    }
}

pub(crate) fn parse_json_bytes(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
    max_items: usize,
) -> Result<Value, ProtoJsonError> {
    if bytes.len() > max_bytes {
        return Err(ProtoJsonError::MalformedJson(format!(
            "JSON payload exceeds maximum size of {max_bytes} bytes"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ProtoJsonError::MalformedJson("JSON payload is not valid UTF-8".to_owned()))?;
    if text
        .bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(ProtoJsonError::MalformedJson(
            "empty JSON payload; `{}` required".to_owned(),
        ));
    }
    if max_depth == 0 {
        return Err(ProtoJsonError::DepthExceeded(0));
    }
    let mut parser = JsonParser::new(text.as_bytes(), max_depth, max_items);
    parser.parse_document()
}
