// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Iterative RFC 8259 scanner enforcing non-empty objects, unique keys, and max nesting depth.

use std::collections::BTreeSet;

use crate::proto3_json::ProtoJsonError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Object,
    Array,
}

#[derive(Debug)]
struct ContainerScope {
    kind: ScopeKind,
    seen_keys: BTreeSet<String>,
}

enum FinishStep {
    NeedValue,
    Complete,
}

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            max_depth,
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

    fn scan_document(&mut self) -> Result<(), ProtoJsonError> {
        let mut stack: Vec<ContainerScope> = Vec::new();
        loop {
            self.skip_ws();
            let Some(first) = self.peek() else {
                return Err(ProtoJsonError::MalformedJson(
                    "unexpected end of JSON input".to_owned(),
                ));
            };
            match first {
                b'{' => {
                    self.open_container(ScopeKind::Object, &mut stack)?;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos = self.pos.saturating_add(1);
                        stack.pop();
                    } else {
                        self.scan_member_key(&mut stack)?;
                        continue;
                    }
                }
                b'[' => {
                    self.open_container(ScopeKind::Array, &mut stack)?;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos = self.pos.saturating_add(1);
                        stack.pop();
                    } else {
                        continue;
                    }
                }
                _ => self.scan_primitive(first)?,
            }
            match self.advance_containers(&mut stack)? {
                FinishStep::NeedValue => continue,
                FinishStep::Complete => break,
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ProtoJsonError::MalformedJson(
                "trailing characters after JSON value".to_owned(),
            ));
        }
        Ok(())
    }

    fn open_container(
        &mut self,
        kind: ScopeKind,
        stack: &mut Vec<ContainerScope>,
    ) -> Result<(), ProtoJsonError> {
        if stack.len() >= self.max_depth {
            return Err(ProtoJsonError::DepthExceeded(self.max_depth));
        }
        self.pos = self.pos.saturating_add(1);
        stack.push(ContainerScope {
            kind,
            seen_keys: BTreeSet::new(),
        });
        Ok(())
    }

    fn scan_member_key(&mut self, stack: &mut [ContainerScope]) -> Result<(), ProtoJsonError> {
        self.skip_ws();
        let key = self.scan_string()?;
        let scope = stack.last_mut().ok_or_else(|| {
            ProtoJsonError::MalformedJson("missing object scope while scanning key".to_owned())
        })?;
        if !scope.seen_keys.insert(key.clone()) {
            return Err(ProtoJsonError::DuplicateKey { key });
        }
        self.skip_ws();
        if self.bump() != Some(b':') {
            return Err(ProtoJsonError::MalformedJson(
                "expected `:` after JSON object key".to_owned(),
            ));
        }
        Ok(())
    }

    fn advance_containers(
        &mut self,
        stack: &mut Vec<ContainerScope>,
    ) -> Result<FinishStep, ProtoJsonError> {
        while let Some(top) = stack.last() {
            self.skip_ws();
            let kind = top.kind;
            match (kind, self.bump()) {
                (ScopeKind::Object, Some(b',')) => {
                    self.scan_member_key(stack)?;
                    return Ok(FinishStep::NeedValue);
                }
                (ScopeKind::Object, Some(b'}')) | (ScopeKind::Array, Some(b']')) => {
                    stack.pop();
                }
                (ScopeKind::Array, Some(b',')) => {
                    return Ok(FinishStep::NeedValue);
                }
                _ => {
                    return Err(ProtoJsonError::MalformedJson(
                        "malformed JSON delimiter".to_owned(),
                    ));
                }
            }
        }
        Ok(FinishStep::Complete)
    }

    fn scan_primitive(&mut self, first: u8) -> Result<(), ProtoJsonError> {
        match first {
            b'"' => {
                drop(self.scan_string()?);
                Ok(())
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.scan_number(),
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

    fn scan_number(&mut self) -> Result<(), ProtoJsonError> {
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
        if self.peek() == Some(b'.') {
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
        Ok(())
    }

    fn scan_string(&mut self) -> Result<String, ProtoJsonError> {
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
                Some(b'\\') => out.push(self.scan_escape()?),
                _ => {
                    return Err(ProtoJsonError::MalformedJson(
                        "unterminated or control character in JSON string".to_owned(),
                    ));
                }
            }
        }
    }

    fn scan_escape(&mut self) -> Result<char, ProtoJsonError> {
        match self.bump() {
            Some(b'"') => Ok('"'),
            Some(b'\\') => Ok('\\'),
            Some(b'/') => Ok('/'),
            Some(b'b') => Ok('\x08'),
            Some(b'f') => Ok('\x0c'),
            Some(b'n') => Ok('\n'),
            Some(b'r') => Ok('\r'),
            Some(b't') => Ok('\t'),
            Some(b'u') => self.scan_unicode_escape(),
            _ => Err(ProtoJsonError::MalformedJson(
                "invalid JSON string escape".to_owned(),
            )),
        }
    }

    fn scan_unicode_escape(&mut self) -> Result<char, ProtoJsonError> {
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

pub(crate) fn scan_json_bytes(bytes: &[u8], max_depth: usize) -> Result<(), ProtoJsonError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ProtoJsonError::MalformedJson(
            "empty JSON payload; `{}` required".to_owned(),
        ));
    }
    if max_depth == 0 {
        return Err(ProtoJsonError::DepthExceeded(0));
    }
    let mut scanner = JsonScanner::new(bytes, max_depth);
    scanner.scan_document()
}
