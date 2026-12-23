// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde_json::{Map, Value};

const MAX_PLIST_DEPTH: usize = 32;
const MAX_PLIST_NODES: usize = 16_384;

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> XmlCursor<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn advance(&mut self, bytes: usize) {
        self.pos = self.pos.saturating_add(bytes).min(self.src.len());
    }

    fn consume(&mut self, literal: &str) -> bool {
        if self.rest().starts_with(literal) {
            self.advance(literal.len());
            true
        } else {
            false
        }
    }

    fn skip_ws_and_comments(&mut self) -> Option<()> {
        loop {
            let ws_len = self
                .rest()
                .bytes()
                .take_while(u8::is_ascii_whitespace)
                .count();
            self.advance(ws_len);
            if self.consume("<!--") {
                let end = self.rest().find("-->")?;
                self.advance(end.saturating_add(3));
                continue;
            }
            return Some(());
        }
    }

    fn skip_prolog(&mut self) -> Option<()> {
        if self.src.starts_with('\u{feff}') {
            self.advance('\u{feff}'.len_utf8());
        }
        loop {
            self.skip_ws_and_comments()?;
            if self.consume("<?") {
                let end = self.rest().find("?>")?;
                self.advance(end.saturating_add(2));
                continue;
            }
            if self.consume("<!DOCTYPE") {
                let end = self.rest().find('>')?;
                let body = self.rest().get(..end)?;
                if body.contains('[') || body.contains("<!ENTITY") {
                    return None;
                }
                self.advance(end.saturating_add(1));
                continue;
            }
            if self.rest().starts_with("<!ENTITY") || self.rest().starts_with("<![CDATA[") {
                return None;
            }
            return Some(());
        }
    }

    fn parse_open_tag(&mut self) -> Option<(String, bool)> {
        self.skip_ws_and_comments()?;
        if !self.consume("<") || self.rest().starts_with(['/', '!', '?']) {
            return None;
        }
        let name_len = self
            .rest()
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
            .count();
        if name_len == 0 {
            return None;
        }
        let name = self.rest().get(..name_len)?.to_owned();
        self.advance(name_len);
        let mut quote: Option<u8> = None;
        let bytes = self.rest().as_bytes();
        let mut idx = 0usize;
        while let Some(&b) = bytes.get(idx) {
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if matches!(b, b'"' | b'\'') => quote = Some(b),
                None if b == b'>' => {
                    let inner = self.rest().get(..idx)?;
                    let self_closing = inner.trim_end().ends_with('/');
                    self.advance(idx.saturating_add(1));
                    return Some((name, self_closing));
                }
                None if b == b'<' => return None,
                None => {}
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    fn expect_close_tag(&mut self, expected: &str) -> Option<()> {
        self.skip_ws_and_comments()?;
        if !self.consume("</") || !self.consume(expected) {
            return None;
        }
        let ws_len = self
            .rest()
            .bytes()
            .take_while(u8::is_ascii_whitespace)
            .count();
        self.advance(ws_len);
        self.consume(">").then_some(())
    }

    fn read_text_until_close(&mut self, tag: &str) -> Option<String> {
        let end = self.rest().find('<')?;
        let raw_text = self.rest().get(..end)?;
        self.advance(end);
        self.expect_close_tag(tag)?;
        decode_xml_text(raw_text)
    }

    fn tick_node(&mut self) -> Option<()> {
        self.nodes = self.nodes.saturating_add(1);
        (self.nodes <= MAX_PLIST_NODES).then_some(())
    }

    fn parse_value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_PLIST_DEPTH {
            return None;
        }
        self.tick_node()?;
        let (tag, self_closing) = self.parse_open_tag()?;
        match (tag.as_str(), self_closing) {
            ("true", true) => Some(Value::Bool(true)),
            ("false", true) => Some(Value::Bool(false)),
            ("string", true) => Some(Value::String(String::new())),
            ("string", false) => Some(Value::String(self.read_text_until_close("string")?)),
            ("data", true) => Some(Value::String(String::new())),
            ("data", false) => Some(Value::String(self.read_text_until_close("data")?)),
            ("date", false) => Some(Value::String(self.read_text_until_close("date")?)),
            ("integer", false) => {
                let text = self.read_text_until_close("integer")?;
                let parsed = text.trim().parse::<i64>().ok()?;
                Some(Value::Number(parsed.into()))
            }
            ("real", false) => {
                let text = self.read_text_until_close("real")?;
                let parsed = text.trim().parse::<f64>().ok()?;
                serde_json::Number::from_f64(parsed).map(Value::Number)
            }
            ("array", true) => Some(Value::Array(Vec::new())),
            ("array", false) => {
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_comments()?;
                    if self.rest().starts_with("</") {
                        self.expect_close_tag("array")?;
                        return Some(Value::Array(items));
                    }
                    items.push(self.parse_value(depth.saturating_add(1))?);
                }
            }
            ("dict", true) => Some(Value::Object(Map::new())),
            ("dict", false) => {
                let mut map = Map::new();
                loop {
                    self.skip_ws_and_comments()?;
                    if self.rest().starts_with("</") {
                        self.expect_close_tag("dict")?;
                        return Some(Value::Object(map));
                    }
                    let (key_tag, key_empty) = self.parse_open_tag()?;
                    if key_tag != "key" || key_empty {
                        return None;
                    }
                    let key = self.read_text_until_close("key")?;
                    if map.contains_key(&key) {
                        return None;
                    }
                    let val = self.parse_value(depth.saturating_add(1))?;
                    map.insert(key, val);
                }
            }
            _ => None,
        }
    }
}

pub(crate) fn parse_xml_plist(xml: &str) -> Option<Value> {
    let mut cursor = XmlCursor {
        src: xml,
        pos: 0,
        nodes: 0,
    };
    cursor.skip_prolog()?;
    let (root_tag, self_closing) = cursor.parse_open_tag()?;
    if root_tag != "plist" || self_closing {
        return None;
    }
    let value = cursor.parse_value(0)?;
    cursor.expect_close_tag("plist")?;
    cursor.skip_ws_and_comments()?;
    if cursor.pos != cursor.src.len() {
        return None;
    }
    value.is_object().then_some(value)
}

fn decode_xml_text(raw: &str) -> Option<String> {
    if !raw.contains('&') {
        return Some(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(rest.get(..amp)?);
        let after_amp = rest.get(amp.saturating_add(1)..)?;
        let semi = after_amp.find(';')?;
        let entity = after_amp.get(..semi)?;
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") => {
                let code = u32::from_str_radix(entity.get(2..)?, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            _ if entity.starts_with('#') => {
                let code = entity.get(1..)?.parse::<u32>().ok()?;
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
        rest = after_amp.get(semi.saturating_add(1)..)?;
    }
    out.push_str(rest);
    Some(out)
}
