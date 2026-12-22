// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cursor and period window types for the audit JSONL export stream.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use jiff::Timestamp;

const CURSOR_SEPARATOR: char = ':';
const MAX_CURSOR_TOKEN_BYTES: usize = 512;
const MAX_CURSOR_ID_BYTES: usize = 256;

/// Where a page of the export stopped: the last record written, by time then id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportCursor {
    at: Timestamp,
    id: String,
}

impl ExportCursor {
    pub(crate) fn new(at: Timestamp, id: String) -> Self {
        Self { at, id }
    }

    pub(crate) fn decode(token: &str) -> Result<Self, CodedError> {
        let invalid = || {
            CodedError::new(
                CODE_INVALID_INPUT,
                "The export page token is not valid.",
                "Start the export again without a page token.",
            )
        };
        if token.len() > MAX_CURSOR_TOKEN_BYTES {
            return Err(invalid());
        }
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let text = String::from_utf8(raw).map_err(|_| invalid())?;
        let (nanos, id) = text.split_once(CURSOR_SEPARATOR).ok_or_else(invalid)?;
        if id.is_empty()
            || id.len() > MAX_CURSOR_ID_BYTES
            || id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(invalid());
        }
        let nanos = nanos.parse::<i128>().map_err(|_| invalid())?;
        let at = Timestamp::from_nanosecond(nanos).map_err(|_| invalid())?;
        Ok(Self {
            at,
            id: id.to_owned(),
        })
    }

    pub(crate) fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(format!(
            "{}{CURSOR_SEPARATOR}{}",
            self.at.as_nanosecond(),
            self.id
        ))
    }
}

/// The slice of the export one request asks for.
pub(crate) struct ExportWindow {
    pub(crate) from: Option<Timestamp>,
    pub(crate) until: Option<Timestamp>,
    pub(crate) after: Option<ExportCursor>,
    pub(crate) limit: usize,
}

pub(crate) struct ExportPage {
    pub(crate) payload: String,
    pub(crate) next: Option<ExportCursor>,
}

impl ExportWindow {
    #[cfg(test)]
    pub(crate) fn all() -> Self {
        Self {
            from: None,
            until: None,
            after: None,
            limit: usize::MAX,
        }
    }

    pub(crate) fn contains(&self, at: Timestamp, id: &str) -> bool {
        self.from.is_none_or(|from| at >= from)
            && self.until.is_none_or(|until| at < until)
            && self
                .after
                .as_ref()
                .is_none_or(|after| (at, id) > (after.at, after.id.as_str()))
    }
}
