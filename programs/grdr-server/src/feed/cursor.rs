// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The opaque position a feed reader holds: the shared `ExportCursor` message, bound to the
//! organisation it was issued for, carried as unpadded URL-safe base64.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_ports::OrgId;
use grdr_proto::canonical::export::ExportCursor;
use prost::Message as _;

/// Revision of the layout of the token itself, so a later layout can be told apart.
const CURSOR_LAYOUT: u64 = 1;

pub(crate) fn encode(org: &OrgId, seq: i64) -> String {
    let cursor = ExportCursor {
        destination_id: org.as_str().to_owned(),
        stream_offset: seq.max(0).to_string(),
        revision: CURSOR_LAYOUT,
    };
    URL_SAFE_NO_PAD.encode(cursor.encode_to_vec())
}

/// The sequence a token names, or `None` when it is not a token issued for `org`.
pub(crate) fn decode(org: &OrgId, token: &str) -> Option<i64> {
    let bytes = URL_SAFE_NO_PAD.decode(token.trim()).ok()?;
    let cursor = ExportCursor::decode(bytes.as_slice()).ok()?;
    if cursor.revision != CURSOR_LAYOUT || cursor.destination_id != org.as_str() {
        return None;
    }
    cursor
        .stream_offset
        .parse::<i64>()
        .ok()
        .filter(|seq| *seq >= 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(id: &str) -> OrgId {
        OrgId::new(id).expect("org")
    }

    #[test]
    fn a_token_round_trips_for_its_own_organisation_only() {
        let token = encode(&org("org_a"), 42);
        assert_eq!(decode(&org("org_a"), &token), Some(42));
        assert_eq!(decode(&org("org_b"), &token), None);
    }

    #[test]
    fn text_that_is_not_a_token_names_no_position() {
        for bad in [
            "",
            "not base64!",
            "AAAA",
            &URL_SAFE_NO_PAD.encode(b"\xff\xff"),
        ] {
            assert_eq!(decode(&org("org_a"), bad), None, "{bad}");
        }
    }
}
