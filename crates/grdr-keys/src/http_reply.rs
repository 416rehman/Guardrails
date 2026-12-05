// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the HTTP back ends (OpenBao, Cloud KMS) share: the endpoint rule and the bounded
//! reply read under `kms_max_response_bytes`.

use reqwest::Response;
use url::Url;
use zeroize::Zeroizing;

use grdr_ports::KeyError;

/// Why a reply body could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyError {
    /// The connection failed while the body was read.
    Read,
    /// The body is larger than `kms_max_response_bytes`.
    TooLarge,
}

/// Reads the reply body, refusing one larger than `max_bytes` before it is buffered.
pub(crate) async fn read_capped(
    resp: &mut Response,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, ReplyError> {
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| ReplyError::Read)? {
        let next_len = u64::try_from(buf.len().saturating_add(chunk.len())).unwrap_or(u64::MAX);
        if next_len > max_bytes {
            return Err(ReplyError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// HTTPS is required; plain HTTP is accepted only on loopback (a dev server or a local
/// proxy). `setting` names the setting in the error.
pub(crate) fn require_https(address: &Url, setting: &str) -> Result<(), KeyError> {
    let loopback = match address.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    match address.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(KeyError::invalid(
            format!("{setting} {address} must use https."),
            "Use an https:// address; plain http is allowed only on loopback.",
        )),
    }
}
