// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Who may talk to the native messaging host: the extension identity a browser reports at launch,
//! the signed list of identities the daemon allows, and the signed policy summary a `hello` reply
//! carries (`docs/design/17` section 4).

use grdr_crypto::{SigningKeypair, verify_bytes};

pub const DOMAIN_BROWSER_FLOOR_SYNC: &str = "grdr.browser-floor-sync.v1";
pub const DOMAIN_BROWSER_ALLOWLIST: &str = "grdr.browser-allowlist.v1";
/// The file in the daemon's state directory that holds the signed list.
pub const BROWSER_ALLOWLIST_FILENAME: &str = "browser-extensions.allowlist";

const CHROMIUM_ORIGIN_PREFIX: &str = "chrome-extension://";
const CHROMIUM_EXTENSION_ID_LEN: usize = 32;
const SIGNATURE_FOOTER: &str = "# sig_v1:";
/// Longer than any extension ID a browser issues.
const MAX_EXTENSION_ID_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowlistBrowser {
    Chrome,
    Edge,
    Firefox,
}

/// The identity the browser reports when it launches the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserCallerIdentity {
    ChromiumOrigin { extension_id: String },
    FirefoxExtension { extension_id: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionAllowlist {
    pub chrome: Vec<String>,
    pub edge: Vec<String>,
    pub firefox: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistError {
    MissingSignature,
    SignerMismatch,
    BadSignature,
    MalformedLine { line: usize },
}

/// The fields a `hello` reply signs, so the extension can show that policy came from this machine.
#[derive(Debug, Clone, Copy)]
pub struct FloorSyncFields<'a> {
    pub device_id: &'a str,
    pub policy_epoch: u64,
    pub policy_revision: &'a str,
    pub floor_digest: &'a str,
    pub policy_digest: &'a str,
    pub fail_closed_on_degraded: bool,
}

impl AllowlistBrowser {
    pub const ALL: [Self; 3] = [Self::Chrome, Self::Edge, Self::Firefox];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.as_str() == raw)
    }
}

impl BrowserCallerIdentity {
    /// The identity as the browser spells it in its launch arguments.
    #[must_use]
    pub fn origin_string(&self) -> String {
        match self {
            Self::ChromiumOrigin { extension_id } => {
                format!("{CHROMIUM_ORIGIN_PREFIX}{extension_id}/")
            }
            Self::FirefoxExtension { extension_id } => extension_id.clone(),
        }
    }

    #[must_use]
    pub fn extension_id(&self) -> &str {
        match self {
            Self::ChromiumOrigin { extension_id } | Self::FirefoxExtension { extension_id } => {
                extension_id
            }
        }
    }
}

impl ExtensionAllowlist {
    #[must_use]
    pub fn ids(&self, browser: AllowlistBrowser) -> &[String] {
        match browser {
            AllowlistBrowser::Chrome => &self.chrome,
            AllowlistBrowser::Edge => &self.edge,
            AllowlistBrowser::Firefox => &self.firefox,
        }
    }

    fn ids_mut(&mut self, browser: AllowlistBrowser) -> &mut Vec<String> {
        match browser {
            AllowlistBrowser::Chrome => &mut self.chrome,
            AllowlistBrowser::Edge => &mut self.edge,
            AllowlistBrowser::Firefox => &mut self.firefox,
        }
    }

    #[must_use]
    pub fn permits(&self, caller: &BrowserCallerIdentity) -> bool {
        match caller {
            BrowserCallerIdentity::ChromiumOrigin { extension_id } => {
                self.chrome.contains(extension_id) || self.edge.contains(extension_id)
            }
            BrowserCallerIdentity::FirefoxExtension { extension_id } => {
                self.firefox.contains(extension_id)
            }
        }
    }

    /// One `<browser>\t<id>` line per identity, the exact bytes that are signed.
    #[must_use]
    pub fn render_body(&self) -> String {
        let mut body = String::new();
        for browser in AllowlistBrowser::ALL {
            for id in self.ids(browser) {
                body.push_str(browser.as_str());
                body.push('\t');
                body.push_str(id);
                body.push('\n');
            }
        }
        body
    }

    #[must_use]
    pub fn render_signed(&self, signer: &SigningKeypair) -> String {
        let body = self.render_body();
        let signature = signer.sign_bytes(DOMAIN_BROWSER_ALLOWLIST, body.as_bytes());
        format!("{body}{SIGNATURE_FOOTER}{}:{signature}\n", signer.key_id())
    }

    /// Verifies the signature against the trusted floor key and returns the identities it covers.
    pub fn verify_signed(
        text: &str,
        trusted_key_id: &str,
        trusted_key_b64: &str,
    ) -> Result<Self, AllowlistError> {
        let (body, footer) = text
            .rsplit_once(SIGNATURE_FOOTER)
            .ok_or(AllowlistError::MissingSignature)?;
        let (key_id, signature) = footer
            .trim_end_matches(['\r', '\n'])
            .split_once(':')
            .ok_or(AllowlistError::MissingSignature)?;
        if key_id.trim() != trusted_key_id {
            return Err(AllowlistError::SignerMismatch);
        }
        verify_bytes(
            trusted_key_b64,
            DOMAIN_BROWSER_ALLOWLIST,
            body.as_bytes(),
            signature.trim(),
        )
        .map_err(|_| AllowlistError::BadSignature)?;
        Self::parse_body(body)
    }

    fn parse_body(body: &str) -> Result<Self, AllowlistError> {
        let mut list = Self::default();
        for (index, line) in body.lines().enumerate() {
            let malformed = AllowlistError::MalformedLine {
                line: index.saturating_add(1),
            };
            let (browser, id) = line.split_once('\t').ok_or(malformed.clone())?;
            let browser = AllowlistBrowser::parse(browser).ok_or(malformed.clone())?;
            if !is_plain_extension_id(id) {
                return Err(malformed);
            }
            list.ids_mut(browser).push(id.to_owned());
        }
        Ok(list)
    }
}

impl std::fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSignature => write!(f, "allowlist has no signature footer"),
            Self::SignerMismatch => write!(f, "allowlist is not signed by the trusted floor key"),
            Self::BadSignature => write!(f, "allowlist signature does not verify"),
            Self::MalformedLine { line } => write!(f, "allowlist line {line} is malformed"),
        }
    }
}

impl std::error::Error for AllowlistError {}

impl FloorSyncFields<'_> {
    /// Length-prefixed fields, so no value can run into the next one.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let epoch = self.policy_epoch.to_string();
        let fail_closed = if self.fail_closed_on_degraded {
            "1"
        } else {
            "0"
        };
        let mut out = String::new();
        for field in [
            self.device_id,
            epoch.as_str(),
            self.policy_revision,
            self.floor_digest,
            self.policy_digest,
            fail_closed,
        ] {
            out.push_str(&field.len().to_string());
            out.push(':');
            out.push_str(field);
            out.push('\n');
        }
        out.into_bytes()
    }

    #[must_use]
    pub fn sign(&self, signer: &SigningKeypair) -> String {
        signer.sign_bytes(DOMAIN_BROWSER_FLOOR_SYNC, &self.signed_bytes())
    }

    pub fn verify(&self, trusted_key_b64: &str, signature_b64: &str) -> bool {
        verify_bytes(
            trusted_key_b64,
            DOMAIN_BROWSER_FLOOR_SYNC,
            &self.signed_bytes(),
            signature_b64,
        )
        .is_ok()
    }
}

#[must_use]
pub fn parse_chromium_origin(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix(CHROMIUM_ORIGIN_PREFIX)?;
    let id = rest.strip_suffix('/').unwrap_or(rest);
    let valid =
        id.len() == CHROMIUM_EXTENSION_ID_LEN && id.bytes().all(|b| (b'a'..=b'p').contains(&b));
    valid.then(|| id.to_owned())
}

#[must_use]
pub fn is_valid_firefox_extension_id(raw: &str) -> bool {
    let id = raw.trim();
    if id.is_empty() || id.len() > MAX_EXTENSION_ID_LEN {
        return false;
    }
    let email_style = id.contains('@')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_'));
    let guid_style = id.starts_with('{')
        && id.ends_with('}')
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'{' | b'}' | b'-'));
    email_style || guid_style
}

fn is_plain_extension_id(id: &str) -> bool {
    parse_chromium_origin(&format!("{CHROMIUM_ORIGIN_PREFIX}{id}")).is_some()
        || is_valid_firefox_extension_id(id)
}

/// Reads the identity from the arguments a browser appends at launch: Chromium passes the origin
/// (`chrome-extension://<id>/`), Firefox passes the manifest path and the extension ID.
pub fn parse_browser_caller_args(
    positional: &[String],
    explicit_origin: Option<&str>,
) -> Result<BrowserCallerIdentity, String> {
    if let Some(raw) = explicit_origin {
        return parse_single_identity(raw);
    }
    match positional {
        [] => Err("the browser did not pass an extension origin or ID".to_owned()),
        [single] => parse_single_identity(single),
        [manifest_path, extension_id] => {
            if manifest_path.trim().is_empty() || manifest_path.chars().any(char::is_control) {
                return Err("the Firefox manifest path is not valid".to_owned());
            }
            if !is_valid_firefox_extension_id(extension_id) {
                return Err("the Firefox extension ID is not valid".to_owned());
            }
            Ok(BrowserCallerIdentity::FirefoxExtension {
                extension_id: extension_id.trim().to_owned(),
            })
        }
        _ => Err("too many launch arguments for a browser native host".to_owned()),
    }
}

fn parse_single_identity(raw: &str) -> Result<BrowserCallerIdentity, String> {
    if let Some(extension_id) = parse_chromium_origin(raw) {
        return Ok(BrowserCallerIdentity::ChromiumOrigin { extension_id });
    }
    if is_valid_firefox_extension_id(raw) {
        return Ok(BrowserCallerIdentity::FirefoxExtension {
            extension_id: raw.trim().to_owned(),
        });
    }
    Err("the extension origin or ID is not valid".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> ExtensionAllowlist {
        ExtensionAllowlist {
            chrome: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
            edge: vec!["bbcdefghijklmnopabcdefghijklmnop".into()],
            firefox: vec!["host@example.test".into()],
        }
    }

    fn signer_parts(signer: &SigningKeypair) -> (String, String) {
        (signer.key_id().to_owned(), signer.public_key_b64())
    }

    #[test]
    fn chromium_and_firefox_launch_arguments_name_the_caller() {
        let chromium = parse_browser_caller_args(
            &["chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned()],
            None,
        )
        .expect("chromium origin");
        assert_eq!(
            chromium,
            BrowserCallerIdentity::ChromiumOrigin {
                extension_id: "abcdefghijklmnopabcdefghijklmnop".into()
            }
        );
        let firefox = parse_browser_caller_args(
            &[
                "/native/grdr.browser.json".to_owned(),
                "host@example.test".to_owned(),
            ],
            None,
        )
        .expect("firefox pair");
        assert_eq!(firefox.extension_id(), "host@example.test");
        assert_eq!(firefox.origin_string(), "host@example.test");
    }

    #[test]
    fn malformed_launch_arguments_are_refused() {
        for bad in [
            vec![],
            vec!["https://example.test/".to_owned()],
            vec!["chrome-extension:///".to_owned()],
            vec!["chrome-extension://grdrkjhmpfghijklmno/".to_owned()],
            vec!["chrome-extension://abcdefghijklmnopabcdefghijklmno/".to_owned()],
            vec!["chrome-extension://abcdefghijklmnopabcdefghijklmnopa/".to_owned()],
            vec!["chrome-extension://zzcdefghijklmnopabcdefghijklmnop/".to_owned()],
            vec!["chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP/".to_owned()],
            vec!["chrome-extension://01234567890123456789012345678901/".to_owned()],
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            vec!["/m.json".to_owned(), "not an id".to_owned()],
        ] {
            assert!(parse_browser_caller_args(&bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_allowlist_permits_only_listed_identities() {
        let list = list();
        let listed = BrowserCallerIdentity::ChromiumOrigin {
            extension_id: "bbcdefghijklmnopabcdefghijklmnop".into(),
        };
        let unlisted = BrowserCallerIdentity::ChromiumOrigin {
            extension_id: "pppppppppppppppppppppppppppppppp".into(),
        };
        let firefox_unlisted = BrowserCallerIdentity::FirefoxExtension {
            extension_id: "other@example.test".into(),
        };
        assert!(list.permits(&listed));
        assert!(!list.permits(&unlisted));
        assert!(!list.permits(&firefox_unlisted));
    }

    #[test]
    fn a_signed_allowlist_round_trips_and_rejects_tampering() {
        let signer = SigningKeypair::generate().expect("key");
        let (kid, key) = signer_parts(&signer);
        let signed = list().render_signed(&signer);
        assert_eq!(
            ExtensionAllowlist::verify_signed(&signed, &kid, &key).expect("verifies"),
            list()
        );

        let tampered = signed.replace("host@example.test", "evil@example.test");
        assert_eq!(
            ExtensionAllowlist::verify_signed(&tampered, &kid, &key),
            Err(AllowlistError::BadSignature)
        );
        assert_eq!(
            ExtensionAllowlist::verify_signed(&signed, "other-kid", &key),
            Err(AllowlistError::SignerMismatch)
        );
        assert_eq!(
            ExtensionAllowlist::verify_signed(&list().render_body(), &kid, &key),
            Err(AllowlistError::MissingSignature)
        );
    }

    #[test]
    fn the_floor_sync_signature_binds_every_field() {
        let signer = SigningKeypair::generate().expect("key");
        let (_, key) = signer_parts(&signer);
        let fields = FloorSyncFields {
            device_id: "dev-1",
            policy_epoch: 3,
            policy_revision: "epoch-3",
            floor_digest: "aa",
            policy_digest: "bb",
            fail_closed_on_degraded: true,
        };
        let signature = fields.sign(&signer);
        assert!(fields.verify(&key, &signature));
        let flipped = FloorSyncFields {
            fail_closed_on_degraded: false,
            ..fields
        };
        assert!(!flipped.verify(&key, &signature));
        let shifted = FloorSyncFields {
            device_id: "dev-",
            policy_revision: "1epoch-3",
            ..fields
        };
        assert!(!shifted.verify(&key, &signature));
    }
}
