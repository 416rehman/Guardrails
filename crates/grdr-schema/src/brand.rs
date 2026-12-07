// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Brand manifest identity parsing and canonical privacy ordering (`P8`, `P14`, `D-66`).

use serde::{Deserialize, Serialize};

pub(crate) const BRAND_MANIFEST_RAW: &str =
    include_str!("../../../contracts/interface/brand/brand.toml");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandIdentity {
    pub namespace: String,
    pub domain: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandDisplayStrings {
    pub product_name: String,
    pub short_name: String,
    pub namespace: String,
    pub macos_agent_label: String,
    pub windows_program_dir: String,
}

/// Windows identity values from `[os_identity]`. They are required by the Windows sensor
/// and native components, so they are parsed apart from the display strings every product
/// consumer reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandWindowsIdentity {
    pub driver_altitude: String,
    pub daemon_service: String,
    pub wsl_vsock_port: String,
    /// Where the guest helper is mounted and named inside the WSL VM.
    pub wsl_guest_path: String,
    /// Folder next to the WSL plug-in that holds the guest helper on the host.
    pub wsl_guest_install_dir: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Identifier = 1,
    Structural = 2,
    Derived = 3,
    Content = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Argument = 1,
    Body = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitmentClass {
    Identifier,
    Structural,
    Derived,
    ContentArgument,
    ContentBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLane {
    Event,
    Decision,
    Spine,
    Evidence,
    Discovery,
    LocalDevice,
    Bulk,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiveWayCommitments {
    pub d_identifier: String,
    pub d_structural: String,
    pub d_derived: String,
    pub d_argument: String,
    pub d_body: String,
    pub salt_identifier: Option<Vec<u8>>,
    pub salt_structural: Option<Vec<u8>>,
    pub salt_derived: Option<Vec<u8>>,
    pub salt_argument: Option<Vec<u8>>,
    pub salt_body: Option<Vec<u8>>,
}

impl DataClass {
    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Derived => 1,
            Self::Identifier => 2,
            Self::Content => 3,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Identifier => "identifier",
            Self::Structural => "structural",
            Self::Derived => "derived",
            Self::Content => "content",
        }
    }
}

impl PartialOrd for DataClass {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DataClass {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl ContentKind {
    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Argument => 3,
            Self::Body => 4,
        }
    }

    pub const fn commitment_class(self) -> CommitmentClass {
        match self {
            Self::Argument => CommitmentClass::ContentArgument,
            Self::Body => CommitmentClass::ContentBody,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Argument => "argument",
            Self::Body => "body",
        }
    }
}

impl PartialOrd for ContentKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ContentKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl CommitmentClass {
    pub const ALL: [Self; 5] = [
        Self::Identifier,
        Self::Structural,
        Self::Derived,
        Self::ContentArgument,
        Self::ContentBody,
    ];

    pub const fn sensitivity_rank(self) -> u8 {
        match self {
            Self::Structural => 0,
            Self::Derived => 1,
            Self::Identifier => 2,
            Self::ContentArgument => 3,
            Self::ContentBody => 4,
        }
    }

    pub const fn wire_name(&self) -> &'static str {
        match self {
            Self::Structural => "structural",
            Self::Derived => "derived",
            Self::Identifier => "identifier",
            Self::ContentArgument => "content.argument",
            Self::ContentBody => "content.body",
        }
    }
}

impl PartialOrd for CommitmentClass {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CommitmentClass {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sensitivity_rank().cmp(&other.sensitivity_rank())
    }
}

impl AuditLane {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "event" | "events" => Some(Self::Event),
            "decision" | "decisions" => Some(Self::Decision),
            "spine" => Some(Self::Spine),
            "evidence" => Some(Self::Evidence),
            "discovery" => Some(Self::Discovery),
            "local-device" | "local_device" | "local" => Some(Self::LocalDevice),
            "bulk" => Some(Self::Bulk),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Decision => "decision",
            Self::Spine => "spine",
            Self::Evidence => "evidence",
            Self::Discovery => "discovery",
            Self::LocalDevice => "local-device",
            Self::Bulk => "bulk",
        }
    }
}

impl FiveWayCommitments {
    pub fn slot(&self, cls: CommitmentClass) -> (&str, Option<&[u8]>) {
        match cls {
            CommitmentClass::Identifier => (&self.d_identifier, self.salt_identifier.as_deref()),
            CommitmentClass::Structural => (&self.d_structural, self.salt_structural.as_deref()),
            CommitmentClass::Derived => (&self.d_derived, self.salt_derived.as_deref()),
            CommitmentClass::ContentArgument => (&self.d_argument, self.salt_argument.as_deref()),
            CommitmentClass::ContentBody => (&self.d_body, self.salt_body.as_deref()),
        }
    }
}

pub fn parse_brand_identity_toml(raw: &str) -> BrandIdentity {
    let mut in_identity = false;
    let mut namespace = String::new();
    let mut domain = String::new();
    for raw_line in raw.lines() {
        let trimmed = strip_toml_comment_quote_aware(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_identity = trimmed == "[identity]";
            continue;
        }
        if in_identity && let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = unquote_toml_scalar(v);
            if key == "namespace" {
                namespace = val;
            } else if key == "domain" {
                domain = val;
            }
        }
    }
    BrandIdentity { namespace, domain }
}

pub fn is_valid_brand_namespace(ns: &str) -> bool {
    let mut chars = ns.chars();
    matches!(chars.next(), Some('a'..='z'))
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

pub fn is_valid_brand_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain == "localhost" {
        return true;
    }
    if !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

pub fn is_valid_brand_identity(identity: &BrandIdentity) -> bool {
    is_valid_brand_namespace(&identity.namespace) && is_valid_brand_domain(&identity.domain)
}

pub fn brand_identity() -> BrandIdentity {
    parse_brand_identity_toml(BRAND_MANIFEST_RAW)
}

pub fn load_embedded_brand_display() -> Result<BrandDisplayStrings, String> {
    parse_brand_display_toml(BRAND_MANIFEST_RAW)
}

pub fn load_embedded_brand_windows() -> Result<BrandWindowsIdentity, String> {
    parse_brand_windows_toml(BRAND_MANIFEST_RAW)
}

pub fn parse_brand_windows_toml(raw: &str) -> Result<BrandWindowsIdentity, String> {
    let values = quoted_values(raw)?;
    let required = |key: &str| {
        values
            .iter()
            .find(|(section, name, _)| section == "os_identity" && name == key)
            .map(|(_, _, value)| value.clone())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("brand manifest missing os_identity.{key}"))
    };
    Ok(BrandWindowsIdentity {
        driver_altitude: required("windows_driver_altitude")?,
        daemon_service: required("windows_daemon_service")?,
        wsl_vsock_port: required("windows_wsl_vsock_port")?,
        wsl_guest_path: required("windows_wsl_guest_path")?,
        wsl_guest_install_dir: required("windows_wsl_guest_install_dir")?,
    })
}

pub fn parse_brand_display_toml(raw: &str) -> Result<BrandDisplayStrings, String> {
    let values = quoted_values(raw)?;
    let find = |wanted_section: &str, wanted_key: &str| {
        values
            .iter()
            .find(|(section, key, _)| section == wanted_section && key == wanted_key)
            .map(|(_, _, value)| value.clone())
            .filter(|value| !value.is_empty())
    };

    let product_name = find("display", "name")
        .or_else(|| find("identity", "product_name"))
        .ok_or_else(|| "brand manifest missing display.name or identity.product_name".to_owned())?;
    let short = find("identity", "short_name").unwrap_or_else(|| product_name.clone());
    let namespace = find("identity", "namespace").unwrap_or_else(|| "grdr".into());
    let macos_agent_label = find("os_identity", "macos_agent_label")
        .unwrap_or_else(|| format!("local.{namespace}.agent"));
    let windows_program_dir =
        find("os_identity", "windows_program_dir").unwrap_or_else(|| product_name.clone());

    Ok(BrandDisplayStrings {
        product_name,
        short_name: short,
        namespace,
        macos_agent_label,
        windows_program_dir,
    })
}

/// Every `key = "value"` pair of the manifest with its section, in file order.
pub(crate) fn quoted_values(raw: &str) -> Result<Vec<(String, String, String)>, String> {
    let mut section = String::new();
    let mut values = Vec::new();
    for (idx, raw_line) in raw.lines().enumerate() {
        let trimmed = strip_toml_comment_quote_aware(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_owned();
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val_str = raw_v.trim();
        if !(val_str.starts_with('"') || val_str.starts_with('\'')) {
            continue;
        }
        let val = decode_toml_string(val_str).ok_or_else(|| {
            format!(
                "invalid TOML string on line {} for `{}.{key}`",
                idx.saturating_add(1),
                section
            )
        })?;
        values.push((section.clone(), key.to_owned(), val));
    }
    Ok(values)
}

fn decode_toml_string(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner
            .chars()
            .any(|c| c == '\'' || (c.is_control() && c != '\t'))
        {
            return None;
        }
        return Some(inner.to_owned());
    }
    let inner = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' || (ch.is_control() && ch != '\t') {
            return None;
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' => out.push(parse_hex_scalar(&mut chars, 4)?),
            'U' => out.push(parse_hex_scalar(&mut chars, 8)?),
            _ => return None,
        }
    }
    Some(out)
}

fn parse_hex_scalar(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        hex.push(chars.next()?);
    }
    let code = u32::from_str_radix(&hex, 16).ok()?;
    char::from_u32(code)
}

pub fn schema_base_uri() -> String {
    let identity = brand_identity();
    let domain = if is_valid_brand_domain(&identity.domain) {
        identity.domain.as_str()
    } else {
        "localhost"
    };
    format!("https://{domain}/schemas/v1")
}

pub(crate) fn strip_toml_comment_quote_aware(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '#' {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

pub(crate) fn unquote_toml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        && !inner.contains('"')
    {
        return inner.to_owned();
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\''))
        && !inner.contains('\'')
    {
        return inner.to_owned();
    }
    if s.starts_with('"') || s.starts_with('\'') || s.ends_with('"') || s.ends_with('\'') {
        return String::new();
    }
    s.to_owned()
}

#[cfg(test)]
mod windows_identity_tests {
    use super::*;

    const MANIFEST: &str = r#"
[identity]
product_name = "Example"
[os_identity]
windows_driver_altitude = "370500"
windows_daemon_service = "ex-daemon"
windows_wsl_vsock_port = "4242"
windows_wsl_guest_path = "/mnt/wsl/ex-guest/ex-wsl-guest"
windows_wsl_guest_install_dir = "guest"
"#;

    #[test]
    fn windows_identity_is_read_without_the_display_strings_needing_it() {
        let windows = parse_brand_windows_toml(MANIFEST).expect("windows identity");
        assert_eq!(windows.driver_altitude, "370500");
        assert_eq!(windows.daemon_service, "ex-daemon");
        assert_eq!(windows.wsl_vsock_port, "4242");
        assert_eq!(windows.wsl_guest_path, "/mnt/wsl/ex-guest/ex-wsl-guest");
        assert_eq!(windows.wsl_guest_install_dir, "guest");
        let display = parse_brand_display_toml("[identity]\nproduct_name = \"Example\"\n")
            .expect("display strings need no windows keys");
        assert_eq!(display.product_name, "Example");
    }

    #[test]
    fn a_missing_windows_key_names_the_key() {
        let err = parse_brand_windows_toml("[os_identity]\nwindows_daemon_service = \"x\"\n")
            .expect_err("missing altitude");
        assert!(err.contains("windows_driver_altitude"), "{err}");
    }

    #[test]
    fn embedded_manifest_carries_the_windows_identity() {
        assert!(load_embedded_brand_windows().is_ok());
    }
}
