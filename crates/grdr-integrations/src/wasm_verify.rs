// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{constant_time_eq, sha256_hex};

use crate::IntegrationError;
use crate::egress::is_valid_dns_suffix;
use crate::wasm_runtime::{WasmComponentLimits, WasmComponentManifest};

pub(crate) const WASM_MAGIC: [u8; 4] = *b"\0asm";
const WASM_CORE_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
const WASM_COMPONENT_VERSION_A: [u8; 4] = [0x0d, 0x00, 0x01, 0x00];
const WASM_COMPONENT_VERSION_B: [u8; 4] = [0x0a, 0x00, 0x01, 0x00];
pub(crate) const MAX_WASM_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const WASM_PAGE_BYTES: u64 = 65_536;
const MAX_WASM_IMPORTS: u32 = 1_024;
const MAX_COMPONENT_NEST_DEPTH: u8 = 16;

const ALLOWED_WASM_IMPORT_MODULES: &[&str] = &[
    "grdr:integration",
    "grdr:integration@0.1.0",
    "grdr:host",
    "wasi:clocks/wall-clock",
    "wasi:random/random",
];

const FORBIDDEN_WASI_IMPORTS: &[&str] = &[
    "wasi:filesystem",
    "wasi:sockets",
    "wasi:cli",
    "wasi_snapshot_preview1",
    "wasi_unstable",
];

struct BinaryCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, IntegrationError> {
        let byte = self.bytes.get(self.pos).copied().ok_or_else(|| {
            IntegrationError::InvalidManifest("unexpected EOF in Wasm binary".into())
        })?;
        self.pos = self.pos.saturating_add(1);
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], IntegrationError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| IntegrationError::InvalidManifest("Wasm section overflow".into()))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| IntegrationError::InvalidManifest("truncated Wasm section".into()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_leb_u32(&mut self) -> Result<u32, IntegrationError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (byte & 0x70) != 0 {
                return Err(IntegrationError::InvalidManifest(
                    "LEB128 u32 overflow".into(),
                ));
            }
            result |= low.checked_shl(shift).unwrap_or(0);
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift = shift.saturating_add(7);
        }
        Err(IntegrationError::InvalidManifest(
            "overlong LEB128 integer".into(),
        ))
    }

    fn read_name(&mut self) -> Result<String, IntegrationError> {
        let len_u32 = self.read_leb_u32()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| IntegrationError::InvalidManifest("Wasm name length overflow".into()))?;
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| IntegrationError::InvalidManifest("non-UTF8 name in Wasm".into()))
    }

    fn skip_leb_s33(&mut self) -> Result<(), IntegrationError> {
        for _ in 0..5 {
            let byte = self.read_u8()?;
            if (byte & 0x80) == 0 {
                return Ok(());
            }
        }
        Err(IntegrationError::InvalidManifest(
            "overlong LEB128 s33 value".into(),
        ))
    }

    fn skip_limits(&mut self) -> Result<(u32, Option<u32>), IntegrationError> {
        let flags = self.read_u8()?;
        let initial = self.read_leb_u32()?;
        let max = if (flags & 0x01) != 0 {
            Some(self.read_leb_u32()?)
        } else {
            None
        };
        Ok((initial, max))
    }
}

fn check_import_allowed(module: &str, field: &str) -> Result<(), IntegrationError> {
    let mod_lower = module.to_ascii_lowercase();
    let combined = format!("{mod_lower}:{}", field.to_ascii_lowercase());
    for forbidden in FORBIDDEN_WASI_IMPORTS {
        if mod_lower.contains(forbidden) || combined.contains(forbidden) {
            return Err(IntegrationError::ForbiddenScope(format!(
                "component imports forbidden WASI host interface `{forbidden}`"
            )));
        }
    }
    let allowed = ALLOWED_WASM_IMPORT_MODULES.iter().any(|prefix| {
        mod_lower == *prefix
            || mod_lower.starts_with(&format!("{prefix}/"))
            || mod_lower.starts_with(&format!("{prefix}@"))
    });
    if !allowed {
        return Err(IntegrationError::ForbiddenScope(format!(
            "component import `{module}` is not in allowlist"
        )));
    }
    Ok(())
}

fn validate_core_import_section(payload: &[u8]) -> Result<(), IntegrationError> {
    let mut cur = BinaryCursor::new(payload);
    let count = cur.read_leb_u32()?;
    if count > MAX_WASM_IMPORTS {
        return Err(IntegrationError::InvalidManifest(
            "Wasm import section exceeds limit".into(),
        ));
    }
    for _ in 0..count {
        let module = cur.read_name()?;
        let field = cur.read_name()?;
        check_import_allowed(&module, &field)?;
        match cur.read_u8()? {
            0x00 => {
                cur.read_leb_u32()?;
            }
            0x01 => {
                cur.read_u8()?;
                cur.skip_limits()?;
            }
            0x02 => {
                cur.skip_limits()?;
            }
            0x03 => {
                cur.read_u8()?;
                cur.read_u8()?;
            }
            0x04 => {
                cur.read_u8()?;
                cur.read_leb_u32()?;
            }
            _ => {
                return Err(IntegrationError::InvalidManifest(
                    "unknown Wasm import kind".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_core_memory_section(payload: &[u8], max_bytes: u64) -> Result<(), IntegrationError> {
    let mut cur = BinaryCursor::new(payload);
    let count = cur.read_leb_u32()?;
    if count > 16 {
        return Err(IntegrationError::InvalidManifest(
            "Wasm memory section exceeds limit".into(),
        ));
    }
    for _ in 0..count {
        let (initial, _) = cur.skip_limits()?;
        if u64::from(initial).saturating_mul(WASM_PAGE_BYTES) > max_bytes {
            return Err(IntegrationError::InvalidManifest(
                "Wasm memory exceeds 64 MiB limit".into(),
            ));
        }
    }
    Ok(())
}

fn scan_for_forbidden_wasi_text(bytes: &[u8]) -> Result<(), IntegrationError> {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    for forbidden in FORBIDDEN_WASI_IMPORTS {
        if lower.contains(forbidden) {
            return Err(IntegrationError::ForbiddenScope(format!(
                "component references forbidden WASI host interface `{forbidden}`"
            )));
        }
    }
    Ok(())
}

fn validate_core_wasm_module(wasm_bytes: &[u8], max_bytes: u64) -> Result<(), IntegrationError> {
    if wasm_bytes.len() < 8
        || wasm_bytes.get(..4) != Some(&WASM_MAGIC)
        || wasm_bytes.get(4..8) != Some(&WASM_CORE_VERSION)
    {
        return Err(IntegrationError::InvalidManifest(
            "invalid Wasm core header".into(),
        ));
    }
    let body = wasm_bytes
        .get(8..)
        .ok_or_else(|| IntegrationError::InvalidManifest("invalid Wasm core header".into()))?;
    let mut cur = BinaryCursor::new(body);
    while cur.remaining() > 0 {
        let section_id = cur.read_u8()?;
        let len_u32 = cur.read_leb_u32()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| IntegrationError::InvalidManifest("Wasm section overflow".into()))?;
        let payload = cur.read_bytes(len)?;
        match section_id {
            0 => scan_for_forbidden_wasi_text(payload)?,
            2 => validate_core_import_section(payload)?,
            5 => validate_core_memory_section(payload, max_bytes)?,
            1..=12 => {}
            _ => {
                return Err(IntegrationError::InvalidManifest(format!(
                    "unknown Wasm section id {section_id}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_component_import_section(payload: &[u8]) -> Result<(), IntegrationError> {
    let mut cur = BinaryCursor::new(payload);
    let count = cur.read_leb_u32()?;
    if count > MAX_WASM_IMPORTS {
        return Err(IntegrationError::InvalidManifest(
            "component import limit exceeded".into(),
        ));
    }
    for _ in 0..count {
        let discriminant = cur.read_u8()?;
        if discriminant > 0x01 {
            return Err(IntegrationError::InvalidManifest(
                "unknown component importname discriminant".into(),
            ));
        }
        let name = cur.read_name()?;
        check_import_allowed(&name, "")?;
        match cur.read_u8()? {
            0x00 => {
                if cur.read_u8()? != 0x11 {
                    return Err(IntegrationError::InvalidManifest(
                        "invalid core module externdesc".into(),
                    ));
                }
                cur.read_leb_u32()?;
            }
            0x01 | 0x04 | 0x05 => {
                cur.read_leb_u32()?;
            }
            0x02 => {
                cur.skip_leb_s33()?;
            }
            0x03 => match cur.read_u8()? {
                0x00 => {
                    cur.read_leb_u32()?;
                }
                0x01 => {}
                _ => {
                    return Err(IntegrationError::InvalidManifest(
                        "invalid component typebound".into(),
                    ));
                }
            },
            _ => {
                return Err(IntegrationError::InvalidManifest(
                    "unknown component externdesc kind".into(),
                ));
            }
        }
    }
    if cur.remaining() != 0 {
        return Err(IntegrationError::InvalidManifest(
            "trailing bytes in component import section".into(),
        ));
    }
    Ok(())
}

fn validate_component_wasm_binary(
    wasm_bytes: &[u8],
    max_bytes: u64,
    depth: u8,
) -> Result<(), IntegrationError> {
    if depth > MAX_COMPONENT_NEST_DEPTH {
        return Err(IntegrationError::InvalidManifest(
            "component nesting depth exceeded".into(),
        ));
    }
    if wasm_bytes.len() < 8 || wasm_bytes.get(..4) != Some(&WASM_MAGIC) {
        return Err(IntegrationError::InvalidManifest(
            "invalid component header".into(),
        ));
    }
    scan_for_forbidden_wasi_text(wasm_bytes)?;
    let body = wasm_bytes
        .get(8..)
        .ok_or_else(|| IntegrationError::InvalidManifest("invalid Wasm core header".into()))?;
    let mut cur = BinaryCursor::new(body);
    while cur.remaining() > 0 {
        let section_id = cur.read_u8()?;
        let len_u32 = cur.read_leb_u32()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| IntegrationError::InvalidManifest("component section overflow".into()))?;
        let payload = cur.read_bytes(len)?;
        match section_id {
            1 => validate_core_wasm_module(payload, max_bytes)?,
            4 => validate_component_wasm_binary(payload, max_bytes, depth.saturating_add(1))?,
            10 => validate_component_import_section(payload)?,
            0 | 2 | 3 | 5..=9 | 11 => {}
            _ => {
                return Err(IntegrationError::InvalidManifest(format!(
                    "unknown component section id {section_id}"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_wasm_component_bytes(
    wasm_bytes: &[u8],
    manifest: &WasmComponentManifest,
    limits: &WasmComponentLimits,
) -> Result<(), IntegrationError> {
    if manifest.world != "grdr:integration@0.1.0" {
        return Err(IntegrationError::InvalidManifest(format!(
            "unsupported Wasm world `{}`",
            manifest.world
        )));
    }
    if limits.max_memory_bytes > MAX_WASM_MEMORY_BYTES {
        return Err(IntegrationError::InvalidManifest(
            "Wasm memory exceeds 64 MiB".into(),
        ));
    }
    if manifest.wasm_sha256.len() != 64
        || !manifest.wasm_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(IntegrationError::InvalidManifest(
            "manifest wasm_sha256 must be 64 hex chars".into(),
        ));
    }
    let expected = manifest.wasm_sha256.to_ascii_lowercase();
    let actual = sha256_hex(wasm_bytes);
    if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
        return Err(IntegrationError::InvalidManifest(
            "Wasm SHA-256 mismatch".into(),
        ));
    }
    for host in &manifest.allowed_hosts {
        if host.trim().is_empty() || !is_valid_dns_suffix(host) {
            return Err(IntegrationError::InvalidManifest(format!(
                "invalid allowed_host `{host}`"
            )));
        }
    }
    for sref in &manifest.allowed_secret_refs {
        if sref.trim().is_empty() || sref.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(IntegrationError::InvalidManifest(
                "invalid allowed_secret_refs entry".into(),
            ));
        }
    }
    if wasm_bytes.len() < 8 || wasm_bytes.get(..4) != Some(&WASM_MAGIC) {
        return Err(IntegrationError::InvalidManifest(
            "invalid WebAssembly magic header".into(),
        ));
    }
    let version = wasm_bytes.get(4..8).unwrap_or(&[]);
    if version == WASM_CORE_VERSION {
        validate_core_wasm_module(wasm_bytes, limits.max_memory_bytes)
    } else if version == WASM_COMPONENT_VERSION_A || version == WASM_COMPONENT_VERSION_B {
        validate_component_wasm_binary(wasm_bytes, limits.max_memory_bytes, 0)
    } else {
        Err(IntegrationError::InvalidManifest(
            "unsupported WebAssembly binary version".into(),
        ))
    }
}
