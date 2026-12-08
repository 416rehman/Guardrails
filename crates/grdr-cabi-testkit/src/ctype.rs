// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Rust-to-C type mapping and identifier validation.

pub(crate) fn validate_ident(value: &str, kind: &str) -> Result<(), String> {
    if !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Ok(())
    } else {
        Err(format!("invalid C identifier for {kind}: `{value}`"))
    }
}

pub(crate) fn validate_label(value: &str, kind: &str) -> Result<(), String> {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Ok(())
    } else {
        Err(format!("invalid label for {kind}: `{value}`"))
    }
}

pub(crate) fn validate_header_name(value: &str) -> Result<(), String> {
    if !value.is_empty()
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Ok(())
    } else {
        Err(format!("invalid header file name: `{value}`"))
    }
}

pub(crate) fn c_type(rust: &str) -> Result<String, String> {
    let rust = rust.trim();
    if let Some(rest) = rust.strip_prefix("*const ") {
        return Ok(format!("const {}*", c_type(rest)?));
    }
    if let Some(rest) = rust.strip_prefix("*mut ") {
        return Ok(format!("{}*", c_type(rest)?));
    }
    match rust {
        "()" => Ok("void".into()),
        "u8" => Ok("uint8_t".into()),
        "u16" => Ok("uint16_t".into()),
        "u32" => Ok("uint32_t".into()),
        "u64" => Ok("uint64_t".into()),
        "i8" => Ok("int8_t".into()),
        "i16" => Ok("int16_t".into()),
        "i32" => Ok("int32_t".into()),
        "i64" => Ok("int64_t".into()),
        "usize" => Ok("size_t".into()),
        "c_char" => Ok("char".into()),
        other => {
            if !other.is_empty() && other.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                Ok(other.into())
            } else {
                Err(format!("no C type for `{other}`"))
            }
        }
    }
}

/// `name` declared with a Rust type, which may be a fixed-size array.
pub(crate) fn c_declaration(rust: &str, name: &str) -> Result<String, String> {
    let rust = rust.trim();
    if let Some((element, len)) = rust
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .and_then(|inner| inner.rsplit_once(';'))
    {
        let len_trimmed = len.trim();
        if len_trimmed.is_empty()
            || !len_trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!("invalid array length `{len_trimmed}` in `{rust}`"));
        }
        return c_declaration(element, &format!("{name}[{len_trimmed}]"));
    }
    Ok(format!("{} {name}", c_type(rust)?))
}
