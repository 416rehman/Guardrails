// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{BlobMetadata, CODE_BLOB_IO, OrgId, TenantCtx, TenantPath, TenantRelPath};

use crate::s3_blob::{S3BlobStore, s3_status_error};
use crate::s3_http::{S3HttpMethod, S3HttpRequest};
use crate::s3_xml::{S3ListPage, parse_list_objects_v2};

const MAX_LIST_PAGES: usize = 1_000;
const MAX_KEY_DETAIL_CHARS: usize = 128;

impl S3BlobStore {
    /// Returns true if the bucket holds any object under the org prefix, including keys that
    /// cannot be parsed as a `TenantRelPath`. Uses `max-keys=1`.
    pub fn has_any_key(&self, ctx: &TenantCtx, prefix: &TenantRelPath) -> Result<bool, CodedError> {
        for org in ctx.organisation_ids() {
            let s3_prefix = self.list_prefix_key(org, prefix);
            let page = self.fetch_list_page(&s3_prefix, None, Some("1"))?;
            if !page.entries.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Lists every object under the tenant prefix, failing instead of dropping keys that lie
    /// outside the org prefix or cannot be parsed as a `TenantRelPath`.
    pub fn list_strict(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        self.list_entries(ctx, prefix, true)
    }

    pub(crate) fn list_entries(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
        strict: bool,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        let mut out = Vec::new();
        for org in ctx.organisation_ids() {
            let s3_prefix = self.list_prefix_key(org, prefix);
            let mut continuation: Option<String> = None;
            let mut completed = false;
            for _page in 0..MAX_LIST_PAGES {
                let page = self.fetch_list_page(&s3_prefix, continuation.as_deref(), None)?;
                for entry in page.entries {
                    let Some(rel_str) = self.strip_org_prefix(org, &entry.key) else {
                        if strict {
                            return Err(unexpected_key_err(org, &entry.key));
                        }
                        continue;
                    };
                    match TenantRelPath::parse(&rel_str) {
                        Ok(rel_path) => out.push(BlobMetadata {
                            path: TenantPath::for_org(org.clone(), rel_path),
                            size_bytes: entry.size_bytes,
                            version_id: Some(entry.etag.clone()),
                            etag: entry.etag,
                            updated_at_ms: entry.last_modified_ms,
                        }),
                        Err(_) if strict => return Err(unexpected_key_err(org, &entry.key)),
                        Err(_) => {}
                    }
                }
                if !page.is_truncated {
                    completed = true;
                    break;
                }
                let Some(next_token) = page.next_continuation_token else {
                    return Err(CodedError::new(
                        CODE_BLOB_IO,
                        "S3 ListObjectsV2 reported IsTruncated=true without NextContinuationToken.",
                        "Inspect S3 ListObjectsV2 response integrity.",
                    ));
                };
                continuation = Some(next_token);
            }
            if !completed {
                return Err(CodedError::new(
                    CODE_BLOB_IO,
                    format!("S3 ListObjectsV2 exceeded {MAX_LIST_PAGES} pages without finishing."),
                    "Narrow list prefix or check S3 bucket continuation loop.",
                ));
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn fetch_list_page(
        &self,
        s3_prefix: &str,
        continuation: Option<&str>,
        max_keys: Option<&str>,
    ) -> Result<S3ListPage, CodedError> {
        let mut query = vec![
            ("list-type".into(), "2".into()),
            ("prefix".into(), s3_prefix.to_owned()),
        ];
        if let Some(limit) = max_keys {
            query.push(("max-keys".into(), limit.to_owned()));
        }
        if let Some(token) = continuation {
            query.push(("continuation-token".into(), token.to_owned()));
        }
        let resp = self.http.execute(S3HttpRequest {
            method: S3HttpMethod::Get,
            key: None,
            query,
            extra_headers: Vec::new(),
            body: Vec::new(),
        })?;
        if resp.status.is_error() {
            return Err(s3_status_error("ListObjectsV2", &resp));
        }
        let xml = String::from_utf8_lossy(&resp.body);
        parse_list_objects_v2(&xml)
    }
}

pub(crate) fn sanitize_error_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            out.push_str("...");
            break;
        }
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn unexpected_key_err(org: &OrgId, key: &str) -> CodedError {
    let shown = sanitize_error_text(key, MAX_KEY_DETAIL_CHARS);
    CodedError::new(
        CODE_BLOB_IO,
        format!("S3 bucket holds unexpected key `{shown}` under organisation `{org}`."),
        "Inspect or remove keys outside the tenant lake layout before migrating.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_error_text_strips_controls_and_truncates() {
        let noisy = format!("bad\r\nline\x07\t{}", "a".repeat(300));
        let cleaned = sanitize_error_text(&noisy, 64);
        assert!(!cleaned.contains('\r') && !cleaned.contains('\n') && !cleaned.contains('\x07'));
        assert!(cleaned.ends_with("..."));
        assert!(cleaned.chars().count() <= 67);
    }
}
