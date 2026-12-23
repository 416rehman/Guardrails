// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where an inventory item lives on a machine without saying whose machine it is (`P8`, `D-51`).
//! A location is a root and a path under it. The roots, their tokens and the system folders come
//! from `packs/lists/inventory-privacy.yaml`.

use std::path::Path;

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex};

use crate::redaction::is_bidi_or_invisible;

const WORKSPACE_DIGEST_DOMAIN: &str = "grdr.inventory.workspace.v1";
const VERBATIM_PREFIX: &str = "//?/";

/// Words of the wire form that stand for a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocationTokens {
    pub(crate) user_home: String,
    pub(crate) workspace: String,
    pub(crate) managed: String,
    pub(crate) system: String,
}

/// How locations are written, read and bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationRules {
    pub(crate) tokens: LocationTokens,
    pub(crate) digest_chars: usize,
    pub(crate) max_relative_chars: usize,
    pub(crate) system_prefixes: Vec<String>,
}

/// A place on a machine. Each variant owns what its root needs, so a workspace location always has
/// the digest of its repository folder and no other kind of location has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    UserHome { relative: String },
    Workspace { digest: String, relative: String },
    Managed { relative: String },
    System { relative: String },
}

/// The folders of one machine that a path can sit under.
#[derive(Debug, Clone)]
pub struct LocationRoots<'r> {
    rules: &'r LocationRules,
    home: Option<String>,
    workspace: Option<WorkspaceRoot>,
    managed: Vec<String>,
}

#[derive(Debug, Clone)]
struct WorkspaceRoot {
    folder: String,
    digest: String,
}

impl LocationRules {
    /// Reads a location in its wire form. Anything else is not a location: an absolute path, a
    /// path that climbs out of its root, a drive letter or a system folder the list does not name.
    #[must_use]
    pub fn parse(&self, text: &str) -> Option<Location> {
        let (token, rest) = text.split_once('/').unwrap_or((text, ""));
        let tokens = &self.tokens;
        if token == tokens.user_home {
            return Some(Location::UserHome {
                relative: self.relative(rest)?,
            });
        }
        if token == tokens.workspace {
            let (digest, relative) = rest.split_once('/').unwrap_or((rest, ""));
            return Some(Location::Workspace {
                digest: self.digest(digest)?,
                relative: self.relative(relative)?,
            });
        }
        if token == tokens.managed {
            return Some(Location::Managed {
                relative: self.relative(rest)?,
            });
        }
        if token == tokens.system {
            let relative = self.relative(rest)?;
            return self
                .names_system_folder(&relative)
                .then_some(Location::System { relative });
        }
        None
    }

    #[must_use]
    pub fn render(&self, location: &Location) -> String {
        let tokens = &self.tokens;
        let (token, middle, relative) = match location {
            Location::UserHome { relative } => (&tokens.user_home, None, relative),
            Location::Workspace { digest, relative } => {
                (&tokens.workspace, Some(digest.as_str()), relative)
            }
            Location::Managed { relative } => (&tokens.managed, None, relative),
            Location::System { relative } => (&tokens.system, None, relative),
        };
        let mut out = token.clone();
        for part in middle.into_iter().chain(Some(relative.as_str())) {
            if !part.is_empty() {
                out.push('/');
                out.push_str(part);
            }
        }
        out
    }

    fn digest(&self, text: &str) -> Option<String> {
        let well_formed = text.len() == self.digest_chars
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        well_formed.then(|| text.to_owned())
    }

    fn relative(&self, text: &str) -> Option<String> {
        if text.chars().count() > self.max_relative_chars {
            return None;
        }
        let clean = text.is_empty()
            || text.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && !part.chars().any(|c| {
                        c.is_control() || is_bidi_or_invisible(c) || matches!(c, '\\' | ':')
                    })
            });
        clean.then(|| text.to_owned())
    }

    fn names_system_folder(&self, relative: &str) -> bool {
        let first = relative.split('/').next().unwrap_or("").to_lowercase();
        self.system_prefixes.contains(&first)
    }

    fn workspace_digest(&self, key: &[u8], folder: &str) -> String {
        let mac = domain_hmac_sha256(key, WORKSPACE_DIGEST_DOMAIN, folder.as_bytes());
        encode_lower_hex(&mac)
            .chars()
            .take(self.digest_chars)
            .collect()
    }
}

impl<'r> LocationRoots<'r> {
    #[must_use]
    pub fn new(rules: &'r LocationRules) -> Self {
        Self {
            rules,
            home: None,
            workspace: None,
            managed: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_home(mut self, home: &Path) -> Self {
        self.home = Some(normalise(&home.to_string_lossy()));
        self
    }

    /// The repository folder is named only by a digest keyed with `key`, so the same folder gets
    /// the same digest for as long as the key stays the same, and the name is never recoverable.
    #[must_use]
    pub fn with_workspace(mut self, folder: &Path, key: &[u8]) -> Self {
        let folder = normalise(&folder.to_string_lossy());
        let digest = self.rules.workspace_digest(key, &identity_form(&folder));
        self.workspace = Some(WorkspaceRoot { folder, digest });
        self
    }

    #[must_use]
    pub fn with_managed(mut self, folder: &Path) -> Self {
        self.managed.push(normalise(&folder.to_string_lossy()));
        self
    }

    /// Where `path` sits, or `None` when it is under no known root and names no system folder.
    #[must_use]
    pub fn locate(&self, path: &Path) -> Option<Location> {
        let path = normalise(&path.to_string_lossy());
        if let Some(root) = &self.workspace
            && let Some(rest) = strip_root(&path, &root.folder)
        {
            return self.confirmed(Location::Workspace {
                digest: root.digest.clone(),
                relative: rest.to_owned(),
            });
        }
        if let Some(rest) = self.managed.iter().find_map(|root| strip_root(&path, root)) {
            return self.confirmed(Location::Managed {
                relative: rest.to_owned(),
            });
        }
        if let Some(rest) = self
            .home
            .as_deref()
            .and_then(|root| strip_root(&path, root))
        {
            return self.confirmed(Location::UserHome {
                relative: rest.to_owned(),
            });
        }
        self.confirmed(Location::System {
            relative: system_relative(&path)?.to_owned(),
        })
    }

    /// The wire form of the place `path` sits at, or an empty string when it has no location.
    #[must_use]
    pub fn wire(&self, path: &Path) -> String {
        self.locate(path)
            .map(|location| self.rules.render(&location))
            .unwrap_or_default()
    }

    fn confirmed(&self, location: Location) -> Option<Location> {
        let wire = self.rules.render(&location);
        self.rules.parse(&wire)
    }
}

fn normalise(path: &str) -> String {
    let slashed = path.replace('\\', "/");
    let plain = slashed.strip_prefix(VERBATIM_PREFIX).unwrap_or(&slashed);
    let mut out = String::with_capacity(plain.len());
    let mut previous_slash = false;
    for c in plain.chars() {
        if c == '/' && previous_slash {
            continue;
        }
        previous_slash = c == '/';
        out.push(c);
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn has_drive_letter(path: &str) -> bool {
    let mut chars = path.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.next() == Some(':')
}

fn identity_form(folder: &str) -> String {
    if has_drive_letter(folder) {
        folder.to_lowercase()
    } else {
        folder.to_owned()
    }
}

fn strip_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    let (head, rest) = path.split_at_checked(root.len())?;
    let same = if has_drive_letter(root) {
        head.eq_ignore_ascii_case(root)
    } else {
        head == root
    };
    if !same {
        return None;
    }
    if rest.is_empty() {
        return Some("");
    }
    rest.strip_prefix('/')
}

fn system_relative(path: &str) -> Option<&str> {
    let without_drive = if has_drive_letter(path) {
        path.get(2..)?
    } else {
        path
    };
    let rooted = without_drive.strip_prefix('/')?;
    (!rooted.starts_with('/')).then_some(rooted)
}
