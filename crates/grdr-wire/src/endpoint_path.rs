// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Root-down `lstat` inode and permission verification for Unix endpoint paths.

use super::endpoint::{MAX_UNIX_PATH_FACTS, PathComponentFact, PathExpectation, PathNodeKind};
use crate::peer_auth::{Evidence, Profile, Refusal};

pub fn check_path(
    facts: &[PathComponentFact],
    expectation: &PathExpectation,
) -> Result<(), Refusal> {
    check_path_chain(facts, expectation, true)
}

pub fn check_directory_path(
    facts: &[PathComponentFact],
    expectation: &PathExpectation,
) -> Result<(), Refusal> {
    check_path_chain(facts, expectation, false)
}

fn check_path_chain(
    facts: &[PathComponentFact],
    expectation: &PathExpectation,
    require_socket_leaf: bool,
) -> Result<(), Refusal> {
    if facts.is_empty() || facts.len() > MAX_UNIX_PATH_FACTS {
        return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: String::new(),
            detail: "invalid ancestor fact chain length".to_string(),
        }));
    }
    let Some(first) = facts.first() else {
        return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: String::new(),
            detail: "missing root component".to_string(),
        }));
    };
    if first.path != "/" || first.is_leaf {
        return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: first.path.clone(),
            detail: "path chain must begin at non-leaf root `/`".to_string(),
        }));
    }

    for (idx, fact) in facts.iter().enumerate() {
        let expect_leaf = require_socket_leaf && idx == facts.len().saturating_sub(1);
        if fact.is_leaf != expect_leaf {
            return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                path: fact.path.clone(),
                detail: "leaf flag allowed only on terminal component".to_string(),
            }));
        }
        if idx > 0
            && let Some(prev) = facts.get(idx.saturating_sub(1))
        {
            verify_contiguous_child(&prev.path, &fact.path)?;
        }
        if fact.node_kind == PathNodeKind::Symlink {
            return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                path: fact.path.clone(),
                detail: "symlink prohibited in endpoint path".to_string(),
            }));
        }
        if fact.dev != fact.post_dev || fact.ino != fact.post_ino {
            return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                path: fact.path.clone(),
                detail: "inode changed across open/check race".to_string(),
            }));
        }
        if expectation.profile == Profile::Protected {
            if fact.owner_uid != 0 {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "Protected profile requires root-owned endpoint hierarchy".to_string(),
                }));
            }
        } else if !expectation.trusted_owner_uids.contains(&fact.owner_uid) {
            return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                path: fact.path.clone(),
                detail: "untrusted component owner uid".to_string(),
            }));
        }

        if fact.is_leaf {
            if fact.node_kind != PathNodeKind::Socket {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "leaf endpoint must be a unix domain socket".to_string(),
                }));
            }
            let world_writable = (fact.posix_mode & 0o002) != 0;
            if world_writable && !expectation.allow_world_writable_socket_leaf {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "socket leaf must not be world-writable".to_string(),
                }));
            }
            let group_writable = (fact.posix_mode & 0o020) != 0;
            if group_writable
                && !expectation.allow_world_writable_socket_leaf
                && !expectation.trusted_group_gids.contains(&fact.gid)
            {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "socket leaf group-writable for untrusted gid".to_string(),
                }));
            }
        } else {
            if fact.node_kind != PathNodeKind::Directory {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "non-leaf component must be directory".to_string(),
                }));
            }
            let world_writable = (fact.posix_mode & 0o002) != 0;
            if world_writable {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "ancestor directory must never be world-writable".to_string(),
                }));
            }
            let group_writable = (fact.posix_mode & 0o020) != 0;
            let trusted_gid = if expectation.profile == Profile::Protected {
                fact.gid == 0
            } else {
                expectation.trusted_group_gids.contains(&fact.gid)
            };
            if group_writable && !trusted_gid {
                return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
                    path: fact.path.clone(),
                    detail: "group-writable ancestor gid not trusted".to_string(),
                }));
            }
        }
    }
    Ok(())
}

fn verify_contiguous_child(parent: &str, child: &str) -> Result<(), Refusal> {
    let prefix = parent.trim_end_matches('/');
    let expected_start = if prefix.is_empty() { "/" } else { prefix };
    let rest = if expected_start == "/" {
        child.strip_prefix('/')
    } else {
        child
            .strip_prefix(expected_start)
            .and_then(|s| s.strip_prefix('/'))
    };
    let Some(segment) = rest else {
        return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: child.to_string(),
            detail: "path component chain is non-contiguous".to_string(),
        }));
    };
    if segment.is_empty() || segment == "." || segment == ".." || segment.contains('/') {
        return Err(Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: child.to_string(),
            detail: "path chain step must be a single clean child segment".to_string(),
        }));
    }
    Ok(())
}
