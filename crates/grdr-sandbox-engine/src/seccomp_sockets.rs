// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The sockets a launched tree may create, read from `packs/lists/seccomp-sockets.yaml`, and the
//! filter fragment that allows exactly those and refuses every other `socket(2)` call.

use std::sync::LazyLock;

use crate::SandboxError;
use crate::linux_seccomp::{
    BPF_ALU_AND_K, BPF_JMP_JEQ_K, BPF_LD_W_ABS, BPF_RET_K, BpfFilterInsn, SECCOMP_RET_ALLOW_VAL,
    SECCOMP_RET_ERRNO_EPERM, arg_word, jump_to,
};

const EMBEDDED_SOCKETS_YAML: &str = include_str!("../../../packs/lists/seccomp-sockets.yaml");
const FORMAT: &str = "grdr.seccomp-sockets.v1";
const SOCK_TYPE_MASK: u32 = 0xf;
const DOMAIN_ARG: u32 = 0;
const TYPE_ARG: u32 = 1;
const PROTOCOL_ARG: u32 = 2;

static EMBEDDED: LazyLock<Result<SocketCatalogue, String>> = LazyLock::new(|| {
    SocketCatalogue::from_yaml(EMBEDDED_SOCKETS_YAML).map_err(|err| err.to_string())
});

/// One kind of socket the tree may create. `None` matches every type, or every protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRule {
    pub domain: u32,
    pub kind: Option<u32>,
    pub protocols: Option<Vec<u32>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketCatalogue {
    rules: Vec<SocketRule>,
}

#[derive(Default)]
struct RuleDraft {
    domain: Option<u32>,
    kind: Option<u32>,
    protocols: Option<Vec<u32>>,
}

fn invalid(detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::InvalidPolicy(format!("seccomp socket list: {detail}"))
}

fn domain_number(name: &str) -> Result<u32, SandboxError> {
    match name {
        "unix" => Ok(1),
        "inet" => Ok(2),
        "inet6" => Ok(10),
        "netlink" => Ok(16),
        other => Err(invalid(format!("unknown domain `{other}`"))),
    }
}

fn type_number(name: &str) -> Result<u32, SandboxError> {
    match name {
        "stream" => Ok(1),
        "seqpacket" => Ok(5),
        other => Err(invalid(format!("unknown type `{other}`"))),
    }
}

fn parse_protocols(value: &str) -> Result<Vec<u32>, SandboxError> {
    let inner = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| invalid(format!("protocols must be a list, got `{value}`")))?;
    inner
        .split(',')
        .map(|item| item.trim().parse().map_err(invalid))
        .collect()
}

impl RuleDraft {
    fn set(&mut self, key: &str, value: &str) -> Result<(), SandboxError> {
        match key {
            "domain" => self.domain = Some(domain_number(value)?),
            "type" => self.kind = Some(type_number(value)?),
            "protocols" => self.protocols = Some(parse_protocols(value)?),
            other => return Err(invalid(format!("unknown field `{other}`"))),
        }
        Ok(())
    }

    fn finish(self) -> Result<SocketRule, SandboxError> {
        let domain = self
            .domain
            .ok_or_else(|| invalid("entry without a domain"))?;
        if self.protocols.is_some() && self.kind.is_none() {
            return Err(invalid("protocols need a type"));
        }
        Ok(SocketRule {
            domain,
            kind: self.kind,
            protocols: self.protocols,
        })
    }
}

impl SocketCatalogue {
    pub fn embedded() -> Result<&'static Self, SandboxError> {
        EMBEDDED.as_ref().map_err(invalid)
    }

    pub fn from_yaml(yaml: &str) -> Result<Self, SandboxError> {
        let mut rules = Vec::new();
        let mut draft: Option<RuleDraft> = None;
        let mut format_seen = false;
        for raw in yaml.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line == "sockets:" {
                continue;
            }
            let field = match line.strip_prefix("- ") {
                Some(rest) => {
                    if let Some(done) = draft.replace(RuleDraft::default()) {
                        rules.push(done.finish()?);
                    }
                    rest
                }
                None => line,
            };
            let (key, value) = field
                .split_once(':')
                .map(|(key, value)| (key.trim(), value.trim()))
                .ok_or_else(|| invalid(format!("not a key: `{line}`")))?;
            match draft.as_mut() {
                Some(entry) => entry.set(key, value)?,
                None if key == "format" => {
                    if value != FORMAT {
                        return Err(invalid(format!("unsupported format `{value}`")));
                    }
                    format_seen = true;
                }
                None => {}
            }
        }
        if let Some(done) = draft.take() {
            rules.push(done.finish()?);
        }
        if !format_seen || rules.is_empty() {
            return Err(invalid("missing format line or no entries"));
        }
        Ok(Self { rules })
    }

    /// A filter fragment that allows `socket(2)` calls matching a rule and returns `EPERM` for
    /// every other. It ends in a return on every path and jumps only inside itself, so it can sit
    /// anywhere in a program.
    pub fn assemble(&self) -> Result<Vec<BpfFilterInsn>, SandboxError> {
        let mut domains: Vec<u32> = Vec::new();
        for rule in &self.rules {
            if !domains.contains(&rule.domain) {
                domains.push(rule.domain);
            }
        }
        let sections: Vec<Section> = domains
            .iter()
            .map(|domain| Section::of(self.rules.iter().filter(|rule| rule.domain == *domain)))
            .collect();
        let header_len = domains.len().saturating_add(2);
        let mut insns = Vec::new();
        insns.push(load(arg_word(DOMAIN_ARG)));
        let mut start = header_len;
        for (domain, section) in domains.iter().zip(&sections) {
            insns.push(jeq(*domain, jump_to(insns.len(), start)?, 0));
            start = start.saturating_add(section.len());
        }
        insns.push(ret(SECCOMP_RET_ERRNO_EPERM));
        for section in &sections {
            section.emit(&mut insns)?;
        }
        Ok(insns)
    }
}

/// The part of the fragment for one domain.
enum Section {
    AnyType,
    Typed(Vec<TypedRule>),
}

struct TypedRule {
    kind: u32,
    protocols: Option<Vec<u32>>,
}

impl Section {
    fn of<'a>(rules: impl Iterator<Item = &'a SocketRule>) -> Self {
        let mut typed = Vec::new();
        for rule in rules {
            match rule.kind {
                None => return Self::AnyType,
                Some(kind) => typed.push(TypedRule {
                    kind,
                    protocols: rule.protocols.clone(),
                }),
            }
        }
        Self::Typed(typed)
    }

    fn len(&self) -> usize {
        match self {
            Self::AnyType => 1,
            Self::Typed(rules) => {
                let protocol_blocks: usize = rules
                    .iter()
                    .filter_map(|rule| rule.protocols.as_ref())
                    .map(|protocols| protocols.len().saturating_add(2))
                    .sum();
                // the type load and mask, one compare per rule, the refusal, the blocks, the allow
                rules
                    .len()
                    .saturating_add(4)
                    .saturating_add(protocol_blocks)
            }
        }
    }

    fn emit(&self, insns: &mut Vec<BpfFilterInsn>) -> Result<(), SandboxError> {
        let rules = match self {
            Self::AnyType => {
                insns.push(ret(SECCOMP_RET_ALLOW_VAL));
                return Ok(());
            }
            Self::Typed(rules) => rules,
        };
        let section_start = insns.len();
        let allow_at = section_start.saturating_add(self.len()).saturating_sub(1);
        insns.push(load(arg_word(TYPE_ARG)));
        insns.push(BpfFilterInsn {
            code: BPF_ALU_AND_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        });
        let compares_end = insns.len().saturating_add(rules.len());
        let mut block_at = compares_end.saturating_add(1);
        for rule in rules {
            let target = match &rule.protocols {
                Some(protocols) => {
                    let here = block_at;
                    block_at = block_at.saturating_add(protocols.len().saturating_add(2));
                    here
                }
                None => allow_at,
            };
            insns.push(jeq(rule.kind, jump_to(insns.len(), target)?, 0));
        }
        insns.push(ret(SECCOMP_RET_ERRNO_EPERM));
        for protocols in rules.iter().filter_map(|rule| rule.protocols.as_ref()) {
            insns.push(load(arg_word(PROTOCOL_ARG)));
            for protocol in protocols {
                insns.push(jeq(*protocol, jump_to(insns.len(), allow_at)?, 0));
            }
            insns.push(ret(SECCOMP_RET_ERRNO_EPERM));
        }
        insns.push(ret(SECCOMP_RET_ALLOW_VAL));
        Ok(())
    }
}

fn load(offset: u32) -> BpfFilterInsn {
    BpfFilterInsn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

fn jeq(k: u32, jt: u8, jf: u8) -> BpfFilterInsn {
    BpfFilterInsn {
        code: BPF_JMP_JEQ_K,
        jt,
        jf,
        k,
    }
}

fn ret(value: u32) -> BpfFilterInsn {
    BpfFilterInsn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_list_allows_stream_and_seqpacket_unix_tcp_and_netlink_only() {
        let catalogue = SocketCatalogue::embedded().expect("shipped list");
        let covers = |domain, kind: Option<u32>| {
            catalogue
                .rules
                .iter()
                .any(|rule| rule.domain == domain && rule.kind == kind)
        };
        assert!(covers(1, Some(1)) && covers(1, Some(5)));
        assert!(covers(2, Some(1)) && covers(10, Some(1)));
        assert!(covers(16, None));
        assert!(!catalogue.rules.iter().any(|rule| rule.kind == Some(2)));
    }

    #[test]
    fn a_malformed_list_is_refused() {
        for yaml in [
            "format: grdr.seccomp-sockets.v1\nsockets:\n  - domain: bluetooth\n",
            "format: grdr.seccomp-sockets.v1\nsockets:\n  - domain: unix\n    protocols: [0]\n",
            "format: grdr.seccomp-sockets.v1\nsockets:\n  - domain: inet\n    type: stream\n    protocols: 0\n",
            "format: other\nsockets:\n  - domain: unix\n",
            "format: grdr.seccomp-sockets.v1\nsockets:\n",
        ] {
            assert!(SocketCatalogue::from_yaml(yaml).is_err(), "{yaml}");
        }
    }
}
