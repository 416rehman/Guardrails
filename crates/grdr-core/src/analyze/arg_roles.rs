// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Argument-role catalog: which operands and flags of a program write, send or delete (`P14`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_model::ActionClass;
use grdr_model::yaml::{YamlValue, parse_yaml};
use regex::{Regex, RegexBuilder};

use crate::analyze::pack_io::pack_list_max_bytes;
use crate::analyze::search_profiles::{
    CwdRules, SearchProfile, parse_credential_env_vars, parse_cwd_rules,
    parse_non_reading_programs, parse_search_profiles,
};

pub(crate) const EMBEDDED_ARGUMENT_ROLES_YAML: &str =
    include_str!("../../../../packs/lists/argument-roles.yaml");

const ARGUMENT_ROLES_FORMAT: &str = "grdr.argument-roles.v1";
const MAX_PROGRAMS: usize = 1_024;
const MAX_ROLES_PER_PROGRAM: usize = 64;
const MAX_CODE_PATTERNS: usize = 256;
pub(crate) const CODE_REGEX_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FlagSpelling {
    Short(char),
    Long(String),
    Word(String),
    Switch(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlagGroup(pub(crate) Vec<FlagSpelling>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperandSelector {
    None,
    First,
    Last,
    BeforeLast,
    All,
    AfterFirst,
    Urls,
    Hosts,
}

#[derive(Debug, Clone)]
pub(crate) struct Role {
    pub(crate) effect: ActionClass,
    pub(crate) recursive: bool,
    pub(crate) subcommand: Option<String>,
    pub(crate) verbs: Vec<String>,
    pub(crate) requires: Vec<FlagGroup>,
    pub(crate) requires_none: Vec<FlagGroup>,
    pub(crate) operands: OperandSelector,
    pub(crate) value_flags: Vec<FlagSpelling>,
    pub(crate) keyed: Vec<String>,
    pub(crate) fixed_targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct InlineCode {
    pub(crate) flags: Vec<FlagSpelling>,
    pub(crate) language: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Program {
    names: Vec<String>,
    pub(crate) takes_value: Vec<FlagSpelling>,
    pub(crate) bundle_value_flags: Vec<char>,
    pub(crate) roles: Vec<Role>,
    pub(crate) inline_code: Option<InlineCode>,
}

#[derive(Debug, Clone)]
pub(crate) struct CodePattern {
    pub(crate) effect: ActionClass,
    pub(crate) recursive: bool,
    pub(crate) fallback: bool,
    pub(crate) regex: Regex,
}

#[derive(Debug, Clone)]
pub(crate) struct ToolCallRoles {
    pub(crate) path_arguments: Vec<String>,
    pub(crate) path_formats: Vec<String>,
    pub(crate) verbs: Vec<(ActionClass, Vec<String>)>,
}

#[derive(Debug, Clone)]
pub struct ArgumentRoleCatalog {
    pub(crate) executable_suffixes: Vec<String>,
    pub(crate) redirect_operators: Vec<String>,
    switches: BTreeSet<String>,
    programs: Vec<Program>,
    pub(crate) code_languages: BTreeMap<String, Vec<CodePattern>>,
    pub(crate) tool_calls: ToolCallRoles,
    non_reading_programs: BTreeSet<String>,
    credential_env_vars: BTreeMap<String, String>,
    pub(crate) cwd_rules: CwdRules,
    search_profiles: Vec<SearchProfile>,
}

impl FlagSpelling {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        if let Some(name) = raw.strip_prefix("--") {
            return non_empty(name, raw).map(|n| Self::Long(n.to_owned()));
        }
        if let Some(name) = raw.strip_prefix('-') {
            let mut chars = name.chars();
            return match (chars.next(), chars.next()) {
                (Some(letter), None) => Ok(Self::Short(letter)),
                (Some(_), Some(_)) => Ok(Self::Word(name.to_ascii_lowercase())),
                _ => Err(format!("invalid flag spelling `{raw}`")),
            };
        }
        if let Some(name) = raw.strip_prefix('/') {
            return non_empty(name, raw).map(|n| Self::Switch(n.to_ascii_lowercase()));
        }
        Err(format!("flag spelling `{raw}` must start with `-` or `/`"))
    }

    pub(crate) fn matches(&self, arg: &str) -> bool {
        match self {
            Self::Short(letter) => arg
                .strip_prefix('-')
                .filter(|rest| !rest.starts_with('-'))
                .is_some_and(|rest| {
                    rest.chars()
                        .take_while(char::is_ascii_alphabetic)
                        .any(|c| c == *letter)
                }),
            Self::Long(name) => arg
                .strip_prefix("--")
                .is_some_and(|rest| rest.split('=').next() == Some(name.as_str())),
            Self::Word(name) => arg
                .strip_prefix('-')
                .filter(|rest| !rest.starts_with('-') && !rest.is_empty())
                .is_some_and(|rest| {
                    let abbreviation = rest.split(':').next().unwrap_or(rest).to_ascii_lowercase();
                    name.starts_with(abbreviation.as_str())
                }),
            Self::Switch(name) => {
                arg.starts_with('/')
                    && arg
                        .split('/')
                        .skip(1)
                        .any(|seg| seg.eq_ignore_ascii_case(name))
            }
        }
    }

    pub(crate) fn matches_exact(&self, arg: &str) -> bool {
        match self {
            Self::Short(letter) => arg
                .strip_prefix('-')
                .is_some_and(|rest| rest.len() == 1 && rest.starts_with(*letter)),
            Self::Long(name) => arg
                .strip_prefix("--")
                .is_some_and(|rest| rest.split('=').next() == Some(name.as_str())),
            Self::Word(name) => arg
                .strip_prefix('-')
                .filter(|rest| !rest.starts_with('-'))
                .is_some_and(|rest| {
                    rest.split(':')
                        .next()
                        .is_some_and(|tok| tok.eq_ignore_ascii_case(name))
                }),
            Self::Switch(name) => arg
                .strip_prefix('/')
                .is_some_and(|rest| rest.eq_ignore_ascii_case(name)),
        }
    }
}

impl FlagGroup {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        raw.split('|')
            .map(|alt| FlagSpelling::parse(alt.trim()))
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub(crate) fn present_in(&self, args: &[String]) -> bool {
        args.iter()
            .any(|arg| self.0.iter().any(|spelling| spelling.matches(arg)))
    }
}

impl OperandSelector {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "none" => Ok(Self::None),
            "first" => Ok(Self::First),
            "last" => Ok(Self::Last),
            "before_last" => Ok(Self::BeforeLast),
            "all" => Ok(Self::All),
            "after_first" => Ok(Self::AfterFirst),
            "urls" => Ok(Self::Urls),
            "hosts" => Ok(Self::Hosts),
            other => Err(format!("unknown operand selector `{other}`")),
        }
    }
}

impl Program {
    fn switch_names(&self) -> impl Iterator<Item = String> + '_ {
        let groups = self.roles.iter().flat_map(|role| {
            role.requires
                .iter()
                .flat_map(|group| group.0.iter())
                .chain(role.value_flags.iter())
        });
        groups
            .chain(self.takes_value.iter())
            .filter_map(|spelling| match spelling {
                FlagSpelling::Switch(name) => Some(name.clone()),
                _ => None,
            })
    }

    fn matches_name(&self, name: &str) -> bool {
        pattern_matches_name(&self.names, name)
    }
}

pub(crate) fn pattern_matches_name(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .map_or(pattern == name, |prefix| name.starts_with(prefix))
    })
}

impl ToolCallRoles {
    pub(crate) fn is_path_argument(&self, name: &str) -> bool {
        self.path_arguments
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
    }

    pub(crate) fn is_path_format(&self, format: &str) -> bool {
        self.path_formats
            .iter()
            .any(|known| known.eq_ignore_ascii_case(format))
    }
}

impl ArgumentRoleCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        let max_bytes = usize::try_from(pack_list_max_bytes()?).unwrap_or(usize::MAX);
        if yaml_src.len() > max_bytes {
            return Err("argument roles YAML exceeds byte limit".into());
        }
        let doc = parse_yaml(yaml_src).map_err(|e| format!("invalid argument roles YAML: {e}"))?;
        if doc.get("format").and_then(YamlValue::as_str) != Some(ARGUMENT_ROLES_FORMAT) {
            return Err("argument roles YAML has an unexpected `format` header".into());
        }
        let program_items = seq_of(&doc, "programs")?;
        if program_items.len() > MAX_PROGRAMS {
            return Err("argument roles `programs` exceeds bound".into());
        }
        let programs: Vec<Program> = program_items
            .iter()
            .map(parse_program)
            .collect::<Result<_, _>>()?;
        let search_profiles = parse_search_profiles(&doc)?;
        let mut switches: BTreeSet<String> = strings_of(&doc, "switches")?
            .iter()
            .map(|s| s.trim_start_matches('/').to_ascii_lowercase())
            .collect();
        switches.extend(programs.iter().flat_map(Program::switch_names));
        switches.extend(search_profiles.iter().flat_map(SearchProfile::switch_names));
        Ok(Self {
            executable_suffixes: strings_of(&doc, "executable_suffixes")?,
            redirect_operators: strings_of(&doc, "redirect_operators")?,
            switches,
            programs,
            code_languages: parse_code_languages(&doc)?,
            tool_calls: parse_tool_calls(&doc)?,
            non_reading_programs: parse_non_reading_programs(&doc)?,
            credential_env_vars: parse_credential_env_vars(&doc)?,
            cwd_rules: parse_cwd_rules(&doc)?,
            search_profiles,
        })
    }

    /// True when `arg` is made only of declared cmd.exe switches, such as `/s` or `/s/q`.
    pub(crate) fn is_switch(&self, arg: &str) -> bool {
        arg.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|seg| self.switches.contains(&seg.to_ascii_lowercase()))
        })
    }

    /// Every program name or name prefix the catalog declares.
    pub fn program_names(&self) -> impl Iterator<Item = &str> {
        self.programs
            .iter()
            .flat_map(|program| program.names.iter().map(String::as_str))
    }

    /// Every effect the catalog can produce, with whether it deletes a whole tree.
    #[must_use]
    pub fn effect_kinds(&self) -> BTreeSet<(&'static str, bool)> {
        let roles = self
            .programs
            .iter()
            .flat_map(|program| program.roles.iter())
            .map(|role| (role.effect, role.recursive));
        let patterns = self
            .code_languages
            .values()
            .flatten()
            .map(|pattern| (pattern.effect, pattern.recursive));
        let tools = self
            .tool_calls
            .verbs
            .iter()
            .map(|(class, _)| (*class, false));
        roles
            .chain(patterns)
            .chain(tools)
            .map(|(class, recursive)| (class.as_str(), recursive))
            .collect()
    }

    pub(crate) fn canonical_program_name(&self, raw: &str) -> String {
        let base = raw
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(raw)
            .to_ascii_lowercase();
        let stripped = self
            .executable_suffixes
            .iter()
            .find_map(|suffix| base.strip_suffix(suffix.as_str()))
            .map(str::to_owned);
        stripped.unwrap_or(base)
    }

    pub(crate) fn is_network_program(&self, raw: &str) -> bool {
        let name = self.canonical_program_name(raw);
        self.programs_named(&name).any(|program| {
            program.roles.iter().any(|role| {
                role.effect == ActionClass::DataFlow && role.operands == OperandSelector::Hosts
            })
        })
    }

    pub(crate) fn programs_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Program> {
        self.programs
            .iter()
            .filter(move |program| program.matches_name(name))
    }

    pub(crate) fn search_profiles_named<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a SearchProfile> {
        self.search_profiles
            .iter()
            .filter(move |profile| profile.matches_name(name))
    }

    pub(crate) fn is_non_reading_program(&self, name: &str) -> bool {
        self.non_reading_programs
            .contains(&name.to_ascii_lowercase())
    }

    pub(crate) fn credential_env_default(&self, var_name: &str) -> Option<&str> {
        self.credential_env_vars.get(var_name).map(String::as_str)
    }
}

pub fn default_argument_role_catalog() -> Result<&'static ArgumentRoleCatalog, &'static str> {
    static CACHE: OnceLock<Result<ArgumentRoleCatalog, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| ArgumentRoleCatalog::from_yaml(EMBEDDED_ARGUMENT_ROLES_YAML))
        .as_ref()
        .map_err(|_| "embedded argument roles YAML catalog failed to load")
}

fn non_empty<'a>(name: &'a str, raw: &str) -> Result<&'a str, String> {
    if name.is_empty() {
        Err(format!("invalid flag spelling `{raw}`"))
    } else {
        Ok(name)
    }
}

fn seq_of<'a>(node: &'a YamlValue, key: &str) -> Result<&'a [YamlValue], String> {
    node.get(key)
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| format!("argument roles YAML needs a `{key}` sequence"))
}

fn strings_of(node: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    node.get(key).map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .try_to_string_list()
                .map_err(|e| format!("`{key}`: {e}"))
        },
    )
}

fn flags_of(node: &YamlValue, key: &str) -> Result<Vec<FlagSpelling>, String> {
    strings_of(node, key)?
        .iter()
        .map(|raw| FlagSpelling::parse(raw))
        .collect()
}

fn action_class_of(raw: &str) -> Result<ActionClass, String> {
    match raw {
        "file-write" => Ok(ActionClass::FileWrite),
        "file-delete" => Ok(ActionClass::FileDelete),
        "file-read" => Ok(ActionClass::FileRead),
        "net-connect" => Ok(ActionClass::NetConnect),
        "data-flow" => Ok(ActionClass::DataFlow),
        other => Err(format!("unknown effect `{other}`")),
    }
}

fn effect_of(node: &YamlValue) -> Result<ActionClass, String> {
    node.get("effect")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| "argument roles entry needs an `effect`".to_owned())
        .and_then(action_class_of)
}

fn parse_program(node: &YamlValue) -> Result<Program, String> {
    let names: Vec<String> = strings_of(node, "names")?
        .into_iter()
        .map(|n| n.to_ascii_lowercase())
        .collect();
    if names.is_empty() {
        return Err("argument roles program needs `names`".into());
    }
    let roles = match node.get("roles") {
        None => Vec::new(),
        Some(items) => {
            let seq = items
                .as_seq()
                .ok_or_else(|| "`roles` must be a sequence".to_owned())?;
            if seq.len() > MAX_ROLES_PER_PROGRAM {
                return Err("argument roles program exceeds role bound".into());
            }
            seq.iter().map(parse_role).collect::<Result<_, _>>()?
        }
    };
    let inline_code = node
        .get("inline_code")
        .map(|inline| {
            Ok::<_, String>(InlineCode {
                flags: flags_of(inline, "flags")?,
                language: inline
                    .get("language")
                    .and_then(YamlValue::as_str)
                    .ok_or_else(|| "`inline_code` needs a `language`".to_owned())?
                    .to_owned(),
            })
        })
        .transpose()?;
    let bundle_value_flags: Vec<char> = strings_of(node, "bundle_value_flags")?
        .into_iter()
        .filter_map(|s| s.chars().next())
        .collect();
    Ok(Program {
        names,
        takes_value: flags_of(node, "takes_value")?,
        bundle_value_flags,
        roles,
        inline_code,
    })
}

fn parse_role(node: &YamlValue) -> Result<Role, String> {
    let operands = node
        .get("operands")
        .and_then(YamlValue::as_str)
        .map_or(Ok(OperandSelector::None), OperandSelector::parse)?;
    Ok(Role {
        effect: effect_of(node)?,
        recursive: node
            .get("recursive")
            .and_then(YamlValue::as_bool)
            .unwrap_or(false),
        subcommand: node
            .get("subcommand")
            .and_then(YamlValue::as_str)
            .map(str::to_owned),
        verbs: strings_of(node, "verbs")?,
        requires: strings_of(node, "requires")?
            .iter()
            .map(|raw| FlagGroup::parse(raw))
            .collect::<Result<_, _>>()?,
        requires_none: strings_of(node, "requires_none")?
            .iter()
            .map(|raw| FlagGroup::parse(raw))
            .collect::<Result<_, _>>()?,
        operands,
        value_flags: flags_of(node, "value_flags")?,
        keyed: strings_of(node, "keyed")?,
        fixed_targets: strings_of(node, "fixed_targets")?,
    })
}

fn parse_code_languages(doc: &YamlValue) -> Result<BTreeMap<String, Vec<CodePattern>>, String> {
    let Some(languages) = doc.get("code_languages").and_then(YamlValue::as_map) else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    let mut total = 0usize;
    for (language, patterns) in languages {
        let items = patterns
            .as_seq()
            .ok_or_else(|| format!("code language `{language}` must be a sequence"))?;
        total = total.saturating_add(items.len());
        if total > MAX_CODE_PATTERNS {
            return Err("argument roles code patterns exceed bound".into());
        }
        let compiled = items
            .iter()
            .map(parse_code_pattern)
            .collect::<Result<Vec<_>, _>>()?;
        out.insert(language.clone(), compiled);
    }
    Ok(out)
}

fn parse_code_pattern(node: &YamlValue) -> Result<CodePattern, String> {
    let pattern = node
        .get("regex")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| "code pattern needs a `regex`".to_owned())?;
    let regex = RegexBuilder::new(pattern)
        .size_limit(CODE_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid code pattern regex: {e}"))?;
    let fallback = node
        .get("fallback")
        .and_then(YamlValue::as_bool)
        .unwrap_or(false);
    if !fallback && regex.captures_len() < 2 {
        return Err("a code pattern with a target needs a capture group".into());
    }
    Ok(CodePattern {
        effect: effect_of(node)?,
        recursive: node
            .get("recursive")
            .and_then(YamlValue::as_bool)
            .unwrap_or(false),
        fallback,
        regex,
    })
}

fn parse_tool_calls(doc: &YamlValue) -> Result<ToolCallRoles, String> {
    let Some(node) = doc.get("tool_calls") else {
        return Ok(ToolCallRoles {
            path_arguments: Vec::new(),
            path_formats: Vec::new(),
            verbs: Vec::new(),
        });
    };
    let verbs = seq_of(node, "verbs")?
        .iter()
        .map(|entry| Ok((effect_of(entry)?, strings_of(entry, "words")?)))
        .collect::<Result<_, String>>()?;
    Ok(ToolCallRoles {
        path_arguments: strings_of(node, "path_arguments")?,
        path_formats: strings_of(node, "path_formats")?,
        verbs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_loads_and_rejects_bad_input() {
        let cat = default_argument_role_catalog().expect("embedded catalog");
        assert!(cat.programs_named("cp").next().is_some());
        assert!(cat.programs_named("python3.12").next().is_some());
        assert!(cat.programs_named("no-such-program").next().is_none());
        for bad in [
            "format: wrong.v1\nprograms: []\n",
            "format: grdr.argument-roles.v1\nprograms:\n  - names: [\"x\"]\n    roles:\n      - effect: teleport\n",
            "format: grdr.argument-roles.v1\nprograms:\n  - names: [\"x\"]\n    roles:\n      - effect: file-write\n        requires: [\"r\"]\n",
            "format: grdr.argument-roles.v1\nprograms:\n  - names: [\"x\"]\n    roles:\n      - effect: file-write\n        operands: middle\n",
        ] {
            assert!(ArgumentRoleCatalog::from_yaml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn flag_spellings_match_clusters_abbreviations_and_switches() {
        let short = FlagSpelling::Short('r');
        assert!(short.matches("-rf") && short.matches("-fr") && !short.matches("--recursive"));
        let word = FlagSpelling::parse("-Recurse").expect("word");
        assert!(word.matches("-recurse") && word.matches("-Rec") && !word.matches("-Force"));
        let switch = FlagSpelling::parse("/s").expect("switch");
        assert!(switch.matches("/S") && switch.matches("/q/s") && !switch.matches("/tmp"));
        let long = FlagSpelling::parse("--force").expect("long");
        assert!(long.matches("--force") && long.matches("--force=1") && !long.matches("-f"));
    }
}
