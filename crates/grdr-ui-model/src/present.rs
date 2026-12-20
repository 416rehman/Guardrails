// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Words for rules, action classes and degraded reasons, so no surface prints a raw id or code
//! as if it were a name.

use grdr_messages::present_enum;
use grdr_model::{ActionClass, ApprovalGrade, GrantScope, Verdict};
use grdr_strings::{Locale, MessageKey, sanitize_untrusted_text};
use jiff::{Timestamp, tz::TimeZone};

use crate::{ModeLevel, RulePreset, RuleRowVm, format_clock, say};

/// A reason and the sentence that explains it: `detail` is the sentence with the service's own
/// code quoted after it, for the one secondary line that shows the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DegradedText {
    pub sentence: String,
    pub detail: String,
}

/// The title the service's rule list gives a rule. A rule the list does not name, or names with
/// an empty title, reads "Unnamed rule"; the caller shows the id beside it.
#[must_use]
pub fn rule_title_in(locale: Locale, rules: &[RuleRowVm], rule_id: &str) -> String {
    rules
        .iter()
        .find(|rule| rule.id == rule_id)
        .map(|rule| sanitize_untrusted_text(rule.title.trim()))
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| {
            say(
                locale,
                MessageKey::UiRuleUnnamedWithId,
                &[("id", &sanitize_untrusted_text(rule_id))],
            )
        })
}

/// What a rule matches, or that it matches every action when it names no target.
#[must_use]
pub fn rule_target_label(locale: Locale, parts: &[String]) -> String {
    if parts.is_empty() {
        say(locale, MessageKey::UiRuleAllMatching, &[])
    } else {
        parts.join(", ")
    }
}

/// The one-line note under a rule: why it cannot move, or what mode it holds.
#[must_use]
pub fn rule_effective_note(
    locale: Locale,
    locked: bool,
    protected: bool,
    mode: ModeLevel,
) -> String {
    match (locked, protected) {
        (true, true) => say(locale, MessageKey::UiRuleNoteProtected, &[]),
        (true, false) => say(locale, MessageKey::UiRuleNoteFloor, &[]),
        (false, _) => say(
            locale,
            MessageKey::UiRuleNoteActive,
            &[("mode", &mode_label(locale, mode))],
        ),
    }
}

#[must_use]
pub fn mode_label(locale: Locale, mode: ModeLevel) -> String {
    let key = match mode {
        ModeLevel::Off => MessageKey::ApproveModeOff,
        ModeLevel::Watch => MessageKey::ApproveModeWatch,
        ModeLevel::Ask => MessageKey::ApproveModeAsk,
        ModeLevel::Block => MessageKey::ApproveModeBlock,
    };
    say(locale, key, &[])
}

/// The label `presentation.toml` declares for an assurance level id such as `AL0`, or `None`
/// when the id is not a declared level.
#[must_use]
pub fn assurance_label(locale: Locale, level: &str) -> Option<String> {
    present_enum("AssuranceLevel", level, locale).map(|presented| presented.label)
}

/// The preset the rules' modes amount to, or `None` when the unlocked rules do not all hold the
/// mode of one preset. A preset is never claimed for a mixed set.
#[must_use]
pub fn derive_preset(rules: &[RuleRowVm]) -> Option<RulePreset> {
    let mut modes = rules
        .iter()
        .filter(|rule| !rule.locked)
        .map(|rule| rule.mode);
    let first = modes.next()?;
    if modes.any(|mode| mode != first) {
        return None;
    }
    match first {
        ModeLevel::Block => Some(RulePreset::Stricter),
        ModeLevel::Ask => Some(RulePreset::Recommended),
        ModeLevel::Watch => Some(RulePreset::WatchOnly),
        ModeLevel::Off => None,
    }
}

#[must_use]
pub fn action_class_id(class: ActionClass) -> &'static str {
    match class {
        ActionClass::Exec => "process.exec",
        ActionClass::FileRead => "file.read",
        ActionClass::FileWrite => "file.write",
        ActionClass::FileDelete => "file.delete",
        ActionClass::NetConnect => "net.connect",
        ActionClass::NetRequest => "net.request",
        ActionClass::LlmRequest => "llm.request",
        ActionClass::McpConnect => "mcp.connect",
        ActionClass::McpCall => "mcp.call",
        ActionClass::CredUse => "cred.use",
        ActionClass::AgentSpawn => "agent.spawn",
        ActionClass::ConfigChange => "config.change",
        ActionClass::Elevate => "elevate",
        ActionClass::UiAct => "ui.act",
        ActionClass::DataFlow => "data.flow",
    }
}

#[must_use]
pub fn action_label_key(class: ActionClass) -> MessageKey {
    match class {
        ActionClass::Exec => MessageKey::ApproveActionExec,
        ActionClass::FileRead => MessageKey::ApproveActionFileRead,
        ActionClass::FileWrite => MessageKey::ApproveActionFileWrite,
        ActionClass::FileDelete => MessageKey::ApproveActionFileDelete,
        ActionClass::NetConnect => MessageKey::ApproveActionNetConnect,
        ActionClass::NetRequest => MessageKey::ApproveActionNetRequest,
        ActionClass::LlmRequest => MessageKey::ApproveActionLlmRequest,
        ActionClass::McpConnect => MessageKey::ApproveActionMcpConnect,
        ActionClass::McpCall => MessageKey::ApproveActionMcpCall,
        ActionClass::CredUse => MessageKey::ApproveActionCredUse,
        ActionClass::AgentSpawn => MessageKey::ApproveActionAgentSpawn,
        ActionClass::ConfigChange => MessageKey::ApproveActionConfigChange,
        ActionClass::Elevate => MessageKey::ApproveActionElevate,
        ActionClass::UiAct => MessageKey::ApproveActionUiAct,
        ActionClass::DataFlow => MessageKey::ApproveActionDataFlow,
    }
}

#[must_use]
pub fn action_label(locale: Locale, class: ActionClass) -> String {
    say(locale, action_label_key(class), &[])
}

/// A sentence for a service reason code, with the code kept as a quoted second value. A reason
/// that is already a sentence is shown as it is.
#[must_use]
pub fn degraded_text(locale: Locale, reason: &str) -> DegradedText {
    let clean = sanitize_untrusted_text(reason.trim());
    let already_a_sentence = clean.contains(' ');
    if already_a_sentence {
        return DegradedText {
            sentence: clean.clone(),
            detail: clean,
        };
    }
    let key = if clean.starts_with("sensor-reduced") {
        MessageKey::UiDegradedSensorReduced
    } else if clean.starts_with("audit-persistence-fault") {
        MessageKey::UiDegradedAuditFault
    } else {
        MessageKey::UiDegradedOther
    };
    let sentence = say(locale, key, &[]);
    let detail = say(
        locale,
        MessageKey::UiDegradedWithCode,
        &[("sentence", &sentence), ("code", &clean)],
    );
    DegradedText { sentence, detail }
}

/// The first code of the registered shape `GRDR-<AREA>-<digits>` in `reason`; anything else that
/// starts with `GRDR-` is not a code and is skipped.
fn code_in(reason: &str) -> Option<String> {
    reason.match_indices("GRDR-").find_map(|(start, _)| {
        let tail = reason.get(start.checked_add("GRDR-".len())?..)?;
        let area_len = tail
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit()))
            .unwrap_or(tail.len());
        let area = tail.get(..area_len)?;
        let rest = tail.get(area_len..)?.strip_prefix('-')?;
        let digits_len = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if area.is_empty() || digits_len == 0 {
            return None;
        }
        let end = start
            .checked_add("GRDR-".len())?
            .checked_add(area_len)?
            .checked_add(1)?
            .checked_add(digits_len)?;
        reason.get(start..end).map(str::to_owned)
    })
}

/// The service's own error code quoted for a banner. The rest of an error text, a pipe path for
/// one, is never shown; a reason with no code yields an empty string.
#[must_use]
pub fn offline_detail(locale: Locale, reason: &str) -> String {
    code_in(reason).map_or_else(String::new, |code| {
        say(locale, MessageKey::UiOfflineCode, &[("code", &code)])
    })
}

/// A sentence the app wrote, with the service's code quoted after it when `raw` carries one. The
/// rest of a raw error, which can hold a local path, is never shown.
#[must_use]
pub fn with_code(locale: Locale, sentence: &str, raw: &str) -> String {
    match code_in(raw) {
        Some(code) => say(
            locale,
            MessageKey::UiDegradedWithCode,
            &[("sentence", sentence), ("code", &code)],
        ),
        None => sentence.to_owned(),
    }
}

/// A notice for a change that did not happen, from an error the app did not write itself.
#[must_use]
pub fn failure_text(locale: Locale, raw_error: &str) -> String {
    with_code(
        locale,
        &say(locale, MessageKey::UiNoticeChangeFailed, &[]),
        raw_error,
    )
}

#[must_use]
pub fn grant_scope_label(locale: Locale, scope: GrantScope) -> String {
    let key = match scope {
        GrantScope::Once => MessageKey::UiGrantOnce,
        GrantScope::Session => MessageKey::UiGrantSession,
        GrantScope::OneHour => MessageKey::UiGrantOneHour,
    };
    say(locale, key, &[])
}

fn format_until_timestamp(locale: Locale, ends: Timestamp) -> String {
    let local = TimeZone::system().to_datetime(ends);
    say(
        locale,
        MessageKey::UiGrantExpiresAt,
        &[("time", &format_clock(locale, local.hour(), local.minute()))],
    )
}

#[must_use]
pub fn approval_grade_label(locale: Locale, grade: ApprovalGrade) -> String {
    let key = match grade {
        ApprovalGrade::G0 => MessageKey::ApprovalGradeG1,
        ApprovalGrade::G1 => MessageKey::UiApprovalPresence,
        ApprovalGrade::G2 => MessageKey::ApprovalGradeG2,
        ApprovalGrade::G3 => MessageKey::ApprovalGradeG3,
    };
    say(locale, key, &[])
}

#[must_use]
pub fn approval_expiry_label(locale: Locale, expires_at: Timestamp) -> String {
    format_until_timestamp(locale, expires_at)
}

/// When a grant ends. A one-use grant says nothing here, since its scope already says "Once".
#[must_use]
pub fn grant_expiry_label(
    locale: Locale,
    scope: GrantScope,
    expires_at_unix_s: Option<i64>,
) -> String {
    if scope == GrantScope::Once {
        return String::new();
    }
    let Some(ends) = expires_at_unix_s.and_then(|s| Timestamp::from_second(s).ok()) else {
        return say(locale, MessageKey::UiGrantUntilSessionEnd, &[]);
    };
    format_until_timestamp(locale, ends)
}

/// A stable word for a verdict, for the status code line of an agent notice. The architecture
/// lint reserves `GRDR-DEC-*` tags for files it lists, so none is written here.
#[must_use]
pub fn decision_code(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Modify => "modify",
        Verdict::StepUp => "step_up",
        Verdict::Defer => "defer",
        Verdict::Deny => "deny",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, title: &str, mode: ModeLevel, locked: bool) -> RuleRowVm {
        RuleRowVm {
            id: id.to_owned(),
            pack_id: "acme.team".to_owned(),
            title: title.to_owned(),
            description: String::new(),
            target_pattern: String::new(),
            mode,
            floor_mode: ModeLevel::Off,
            locked,
            effective_note: String::new(),
        }
    }

    #[test]
    fn an_assurance_label_is_the_one_presentation_toml_declares() {
        assert_eq!(
            assurance_label(Locale::EnUs, "AL0").as_deref(),
            Some("AL0 Inventoried")
        );
        assert_eq!(
            assurance_label(Locale::EnUs, "AL1").as_deref(),
            Some("AL1 Observed")
        );
        assert_eq!(
            assurance_label(Locale::EnUs, "AL4").as_deref(),
            Some("AL4 Enforced")
        );
    }

    #[test]
    fn an_approval_grade_is_worded_in_the_chosen_language() {
        assert_eq!(
            approval_grade_label(Locale::Ar, ApprovalGrade::G2),
            "موافقة المسؤول"
        );
        assert_eq!(
            approval_grade_label(Locale::Ar, ApprovalGrade::G3),
            "موافقة ثنائية"
        );
        assert_eq!(
            approval_grade_label(Locale::EnUs, ApprovalGrade::G3),
            "Two approvers"
        );
    }

    #[test]
    fn an_undeclared_assurance_level_has_no_label() {
        assert_eq!(assurance_label(Locale::EnUs, "AL9"), None);
        assert_eq!(assurance_label(Locale::EnUs, ""), None);
    }

    #[test]
    fn a_title_comes_from_the_rule_list_for_any_pack() {
        let rules = [rule(
            "acme.web-posts",
            "Ask before posting to the web",
            ModeLevel::Ask,
            false,
        )];
        assert_eq!(
            rule_title_in(Locale::EnUs, &rules, "acme.web-posts"),
            "Ask before posting to the web"
        );
    }

    #[test]
    fn an_unlisted_or_untitled_rule_reads_unnamed_never_an_essentials_title() {
        let rules = [rule("acme.silent", "  ", ModeLevel::Ask, false)];
        assert_eq!(
            rule_title_in(Locale::EnUs, &rules, "acme.silent"),
            "Unnamed rule \"acme.silent\""
        );
        assert!(
            rule_title_in(Locale::EnUs, &rules, "essentials.agent-control-files")
                .starts_with("Unnamed rule")
        );
    }

    #[test]
    fn a_preset_is_claimed_only_when_every_unlocked_rule_holds_its_mode() {
        let same = [
            rule("a", "A", ModeLevel::Ask, false),
            rule("b", "B", ModeLevel::Ask, false),
            rule("c", "C", ModeLevel::Block, true),
        ];
        assert_eq!(derive_preset(&same), Some(RulePreset::Recommended));
        let mixed = [
            rule("a", "A", ModeLevel::Ask, false),
            rule("b", "B", ModeLevel::Watch, false),
        ];
        assert_eq!(derive_preset(&mixed), None);
        assert_eq!(derive_preset(&[]), None);
    }

    #[test]
    fn a_reason_code_becomes_a_sentence_with_the_code_quoted() {
        let text = degraded_text(
            Locale::EnUs,
            "sensor-reduced:windows-etw:etw_providers_failed",
        );
        assert!(text.sentence.starts_with("Some activity sensors"));
        assert!(
            text.detail
                .contains("\"sensor-reduced:windows-etw:etw_providers_failed\"")
        );
        let plain = degraded_text(Locale::EnUs, "Enforcement is off");
        assert_eq!(plain.sentence, "Enforcement is off");
    }

    #[test]
    fn a_failure_notice_never_shows_a_local_path_and_quotes_the_code() {
        let raw =
            r"sibling binary C:\Users\dev\grdr.exe failed trust check (GRDR-PEER-0007: untrusted)";
        let text = failure_text(Locale::EnUs, raw);
        assert!(!text.contains("Users"));
        assert!(text.contains("\"GRDR-PEER-0007\""));
        assert!(failure_text(Locale::EnUs, "no code here").starts_with("The change was not made."));
    }

    #[test]
    fn only_a_code_of_the_registered_shape_is_quoted() {
        assert_eq!(
            code_in("x GRDR-IPC-0003: unavailable").as_deref(),
            Some("GRDR-IPC-0003")
        );
        assert_eq!(code_in("GRDR-").as_deref(), None);
        assert_eq!(code_in("GRDR-IPC-abc").as_deref(), None);
        assert_eq!(code_in("GRDR--0003").as_deref(), None);
        assert_eq!(code_in("GRDR-ipc-0003").as_deref(), None);
        assert_eq!(
            code_in("GRDR-bad then GRDR-DESK-0002 ok").as_deref(),
            Some("GRDR-DESK-0002")
        );
    }
}
