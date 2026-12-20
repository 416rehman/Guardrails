// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tests for per-host attribution scope declarations in `packs/catalogue/` (FR2: `docs/design/06`).

use grdr_agents::{AgentCatalogue, HostPlatform};
use grdr_session_join::{AttributionScope, EvidenceGrade, HostExclusivity, SharedHostBindingMode};

#[test]
fn embedded_catalogue_attribution_scopes_match_shared_host_policies() {
    let cat = AgentCatalogue::embedded().expect("embedded catalogue loads");

    let claude = cat.resolve("claude-code").expect("claude-code manifest");
    assert_eq!(
        claude.attribution.default_scope,
        AttributionScope::PerAction
    );
    let claude_cli_linux = claude.attribution_policy_for("cli", HostPlatform::Linux);
    assert_eq!(
        claude_cli_linux.host_exclusivity,
        HostExclusivity::SessionExclusive
    );
    assert_eq!(
        claude_cli_linux.attribution_scope,
        AttributionScope::PerAction
    );

    let claude_ide_linux = claude.attribution_policy_for("ide-extension", HostPlatform::Linux);
    assert_eq!(
        claude_ide_linux.host_exclusivity,
        HostExclusivity::SharedHost
    );
    assert_eq!(
        claude_ide_linux.attribution_scope,
        AttributionScope::InstanceLevel
    );
    assert_eq!(
        claude_ide_linux.min_attribution_grade,
        EvidenceGrade::Grade2
    );
    assert_eq!(
        claude_ide_linux.binding_mode,
        SharedHostBindingMode::StrictK5AndDirectChild
    );

    let claude_ide_macos = claude.attribution_policy_for("ide-extension", HostPlatform::Macos);
    assert_eq!(
        claude_ide_macos.attribution_scope,
        AttributionScope::InstanceLevel
    );
    let claude_ide_win = claude.attribution_policy_for("ide-extension", HostPlatform::Windows);
    assert_eq!(
        claude_ide_win.attribution_scope,
        AttributionScope::InstanceLevel
    );

    let copilot = cat
        .resolve("github-copilot")
        .expect("github-copilot manifest");
    for platform in HostPlatform::all() {
        let pol = copilot.attribution_policy_for("ide-extension", platform);
        assert_eq!(pol.host_exclusivity, HostExclusivity::SharedHost);
        assert_eq!(pol.attribution_scope, AttributionScope::InstanceLevel);
        assert_eq!(pol.min_attribution_grade, EvidenceGrade::Grade2);
    }

    for cli_only in ["gemini-cli", "aider", "opencode", "pi"] {
        let m = cat.resolve(cli_only).expect(cli_only);
        assert!(m.attribution.hosts.is_empty());
        let pol = m.attribution_policy_for("cli", HostPlatform::Linux);
        assert_eq!(pol.host_exclusivity, HostExclusivity::SessionExclusive);
        assert_eq!(pol.attribution_scope, AttributionScope::PerAction);
    }

    // Any IDE or shared surface without an explicit passing manifest fails closed to instance-level.
    let aider = cat.resolve("aider").expect("aider manifest");
    let undeclared_ide = aider.attribution_policy_for("ide-extension", HostPlatform::Linux);
    assert_eq!(undeclared_ide.host_exclusivity, HostExclusivity::SharedHost);
    assert_eq!(
        undeclared_ide.attribution_scope,
        AttributionScope::InstanceLevel
    );
    assert_eq!(undeclared_ide.min_attribution_grade, EvidenceGrade::Grade2);

    for (manifest, host) in cat.shared_host_entries() {
        for platform in HostPlatform::all() {
            assert_eq!(
                host.scope_for(platform),
                AttributionScope::InstanceLevel,
                "unqualified host {}[{}] on {}",
                manifest.id,
                host.surface,
                platform.as_str()
            );
        }
    }
}

#[test]
fn catalogue_attribution_rejects_malformed_and_unsafe_yaml() {
    let cases = [
        (
            "invalid default_scope",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-scope
name: BadScope
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  default_scope: guess
"#,
        ),
        (
            "grade out of range",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-grade
name: BadGrade
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  min_attribution_grade: 5
"#,
        ),
        (
            "shared host grade below Grade 2 floor",
            r#"schema: grdr.catalogue/v1alpha1
id: low-grade-shared
name: LowGradeShared
surfaces: [ide-extension]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: ide-extension
      shared_host: vscode
      exclusivity: shared-host
      min_attribution_grade: 1
"#,
        ),
        (
            "unknown OS in scope_by_os",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-os
name: BadOs
surfaces: [ide-extension]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: ide-extension
      shared_host: vscode
      scope_by_os:
        solaris: per-action
"#,
        ),
        (
            "undeclared surface in hosts",
            r#"schema: grdr.catalogue/v1alpha1
id: undeclared-surface
name: UndeclaredSurface
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: ide-extension
      shared_host: vscode
"#,
        ),
        (
            "duplicate shared-host surface entry",
            r#"schema: grdr.catalogue/v1alpha1
id: dup-host
name: DupHost
surfaces: [ide-extension]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: ide-extension
      shared_host: vscode
    - surface: ide-extension
      shared_host: vscode
"#,
        ),
        (
            "invalid binding_mode",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-bind
name: BadBind
surfaces: [ide-extension]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: ide-extension
      shared_host: vscode
      binding_mode: heuristic-only
"#,
        ),
        (
            "invalid exec_tag env var name",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-tag
name: BadTag
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  exec_tags: [lowercase_invalid]
"#,
        ),
    ];

    for (label, yaml) in cases {
        let err = AgentCatalogue::from_agent_yamls([yaml])
            .expect_err(&format!("case `{label}` must be rejected"));
        assert_eq!(err.code, "GRDR-AGENTS-0004", "case `{label}` error code");
    }
}
