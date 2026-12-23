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

    for cli_only in [
        "gemini-cli",
        "aider",
        "opencode",
        "pi",
        "auggie",
        "factory-droid",
    ] {
        let m = cat.resolve(cli_only).expect(cli_only);
        assert!(
            m.attribution
                .hosts
                .iter()
                .all(|h| h.exclusivity == HostExclusivity::SessionExclusive)
        );
        let pol = m.attribution_policy_for("cli", HostPlatform::Linux);
        assert_eq!(pol.host_exclusivity, HostExclusivity::SessionExclusive);
        assert_eq!(pol.attribution_scope, AttributionScope::PerAction);
    }

    // Any surface without an explicit passing or session-exclusive entry fails closed.
    let aider = cat.resolve("aider").expect("aider manifest");
    let undeclared_ide = aider.attribution_policy_for("ide-extension", HostPlatform::Linux);
    assert_eq!(undeclared_ide.host_exclusivity, HostExclusivity::SharedHost);
    assert_eq!(
        undeclared_ide.attribution_scope,
        AttributionScope::InstanceLevel
    );
    assert_eq!(undeclared_ide.min_attribution_grade, EvidenceGrade::Grade2);

    let undeclared_cli = AgentCatalogue::from_agent_yamls([r#"schema: grdr.catalogue/v1alpha1
id: undeclared-cli
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: UndeclaredCli
surfaces: [cli]
routes:
  state_dirs: [.uc]
hook:
  supported: false
"#])
    .expect("undeclared cli manifest parses");
    let uc = undeclared_cli.resolve("undeclared-cli").expect("uc");
    let uc_pol = uc.attribution_policy_for("cli", HostPlatform::Linux);
    assert_eq!(uc_pol.host_exclusivity, HostExclusivity::SharedHost);
    assert_eq!(uc_pol.attribution_scope, AttributionScope::InstanceLevel);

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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
kind: cli
enforcement_routes: [mcp-broker, sensor]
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
        (
            "duplicate exec_tag",
            r#"schema: grdr.catalogue/v1alpha1
id: dup-tag
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: DupTag
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  exec_tags: [CLAUDE_CODE_SESSION_ID, CLAUDE_CODE_SESSION_ID]
"#,
        ),
        (
            "contradictory session-exclusive with instance-level",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-combo
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: BadCombo
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: cli
      shared_host: cli
      exclusivity: session-exclusive
      attribution_scope: instance-level
"#,
        ),
        (
            "host entry when surfaces is empty",
            r#"schema: grdr.catalogue/v1alpha1
id: empty-surfaces
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: EmptySurfaces
surfaces: []
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts:
    - surface: cli
      shared_host: cli
"#,
        ),
        (
            "duplicate OS key in scope_by_os after trim",
            r#"schema: grdr.catalogue/v1alpha1
id: dup-os
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: DupOs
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
        linux: instance-level
        " linux ": per-action
"#,
        ),
        (
            "non-sequence attribution.hosts",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-hosts-type
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: BadHostsType
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts: not-a-list
"#,
        ),
        (
            "non-map attribution.hosts entry",
            r#"schema: grdr.catalogue/v1alpha1
id: bad-host-item
kind: cli
enforcement_routes: [mcp-broker, sensor]
name: BadHostItem
surfaces: [cli]
routes:
  state_dirs: [.bad]
hook:
  supported: false
attribution:
  hosts: [cli]
"#,
        ),
    ];

    for (label, yaml) in cases {
        let err = AgentCatalogue::from_agent_yamls([yaml])
            .expect_err(&format!("case `{label}` must be rejected"));
        assert_eq!(err.code, "GRDR-AGENTS-0004", "case `{label}` error code");
    }
}
