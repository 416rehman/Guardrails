// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use crate::inventory_privacy::default_inventory_privacy;
use crate::location::{Location, LocationRoots, LocationRules};

const CANARY: &str = "canary-account";
const KEY: &[u8] = b"location-test-key-0123456789abcd";

fn rules() -> &'static LocationRules {
    default_inventory_privacy()
        .expect("shipped list")
        .locations()
}

fn windows_roots() -> LocationRoots<'static> {
    LocationRoots::new(rules())
        .with_home(Path::new(r"C:\Users\canary-account"))
        .with_workspace(Path::new(r"C:\Users\canary-account\src\payroll-repo"), KEY)
}

#[test]
fn a_windows_home_path_becomes_a_home_location_without_the_account_name() {
    let wire = windows_roots().wire(Path::new(
        r"C:\Users\canary-account\.claude\skills\deploy\SKILL.md",
    ));
    assert_eq!(wire, "$HOME/.claude/skills/deploy/SKILL.md");
    assert!(!wire.contains(CANARY));
}

#[test]
fn the_drive_letter_of_a_windows_root_matches_without_case() {
    let wire = windows_roots().wire(Path::new(r"c:\users\CANARY-ACCOUNT\.codex\config.toml"));
    assert_eq!(wire, "$HOME/.codex/config.toml");
}

#[test]
fn a_posix_home_path_becomes_a_home_location() {
    let roots = LocationRoots::new(rules()).with_home(Path::new("/home/canary-account"));
    let wire = roots.wire(Path::new("/home/canary-account/.cursor/rules/a.mdc"));
    assert_eq!(wire, "$HOME/.cursor/rules/a.mdc");
}

#[test]
fn a_folder_that_only_shares_a_name_prefix_with_the_home_is_not_under_it() {
    let roots = LocationRoots::new(rules()).with_home(Path::new("/home/canary-account"));
    assert_eq!(roots.wire(Path::new("/home/canary-account2/.claude/x")), "");
}

#[test]
fn a_workspace_path_carries_a_digest_and_never_the_folder_name() {
    let wire = windows_roots().wire(Path::new(
        r"C:\Users\canary-account\src\payroll-repo\.claude\commands\ship.md",
    ));
    let rest = wire.strip_prefix("$WORKSPACE/").expect("workspace token");
    let (digest, relative) = rest.split_once('/').expect("digest then path");
    assert_eq!(digest.len(), 16);
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(relative, ".claude/commands/ship.md");
    assert!(!wire.contains("payroll") && !wire.contains(CANARY));
}

#[test]
fn the_workspace_digest_follows_the_key_and_the_folder() {
    let path = Path::new(r"C:\Users\canary-account\src\payroll-repo\AGENTS.md");
    let other_key = LocationRoots::new(rules()).with_workspace(
        Path::new(r"C:\Users\canary-account\src\payroll-repo"),
        b"another-key-another-key-another-k",
    );
    let other_folder = LocationRoots::new(rules())
        .with_workspace(Path::new(r"C:\Users\canary-account\src\billing-repo"), KEY);
    let base = windows_roots().wire(path);
    assert_eq!(base, windows_roots().wire(path));
    assert_ne!(base, other_key.wire(path));
    assert_ne!(
        base,
        other_folder.wire(Path::new(
            r"C:\Users\canary-account\src\billing-repo\AGENTS.md"
        ))
    );
}

#[test]
fn a_program_folder_is_a_system_location_with_no_drive_letter() {
    let wire = windows_roots().wire(Path::new(r"C:\Program Files\Cursor\Cursor.exe"));
    assert_eq!(wire, "$SYSTEM/Program Files/Cursor/Cursor.exe");
    assert_eq!(
        windows_roots().wire(Path::new("/usr/local/bin/claude")),
        "$SYSTEM/usr/local/bin/claude"
    );
}

#[test]
fn a_managed_folder_is_its_own_root() {
    let roots = LocationRoots::new(rules()).with_managed(Path::new("/etc/claude-code"));
    assert_eq!(
        roots.wire(Path::new("/etc/claude-code/managed-settings.json")),
        "$MANAGED/managed-settings.json"
    );
}

#[test]
fn a_path_under_no_known_root_has_no_location() {
    let roots = windows_roots();
    for path in [
        r"D:\Users\bob\.claude\skills\x",
        r"C:\Users\bob\.claude\skills\x",
        "/Volumes/bob-ssd/work",
        r"\\fileserver\share\bob\x",
        "relative/path",
    ] {
        assert_eq!(roots.wire(Path::new(path)), "", "{path}");
    }
}

#[test]
fn a_path_that_climbs_has_no_location() {
    let roots = LocationRoots::new(rules()).with_home(Path::new("/home/canary-account"));
    assert_eq!(
        roots.wire(Path::new("/home/canary-account/../bob/.ssh")),
        ""
    );
}

#[test]
fn parse_accepts_what_render_writes() {
    let rules = rules();
    for wire in [
        "$HOME/.claude/skills/x",
        "$HOME",
        "$WORKSPACE/0123456789abcdef/.claude/commands",
        "$WORKSPACE/0123456789abcdef",
        "$MANAGED/managed-mcp.json",
        "$SYSTEM/Program Files (x86)/Tool/tool.exe",
    ] {
        let location = rules.parse(wire).expect(wire);
        assert_eq!(rules.render(&location), wire);
    }
    assert_eq!(
        rules.parse("$HOME/.claude"),
        Some(Location::UserHome {
            relative: ".claude".into()
        })
    );
}

#[test]
fn parse_refuses_anything_that_is_not_a_location() {
    let rules = rules();
    for text in [
        "C:/Users/canary-account/.claude",
        "/home/canary-account/.claude",
        "~/.claude",
        "$HOMEWORK/x",
        "$HOME/../x",
        "$HOME/./x",
        "$HOME//x",
        "$HOME/x/",
        "$HOME/a\\b",
        "$HOME/C:/Users/bob",
        "$HOME/line\nbreak",
        "$WORKSPACE/short/x",
        "$WORKSPACE/0123456789ABCDEF/x",
        "$WORKSPACE/payroll-repo/x",
        "$SYSTEM/Users/canary-account",
        "$SYSTEM",
        "",
    ] {
        assert_eq!(rules.parse(text), None, "{text:?}");
    }
}

#[test]
fn parse_refuses_a_path_longer_than_the_bound() {
    let long = format!("$HOME/{}", "a".repeat(401));
    assert_eq!(rules().parse(&long), None);
}
