// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr init` sets up every agent it finds in one confirmed step, and changes nothing before the
//! person confirms. Each test runs the real CLI against a temporary home.

#![allow(
    clippy::panic_in_result_fn,
    reason = "assertions are how integration tests fail"
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SECRET: &str = "sk-ant-test-value";
const CLAUDE_SETTINGS: &str =
    r#"{"env":{"ANTHROPIC_API_KEY":"sk-ant-test-value"},"hooks":{"PreToolUse":[]}}"#;
const CURSOR_HOOKS: &str = "{\"version\":1,\"hooks\":{}}\n";

type Tree = BTreeMap<PathBuf, Vec<u8>>;

struct Machine {
    home: PathBuf,
    hook_program: PathBuf,
}

impl Machine {
    fn with_two_agents() -> Result<Self, Box<dyn Error>> {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let home = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("i{}", id.get(20..).unwrap_or(&id)));
        std::fs::create_dir_all(home.join(".claude"))?;
        std::fs::create_dir_all(home.join(".cursor"))?;
        std::fs::create_dir_all(home.join("bin"))?;
        std::fs::write(home.join(".claude").join("settings.json"), CLAUDE_SETTINGS)?;
        std::fs::write(home.join(".cursor").join("hooks.json"), CURSOR_HOOKS)?;
        let hook_program = home
            .join("bin")
            .join(format!("grdr-hook{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&hook_program, b"")?;
        Ok(Self { home, hook_program })
    }

    fn run(&self, args: &[&str]) -> Result<Output, Box<dyn Error>> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_grdr"));
        for marker in agent_env_markers()? {
            command.env_remove(marker);
        }
        Ok(command
            .args(args)
            .current_dir(&self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", &self.home)
            .env("APPDATA", &self.home)
            .env("XDG_STATE_HOME", self.home.join(".local").join("state"))
            .env("XDG_RUNTIME_DIR", &self.home)
            .env("GRDR_STATE_DIR", self.home.join("grdr-state"))
            .env("GRDR_TEST_CALLER", "person")
            .env_remove("GRDR_LOCAL_ENDPOINT")
            .stdin(Stdio::null())
            .output()?)
    }

    fn command_flag(&self) -> String {
        self.hook_program.display().to_string()
    }

    fn snapshot(&self) -> Result<Tree, Box<dyn Error>> {
        let mut tree = Tree::new();
        collect(&self.home, &mut tree)?;
        Ok(tree)
    }

    fn status_exit(&self, agent: &str) -> Result<Option<i32>, Box<dyn Error>> {
        Ok(self
            .run(&["hook", "status", "--agent", agent])?
            .status
            .code())
    }
}

fn agent_env_markers() -> Result<Vec<String>, Box<dyn Error>> {
    let catalogue = grdr_agents::AgentCatalogue::embedded()?;
    Ok(catalogue
        .agents()
        .iter()
        .flat_map(|agent| agent.routes.env_markers.clone())
        .collect())
}

fn collect(dir: &Path, tree: &mut Tree) -> Result<(), Box<dyn Error>> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, tree)?;
        } else {
            tree.insert(path.clone(), std::fs::read(&path)?);
        }
    }
    Ok(())
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn init_yes_turns_protection_on_for_both_agents_found() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    assert_eq!(machine.status_exit("claude-code")?, Some(1));
    assert_eq!(machine.status_exit("cursor")?, Some(1));

    let out = machine.run(&[
        "init",
        "--yes",
        "--plain",
        "--command",
        &machine.command_flag(),
    ])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    assert_eq!(
        machine.status_exit("claude-code")?,
        Some(0),
        "{}",
        text(&out)
    );
    assert_eq!(machine.status_exit("cursor")?, Some(0), "{}", text(&out));
    let settings = std::fs::read_to_string(machine.home.join(".claude").join("settings.json"))?;
    assert!(
        settings.contains(SECRET),
        "the person's own settings must survive"
    );
    assert!(
        settings.contains(
            &machine
                .hook_program
                .display()
                .to_string()
                .replace('\\', "\\\\")
        ),
        "the hook command is the absolute path of the program: {settings}"
    );
    Ok(())
}

#[test]
fn nothing_is_written_before_the_person_confirms() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    let before = machine.snapshot()?;

    let out = machine.run(&["init", "--plain", "--command", &machine.command_flag()])?;

    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        machine.snapshot()?,
        before,
        "init wrote before confirmation"
    );
    let shown = text(&out);
    assert!(shown.contains("Files that will change"), "{shown}");
    assert!(shown.contains("Nothing was changed"), "{shown}");
    assert!(
        !shown.contains(SECRET),
        "a section the hook does not touch was printed"
    );
    Ok(())
}

#[test]
fn json_plan_lists_every_file_with_its_diff_and_changes_nothing() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    let before = machine.snapshot()?;

    let out = machine.run(&["init", "--json", "--command", &machine.command_flag()])?;

    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(machine.snapshot()?, before);
    let stdout = String::from_utf8(out.stdout)?;
    assert!(!stdout.contains(SECRET), "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout)?;
    let changes = report["data"]["changes"]
        .as_array()
        .ok_or("no changes array")?;
    let mut agents: Vec<&str> = changes.iter().filter_map(|c| c["agent"].as_str()).collect();
    agents.sort_unstable();
    assert_eq!(agents, ["claude-code", "cursor"], "{stdout}");
    for change in changes {
        assert!(
            change["configPath"].as_str().is_some_and(|p| !p.is_empty()),
            "{change}"
        );
        assert!(
            change["diff"].as_str().is_some_and(|d| d.contains("@@")),
            "{change}"
        );
    }
    assert!(report["data"]["applied"].is_null());
    Ok(())
}

#[test]
fn hook_install_without_an_agent_covers_every_agent_found() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    let command = machine.command_flag();

    let preview = machine.run(&["hook", "install", "--command", &command])?;
    assert_eq!(preview.status.code(), Some(0), "{}", text(&preview));
    let shown = text(&preview);
    assert!(shown.contains("@@"), "the preview shows a diff: {shown}");
    assert_eq!(machine.status_exit("cursor")?, Some(1));

    let applied = machine.run(&["hook", "install", "--apply", "--command", &command])?;
    assert_eq!(applied.status.code(), Some(0), "{}", text(&applied));
    assert_eq!(machine.status_exit("claude-code")?, Some(0));
    assert_eq!(machine.status_exit("cursor")?, Some(0));
    Ok(())
}

#[test]
fn a_missing_hook_program_stops_with_a_code_and_writes_nothing() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    let before = machine.snapshot()?;
    let missing = machine
        .home
        .join("bin")
        .join("nowhere")
        .display()
        .to_string();

    let out = machine.run(&["init", "--yes", "--command", &missing])?;

    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("GRDR-CLI-0007"), "{}", text(&out));
    assert_eq!(machine.snapshot()?, before);
    Ok(())
}

#[test]
fn the_duplicate_top_level_hook_commands_no_longer_exist() -> Result<(), Box<dyn Error>> {
    let machine = Machine::with_two_agents()?;
    for name in ["install-hook", "uninstall-hook"] {
        let out = machine.run(&[name])?;
        assert_eq!(out.status.code(), Some(2), "{name}: {}", text(&out));
    }
    Ok(())
}
