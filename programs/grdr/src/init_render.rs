// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What `grdr init` prints for a person: what was found, what will change, and what happened.

use grdr_strings::sanitize_untrusted_text;
use grdr_wire::peer_auth::Profile;

use crate::ProfileArg;
use crate::brand::brand_short_name;
use crate::cli_term::TermKit;
use crate::hook_plan::{ApplyReport, ChangeAction, PlanEntry, PlannedChange, changes};
use crate::init::Outlook;
use crate::init_scan::{EgressView, Scan};

pub(crate) fn render_summary(term: &TermKit, scan: &Scan, profile: ProfileArg, active: Profile) {
    println!("{} setup\n", brand_short_name());
    println!("Found on this machine");
    if scan.report.agents.is_empty() {
        println!("  No supported agents found.");
    }
    for agent in &scan.report.agents {
        let state = if agent.hook_installed {
            "protected"
        } else {
            "not protected"
        };
        println!("  {}", term.kv(&agent.name, state));
    }
    println!(
        "  {}",
        term.kv("MCP servers", &scan.report.mcp_servers.len().to_string())
    );
    println!("  {}", term.kv("Sessions", &sessions_line(scan)));

    println!("\nWhat {} watches", brand_short_name());
    println!("  {}", term.kv("Capture", scan.watches.capture));
    println!(
        "  {}",
        term.kv("Kept for", &format!("{} days", scan.watches.retention_days))
    );
    println!("\nWhat leaves this machine");
    match &scan.egress {
        EgressView::Destinations { destinations } if destinations.is_empty() => {
            println!(
                "  Nothing. {} keeps its records on this device.",
                brand_short_name()
            );
        }
        EgressView::Destinations { destinations } => {
            for entry in destinations {
                println!(
                    "  {}",
                    term.kv(
                        &format!("{:?}", entry.purpose),
                        &format!("{}:{}", entry.destination, entry.port)
                    )
                );
            }
        }
        EgressView::Unavailable { message } => {
            println!(
                "  {} could not work this out: {message}",
                brand_short_name()
            );
        }
    }
    println!("\nProtection level");
    println!("{}", level_lines(profile, active));
}

fn sessions_line(scan: &Scan) -> String {
    let tally = scan.sessions;
    if tally.sessions == 0 {
        return "none recorded yet; history starts when protection is on".to_owned();
    }
    format!(
        "{} recorded; {} actions would have been blocked, {} asked about",
        tally.sessions, tally.blocked, tally.asked
    )
}

fn level_lines(profile: ProfileArg, active: Profile) -> String {
    let (protected_mark, user_mark) = match profile {
        ProfileArg::Protected => ("(*)", "( )"),
        ProfileArg::User => ("( )", "(*)"),
    };
    let mut lines = vec![
        format!("  {protected_mark} Protected  your agents cannot switch protection off"),
        format!(
            "  {user_mark} User       no administrator step; agents can remove it, so it only asks"
        ),
    ];
    match (profile, active) {
        (ProfileArg::Protected, Profile::Protected) => {}
        (ProfileArg::Protected, _) => lines.push(
            "  Hooks go into your own settings now. Run `grdr protect` afterwards to move to the Protected install.".to_owned(),
        ),
        (ProfileArg::User, _) => lines.push("  Use --profile protected to choose Protected.".to_owned()),
    }
    lines.join("\n")
}

pub(crate) fn render_plan(term: &TermKit, outlook: &Outlook) {
    println!();
    match outlook {
        Outlook::NoAgents => {
            println!("No supported agents were found, so there is nothing to change.")
        }
        Outlook::ProgramMissing(message) => eprintln!("{message}"),
        Outlook::Planned { hook_command, plan } => {
            if changes(plan).next().is_none() {
                println!("Nothing to change.");
            } else {
                println!("Files that will change");
            }
            for entry in plan {
                render_entry(term, entry);
            }
            println!("  {}", term.kv("Hook program", hook_command));
        }
    }
}

pub(crate) fn render_entry(term: &TermKit, entry: &PlanEntry) {
    match entry {
        PlanEntry::WillChange(change) => render_change(change),
        PlanEntry::AlreadyProtected { name, .. } => {
            println!("  {}", term.kv(name, "already protected, no change"));
        }
        PlanEntry::NoHookFormat { name, .. } => println!(
            "  {}",
            term.kv(
                name,
                &format!(
                    "has no hook {} can use, so hooks cannot protect it",
                    brand_short_name()
                )
            )
        ),
        PlanEntry::Unplannable { name, message, .. } => {
            println!(
                "  {}",
                term.kv(name, &format!("cannot be changed: {message}"))
            );
        }
    }
}

fn render_change(change: &PlannedChange) {
    let verb = match change.action {
        ChangeAction::Create => "create",
        ChangeAction::Update => "update",
    };
    println!(
        "  {verb} {} ({})",
        sanitize_untrusted_text(&change.config_path.display().to_string()),
        change.name
    );
    for line in change.diff.lines() {
        println!("    {}", sanitize_untrusted_text(line));
    }
    if let Some(note) = &change.note {
        println!("    Note: {note}");
    }
}

pub(crate) fn render_apply(term: &TermKit, plan: &[PlanEntry], applied: &ApplyReport) {
    match applied {
        ApplyReport::Applied { agents } => {
            println!("\nProtection is on for {}.", names_of(plan, agents));
            println!(
                "{}",
                term.kv(
                    "Next",
                    "Run `grdr doctor` to check it, then start your agent as usual."
                )
            );
        }
        ApplyReport::RolledBack {
            failed,
            message,
            reverted,
            left_in_place,
        } => {
            eprintln!(
                "GRDR-CLI-0009: {} could not finish setting up {}: {message}",
                brand_short_name(),
                names_of(plan, std::slice::from_ref(failed))
            );
            if !reverted.is_empty() {
                eprintln!("Put back as they were: {}.", names_of(plan, reverted));
            }
            if !left_in_place.is_empty() {
                eprintln!(
                    "Still protected, so check them with `grdr hook status`: {}.",
                    names_of(plan, left_in_place)
                );
            }
        }
    }
}

pub(crate) fn render_not_applied(plan: &[PlanEntry], asked: bool) {
    if changes(plan).next().is_none() {
        return;
    }
    if asked {
        println!("\nNothing was changed.");
    } else {
        println!("\nNothing was changed. Run `grdr init --yes` to turn protection on.");
    }
}

fn names_of(plan: &[PlanEntry], ids: &[String]) -> String {
    ids.iter()
        .map(|id| {
            changes(plan)
                .find(|change| &change.agent == id)
                .map_or(id.as_str(), |change| change.name.as_str())
        })
        .collect::<Vec<_>>()
        .join(", ")
}
