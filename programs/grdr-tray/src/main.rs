// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(feature = "dev")]
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};
use grdr_os_clock::{Clock, SystemClock};
use grdr_tray::ipc::{TrayError, detect_profile, poll_daemon_or_offline};
use grdr_tray::ipc_transport::detect_agent_caller;
use grdr_tray::shell::{
    AutostartPlan, NativeOsTrayShell, NotificationBudgetTracker, TrayAction, TrayMenuEntry,
    TrayShell, build_tray_menu, current_autostart_plan,
};
use grdr_tray::{DeepLinkTarget, parse_deep_link, select_render_tier};
use grdr_ui_model::detect_locale;
use grdr_ui_model::{NotificationVm, RenderTier, TrayVm, coalesce_notifications};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliProfile {
    User,
    Protected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TierHint {
    Auto,
    Web,
    Headless,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TrayActionMode {
    Once,
    Watch,
    AutostartSpec,
    #[cfg(target_os = "linux")]
    DesktopStatus,
}

#[derive(Debug, Parser)]
#[command(name = "grdr-tray")]
struct Cli {
    #[arg(long, value_enum, default_value = "once")]
    run_mode: TrayActionMode,
    #[arg(long, value_enum, default_value = "auto")]
    tier_hint: TierHint,
    #[arg(long)]
    max_polls: Option<u32>,
    #[arg(long)]
    handle_link: Option<String>,
    #[arg(long)]
    #[cfg(feature = "dev")]
    snap_menu_png: Option<PathBuf>,
    #[arg(long, value_enum)]
    profile: Option<CliProfile>,
    #[arg(long)]
    local_endpoint: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct TrayOutput {
    daemon_connected: bool,
    render_tier: RenderTier,
    tray: TrayVm,
    menu: Vec<TrayMenuEntry>,
    notifications: Vec<NotificationVm>,
}

fn probe_has_gpu(tier_hint: TierHint) -> bool {
    if tier_hint != TierHint::Auto {
        return false;
    }
    #[cfg(windows)]
    {
        let not_service = !std::env::var("SESSIONNAME")
            .unwrap_or_default()
            .eq_ignore_ascii_case("Services");
        let not_ssh = std::env::var_os("SSH_TTY").is_none();
        not_service && not_ssh
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("SSH_TTY").is_none() || std::env::var_os("DISPLAY").is_some()
    }
    #[cfg(target_os = "linux")]
    {
        let has_display =
            std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
        let has_dri = std::fs::read_dir("/dev/dri")
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .any(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.starts_with("renderD") || s.starts_with("card")
            });
        has_display && has_dri
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

fn is_menu_snapshot(cli: &Cli) -> bool {
    #[cfg(feature = "dev")]
    {
        cli.snap_menu_png.is_some()
    }
    #[cfg(not(feature = "dev"))]
    {
        let _ = cli;
        false
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    grdr_ui_model::set_os_locale_tag(grdr_peer_os::windows_user_locale_tag());
    let brand = match grdr_tray::brand::tray_brand() {
        Ok(brand) => brand,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let matches = Cli::command()
        .about(format!(
            "{} native system tray agent",
            brand.identity.product_name
        ))
        .get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(2);
        }
    };
    if let Some(ref url) = cli.handle_link {
        return handle_deep_link(url, &cli);
    }
    if cli.run_mode == TrayActionMode::AutostartSpec {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "grdr-tray".to_owned());
        let plan = match current_autostart_plan(&exe) {
            Ok(plan) => plan,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(2);
            }
        };
        if cli.json {
            if let Ok(json) = serde_json::to_string_pretty(&plan) {
                println!("{json}");
            }
        } else {
            match plan {
                AutostartPlan::Tray(spec) => {
                    println!("{} ({}):\n{}", spec.os_target, spec.path_hint, spec.payload);
                }
                AutostartPlan::Package { package_full_name } => {
                    println!("package-startup-task ({package_full_name})");
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let profile = detect_profile(cli.profile.map(|p| match p {
        CliProfile::User => Profile::User,
        CliProfile::Protected => Profile::Protected,
    }));
    let tier = select_render_tier(
        cli.tier_hint == TierHint::Web,
        probe_has_gpu(cli.tier_hint),
        cli.tier_hint == TierHint::Headless,
    );
    let limits = match embedded_limits() {
        Ok(limits) => limits,
        Err(err) => {
            eprintln!("GRDR-TRAY-0001: embedded limits unavailable: {err}");
            return ExitCode::from(2);
        }
    };
    let (min_poll_s, max_poll_s) = (limits.tray_poll_min_s, limits.tray_poll_max_s);
    let mut tracker = NotificationBudgetTracker::new(limits.block_toast_cooldown_s);
    let mut shell = NativeOsTrayShell::new(profile, cli.local_endpoint.clone());
    if cli.run_mode == TrayActionMode::Watch && !is_menu_snapshot(&cli) && !cli.json {
        shell.enable_native_icon();
    }

    let agent_caller = detect_agent_caller();
    let locale = detect_locale();
    let mut polls: u32 = 0;
    let mut backoff_s = min_poll_s;
    loop {
        let polled = poll_daemon_or_offline(profile, cli.local_endpoint.as_deref(), agent_caller);
        let mut tray = polled.app.tray_vm();
        tray.render_tier = tier;
        let menu = build_tray_menu(&tray, locale, polled.app.agent_caller, &limits);
        #[cfg(target_os = "linux")]
        if cli.run_mode == TrayActionMode::DesktopStatus {
            return match shell.show_desktop_status(&tray, &menu, tier) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(5)
                }
            };
        }
        let now_s = SystemClock::new()
            .now_wall()
            .map(|t| t.as_second())
            .unwrap_or(0);
        let coalesced = coalesce_notifications(&polled.notification_candidates);
        let due_notices = tracker.filter_due(coalesced, now_s);
        if let Err(err) = shell.sync_tray(&tray, &menu) {
            eprintln!("GRDR-TRAY-0002: tray surface sync warning: {err}");
        }
        for notice in &due_notices {
            if let Err(err) = shell.emit_notification(notice) {
                eprintln!("GRDR-TRAY-0002: notification delivery warning: {err}");
            }
        }

        #[cfg(feature = "dev")]
        if let Some(ref png) = cli.snap_menu_png {
            if let Err(err) = grdr_tray::shell::render_tray_preview_png(&menu, png) {
                eprintln!("{err}");
                return ExitCode::from(5);
            }
            return ExitCode::SUCCESS;
        }

        if cli.json {
            let out = TrayOutput {
                daemon_connected: polled.daemon_connected,
                render_tier: tier,
                tray,
                menu,
                notifications: due_notices,
            };
            if let Ok(json) = serde_json::to_string_pretty(&out) {
                println!("{json}");
            }
        } else if let Some(surface) = shell.native_status() {
            println!(
                "Tray: {} | daemon={} | tier={:?} | pending={} | surface={surface}",
                tray.status_line, polled.daemon_connected, tier, tray.pending_count
            );
        } else {
            println!(
                "{} tray: {} | daemon={} | tier={:?} | pending={}",
                brand.identity.short_name,
                tray.status_line,
                polled.daemon_connected,
                tier,
                tray.pending_count
            );
        }

        polls = polls.saturating_add(1);
        if shell.should_quit()
            || cli.run_mode != TrayActionMode::Watch
            || cli.max_polls.is_some_and(|max| polls >= max)
        {
            break;
        }
        backoff_s = if polled.daemon_connected {
            min_poll_s
        } else {
            backoff_s.saturating_mul(2).min(max_poll_s)
        };
        let wait = Duration::from_secs(backoff_s);
        let started = Instant::now();
        while !shell.should_quit() {
            let remaining = wait.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            if let Some(action) = shell.wait_for_action(remaining)
                && let Err(err) = shell.launch_action(&action, tier)
            {
                eprintln!("GRDR-TRAY-0002: menu action failed: {err}");
            }
        }
    }
    ExitCode::SUCCESS
}

fn handle_deep_link(url: &str, cli: &Cli) -> ExitCode {
    let profile = detect_profile(cli.profile.map(|p| match p {
        CliProfile::User => Profile::User,
        CliProfile::Protected => Profile::Protected,
    }));
    let tier = select_render_tier(
        cli.tier_hint == TierHint::Web,
        probe_has_gpu(cli.tier_hint),
        cli.tier_hint == TierHint::Headless,
    );
    let mut shell = NativeOsTrayShell::new(profile, cli.local_endpoint.clone());
    match parse_deep_link(url) {
        Ok(DeepLinkTarget::Approval(id)) => {
            if let Err(err) =
                shell.launch_action(&TrayAction::OpenApprovalPrompt { request_id: id }, tier)
            {
                eprintln!("{err}");
                return ExitCode::from(5);
            }
            ExitCode::SUCCESS
        }
        Ok(DeepLinkTarget::Route(route)) => {
            if let Err(err) = shell.launch_action(&TrayAction::OpenMainUi { route }, tier) {
                eprintln!("{err}");
                return ExitCode::from(5);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _: TrayError = err;
            eprintln!("GRDR-TRAY-0001: invalid deep link URL");
            ExitCode::from(2)
        }
    }
}
