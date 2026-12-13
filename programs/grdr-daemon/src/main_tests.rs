// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

const NODE_SENSOR_DAEMONSET: &str =
    include_str!("../../../deploy/helm/grdr-node-sensor/templates/daemonset.yaml");

const RELEASE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// One arg line of the chart as it renders with a kernel object configured: a `printf`
/// template gets the release key for its `%s`, any other line is its literal text.
fn rendered(line: &str) -> String {
    let arg = line.trim_start_matches("- ").trim();
    match arg
        .strip_prefix("{{ printf \"")
        .and_then(|template| template.split_once('"'))
    {
        Some((format, _)) => format.replace("%s", RELEASE_KEY),
        None => arg.trim_matches('"').to_string(),
    }
}

/// The `args:` entries of the node sensor container as the chart renders them with a kernel
/// object set and the given `server.pinnedKeys` list. The `if` and `end` lines are dropped,
/// while the `range .Values.server.pinnedKeys` block expands once per supplied pin.
fn chart_args_with_server_pins(server_pins: &[&str]) -> Vec<String> {
    let mut args = Vec::new();
    let mut in_server_pins = false;
    let mut range_body: Vec<&str> = Vec::new();
    for line in NODE_SENSOR_DAEMONSET
        .lines()
        .skip_while(|line| line.trim() != "args:")
        .skip(1)
        .map(str::trim)
        .take_while(|line| line.starts_with("- ") || line.starts_with("{{-"))
    {
        if line.starts_with("{{- range .Values.server.pinnedKeys") {
            in_server_pins = true;
            range_body.clear();
            continue;
        }
        if in_server_pins {
            if line == "{{- end }}" {
                in_server_pins = false;
                for pin in server_pins {
                    for body_line in &range_body {
                        let arg = body_line.trim_start_matches("- ").trim();
                        if arg == "{{ . | quote }}" {
                            args.push((*pin).to_string());
                        } else {
                            args.push(rendered(body_line));
                        }
                    }
                }
            } else if line.starts_with("- ") {
                range_body.push(line);
            }
            continue;
        }
        if line.starts_with("- ") {
            args.push(rendered(line));
        }
    }
    args
}

fn chart_args() -> Vec<String> {
    chart_args_with_server_pins(&[])
}

#[cfg(target_os = "linux")]
#[test]
fn the_chart_pins_the_kernel_object_key_for_that_purpose_alone() {
    let mut argv = vec!["grdr-daemon".to_string()];
    argv.extend(chart_args());
    let parsed = Args::try_parse_from(&argv).expect("the chart args parse");
    let keys = pinned_keys::parse_cli_pinned_keys(&parsed.pinned_key)
        .expect("the chart's --pinned-key parses");
    assert_eq!(keys.len(), 1, "{argv:?}");
    assert_eq!(keys[0].key_id, node_settings::KERNEL_OBJECT_KEY_ID);
    assert_eq!(keys[0].public_key_b64, RELEASE_KEY);
    assert_eq!(keys[0].purposes, [grdr_model::KeyPurpose::KernelObject]);

    let server_pin = "checkin-reply:fleet-key=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    let mut with_server = vec!["grdr-daemon".to_string()];
    with_server.extend(chart_args_with_server_pins(&[server_pin]));
    let parsed_with_server =
        Args::try_parse_from(&with_server).expect("chart args with server pins parse");
    let all_keys = pinned_keys::parse_cli_pinned_keys(&parsed_with_server.pinned_key)
        .expect("server and kernel-object --pinned-key values parse");
    assert_eq!(all_keys.len(), 2, "{with_server:?}");
    assert_eq!(all_keys[0].key_id, "fleet-key");
    assert_eq!(all_keys[0].purposes, [grdr_model::KeyPurpose::CheckinReply]);
    assert_eq!(all_keys[1].key_id, node_settings::KERNEL_OBJECT_KEY_ID);
}

#[test]
fn the_node_sensor_chart_args_start_the_daemon_in_the_protected_profile() {
    let mut argv = vec!["grdr-daemon".to_string()];
    argv.extend(chart_args());
    let parsed = Args::try_parse_from(&argv).expect("the chart args parse");
    assert_eq!(parsed.profile, Some(CliProfile::Protected));
    assert!(
        !has_protected_override(&parsed),
        "the protected profile refuses overrides, so the chart must not pass any: {argv:?}"
    );
}

#[test]
fn the_chart_mounts_the_state_directory_the_protected_profile_uses() {
    assert!(NODE_SENSOR_DAEMONSET.contains("mountPath: /var/lib/grdr"));
}

#[test]
fn listener_group_drop_signals_stop_and_joins_early_listeners() {
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let exited = Arc::new(AtomicBool::new(false));
    let worker_exited = Arc::clone(&exited);
    let handle = std::thread::spawn(move || {
        while !worker_stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        worker_exited.store(true, Ordering::SeqCst);
        Ok(())
    });
    let group = ListenerGroup::new(Arc::clone(&stop), vec![handle]);
    drop(group);
    assert!(stop.load(Ordering::SeqCst));
    assert!(exited.load(Ordering::SeqCst));
}
