// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Subprocess integration tests for `grdr doctor`, `grdr doctor <section>`,
//! versioned JSON schema validation, `grdr --version`, and `grdr version --json`.

#![allow(clippy::panic_in_result_fn)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn grdr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_grdr")
}

fn schema_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("doctor.v1.schema.json")
}

fn scratch_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!(
        "grdr-doc-test-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_grdr(
    args: &[&str],
    home: &Path,
    extra_env: &[(&str, &str)],
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(grdr_bin());
    cmd.args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", home)
        .env("APPDATA", home)
        .env("XDG_STATE_HOME", home)
        .env("XDG_DATA_HOME", home)
        .env("GRDR_TEST_CALLER", "person")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("NODE_EXTRA_CA_CERTS");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

/// Validates a JSON document strictly against the loaded `doctor.v1.schema.json` Draft 2020-12 schema.
fn validate_against_schema(schema: &Value, instance: &Value) -> Result<(), String> {
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .ok_or("schema missing $defs")?;
    validate_node(schema, defs, instance, "$")
}

fn validate_node(
    schema: &Value,
    defs: &serde_json::Map<String, Value>,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        let name = ref_str
            .strip_prefix("#/$defs/")
            .ok_or_else(|| format!("unsupported $ref `{ref_str}` at {path}"))?;
        let target = defs
            .get(name)
            .ok_or_else(|| format!("missing $defs entry `{name}` at {path}"))?;
        return validate_node(target, defs, instance, path);
    }

    if let Some(expected_type) = schema.get("type").and_then(Value::as_str) {
        let matches = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "boolean" => instance.is_boolean(),
            other => return Err(format!("unsupported schema type `{other}` at {path}")),
        };
        if !matches {
            return Err(format!(
                "expected `{expected_type}` at {path}, got {instance}"
            ));
        }
    }

    if let Some(expected_const) = schema.get("const")
        && instance != expected_const
    {
        return Err(format!(
            "expected const {expected_const} at {path}, got {instance}"
        ));
    }

    if let Some(enum_vals) = schema.get("enum").and_then(Value::as_array)
        && !enum_vals.iter().any(|v| v == instance)
    {
        return Err(format!(
            "value {instance} at {path} not in enum {enum_vals:?}"
        ));
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && (s.chars().count() as u64) < min_len
        {
            return Err(format!("string at {path} shorter than minLength {min_len}"));
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            if pattern == "^GRDR-[A-Z0-9]+-[0-9]{4}$" {
                let valid_code = s
                    .strip_prefix("GRDR-")
                    .and_then(|rest| rest.split_once('-'))
                    .is_some_and(|(area, digits)| {
                        !area.is_empty()
                            && area
                                .bytes()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                            && digits.len() == 4
                            && digits.bytes().all(|b| b.is_ascii_digit())
                    });
                if !valid_code {
                    return Err(format!(
                        "string `{s}` at {path} does not match pattern `{pattern}`"
                    ));
                }
            } else {
                return Err(format!("unsupported schema pattern `{pattern}` at {path}"));
            }
        }
    }

    if let Some(n) = instance.as_i64()
        && let Some(min) = schema.get("minimum").and_then(Value::as_i64)
        && n < min
    {
        return Err(format!("integer {n} at {path} < minimum {min}"));
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            return Err(format!("array at {path} has fewer than {min_items} items"));
        }
        if let Some(item_schema) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_node(item_schema, defs, item, &format!("{path}[{idx}]"))?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for req in required {
                let key = req.as_str().ok_or("required key must be string")?;
                if !obj.contains_key(key) {
                    return Err(format!("missing required property `{key}` at {path}"));
                }
            }
        }
        let props = schema.get("properties").and_then(Value::as_object);
        let disallow_extra = schema.get("additionalProperties") == Some(&Value::Bool(false));
        for (key, val) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_node(prop_schema, defs, val, &format!("{path}.{key}"))?;
            } else if disallow_extra {
                return Err(format!("unexpected property `{key}` at {path}"));
            }
        }
    }

    Ok(())
}

#[test]
fn grdr_version_flag_and_version_subcommand_report_installed_components()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("version")?;
    let expected_ver = env!("CARGO_PKG_VERSION");

    let flag_out = run_grdr(&["--version"], &dir, &[])?;
    assert!(
        flag_out.status.success(),
        "--version failed: {}",
        String::from_utf8_lossy(&flag_out.stderr)
    );
    let flag_stdout = String::from_utf8_lossy(&flag_out.stdout);
    assert!(
        flag_stdout.contains(expected_ver),
        "expected version `{expected_ver}` in `{flag_stdout}`"
    );

    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    fs::write(
        state_dir.join("install.toml"),
        "profile = \"user\"\nupdate_authority = \"managed\"\n",
    )?;
    fs::write(
        state_dir.join("release-manifest.json"),
        r#"{"bundle_version":"0.4.2","components":{"grdr":{"version":"0.4.2"},"grdr-daemon":{"version":"0.4.2"}}}"#,
    )?;
    fs::write(
        state_dir.join("slots.journal.json"),
        r#"{"journal":{"authority":"managed","security_floor":7,"active":{"slot":"slot_a","version":"0.4.2"},"pack_channels":{}},"key_id":"k1","signature_b64":"AA=="}"#,
    )?;

    let sub_out = run_grdr(
        &[
            "version",
            "--state-dir",
            state_dir.to_str().ok_or("utf8 path")?,
            "--json",
        ],
        &dir,
        &[],
    )?;
    assert!(
        sub_out.status.success(),
        "version --json failed: {}",
        String::from_utf8_lossy(&sub_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&sub_out.stdout)?;
    assert_eq!(doc["apiVersion"], "grdr.cli.v1alpha1");
    assert_eq!(doc["type"], "version.show");
    assert_eq!(doc["data"]["schema_version"], "grdr.version.v1");
    assert_eq!(doc["data"]["cli_version"], expected_ver);
    assert_eq!(doc["data"]["bundle_version"], "0.4.2");
    assert_eq!(doc["data"]["update_authority"], "managed");
    assert_eq!(doc["data"]["active_slot"], "slot_a");
    assert_eq!(doc["data"]["security_floor"], 7);
    let components = doc["data"]["components"]
        .as_array()
        .ok_or("missing components array")?;
    assert!(
        components
            .iter()
            .any(|c| c["name"] == "grdr" && c["install_state"] == "installed"),
        "missing grdr component entry: {components:?}"
    );
    assert!(
        components.iter().any(|c| c["name"] == "grdr-daemon"),
        "missing grdr-daemon component entry"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn doctor_protected_without_daemon_exits_nonzero_names_service_and_matches_schema()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("protected-offline")?;
    let missing_state = dir.join("never-created-state");
    let schema: Value = serde_json::from_str(&fs::read_to_string(schema_path())?)?;

    let human = run_grdr(
        &[
            "doctor",
            "--profile",
            "protected",
            "--plain",
            "--state-dir",
            missing_state.to_str().ok_or("utf8 path")?,
        ],
        &dir,
        &[],
    )?;
    assert_eq!(
        human.status.code(),
        Some(1),
        "doctor --profile protected without daemon must exit 1; stdout={}, stderr={}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(
        !missing_state.exists(),
        "read-only doctor must not create state directory"
    );
    let human_text = String::from_utf8_lossy(&human.stdout);
    let first_line = human_text.lines().next().unwrap_or("");
    assert!(
        first_line.contains("Protection is not running"),
        "doctor human output must open with verdict line, got: {first_line}"
    );
    assert!(
        human_text.contains("service"),
        "doctor output must name the service section: {human_text}"
    );

    let json_out = run_grdr(
        &[
            "doctor",
            "--profile",
            "protected",
            "--json",
            "--state-dir",
            missing_state.to_str().ok_or("utf8 path")?,
        ],
        &dir,
        &[],
    )?;
    assert_eq!(json_out.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(envelope["apiVersion"], "grdr.cli.v1alpha1");
    assert_eq!(envelope["type"], "doctor.run");
    let data = &envelope["data"];
    validate_against_schema(&schema, data)?;

    let sections = data["sections"].as_array().ok_or("missing sections")?;
    let service_sec = sections
        .iter()
        .find(|s| s["id"] == "service")
        .ok_or("missing service section")?;
    assert_eq!(service_sec["state"], "fail");
    assert!(service_sec["fix"].as_str().is_some_and(|s| !s.is_empty()));

    let daemon_sec = sections
        .iter()
        .find(|s| s["id"] == "daemon")
        .ok_or("missing daemon section")?;
    assert_eq!(daemon_sec["state"], "fail");

    let mut invalid = data.clone();
    invalid["schema_version"] = Value::String("grdr.doctor.v999".into());
    assert!(
        validate_against_schema(&schema, &invalid).is_err(),
        "schema validator must reject wrong schema_version"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn doctor_section_filters_net_hooks_and_unknown_section_behave_as_specified()
-> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("filters")?;
    let schema: Value = serde_json::from_str(&fs::read_to_string(schema_path())?)?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;

    let net_ok = run_grdr(
        &[
            "doctor",
            "net",
            "--state-dir",
            state_dir.to_str().ok_or("utf8 path")?,
            "--json",
        ],
        &dir,
        &[],
    )?;
    assert_eq!(
        net_ok.status.code(),
        Some(0),
        "standalone doctor net should pass: {}",
        String::from_utf8_lossy(&net_ok.stdout)
    );
    let net_doc: Value = serde_json::from_slice(&net_ok.stdout)?;
    validate_against_schema(&schema, &net_doc["data"])?;
    assert_eq!(net_doc["data"]["section_filter"], "net");
    assert_eq!(
        net_doc["data"]["sections"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(net_doc["data"]["sections"][0]["id"], "net");

    let net_proxy_strict = run_grdr(
        &[
            "doctor",
            "net",
            "--strict",
            "--state-dir",
            state_dir.to_str().ok_or("utf8 path")?,
            "--json",
        ],
        &dir,
        &[(
            "HTTPS_PROXY",
            "http://alice:s3cr3tProxyPw@proxy.corp.test:8080/path",
        )],
    )?;
    assert_eq!(net_proxy_strict.status.code(), Some(1));
    let proxy_stdout = String::from_utf8_lossy(&net_proxy_strict.stdout);
    assert!(
        !proxy_stdout.contains("s3cr3tProxyPw"),
        "doctor net must never leak proxy credentials"
    );
    assert!(proxy_stdout.contains("http://proxy.corp.test:8080"));

    fs::create_dir_all(dir.join(".claude"))?;
    fs::write(dir.join(".claude").join("settings.json"), r#"{"hooks":{}}"#)?;
    let missing_hook = run_grdr(
        &[
            "doctor",
            "hooks",
            "--state-dir",
            state_dir.to_str().ok_or("utf8 path")?,
            "--json",
        ],
        &dir,
        &[],
    )?;
    assert_eq!(missing_hook.status.code(), Some(1));
    let hook_doc: Value = serde_json::from_slice(&missing_hook.stdout)?;
    validate_against_schema(&schema, &hook_doc["data"])?;
    assert_eq!(hook_doc["data"]["sections"][0]["state"], "fail");
    assert_eq!(
        hook_doc["data"]["sections"][0]["reason_code"],
        "GRDR-DOC-0052"
    );

    fs::write(
        dir.join(".claude").join("settings.json"),
        r#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#,
    )?;
    let installed_hook = run_grdr(
        &[
            "doctor",
            "hooks",
            "--state-dir",
            state_dir.to_str().ok_or("utf8 path")?,
            "--json",
        ],
        &dir,
        &[],
    )?;
    assert_eq!(installed_hook.status.code(), Some(0));
    let installed_doc: Value = serde_json::from_slice(&installed_hook.stdout)?;
    assert_eq!(installed_doc["data"]["sections"][0]["state"], "pass");
    assert_eq!(
        installed_doc["data"]["sections"][0]["reason_code"],
        "GRDR-DOC-0050"
    );

    let unknown = run_grdr(&["doctor", "no-such-section", "--json"], &dir, &[])?;
    assert_eq!(unknown.status.code(), Some(2));
    let unk_doc: Value = serde_json::from_slice(&unknown.stdout)?;
    assert_eq!(unk_doc["error"]["code"], "GRDR-DOC-0003");

    let scan_baseline = run_grdr(&["scan", "--json"], &dir, &[])?;
    assert_eq!(scan_baseline.status.code(), Some(0));
    let baseline_doc: Value = serde_json::from_slice(&scan_baseline.stdout)?;
    let service_detected = baseline_doc["install_profile"]
        .as_str()
        .ok_or("install_profile str")?;

    let override_file = dir.join("defaults-override.toml");
    for bogus in ["protected", "user"] {
        fs::write(
            &override_file,
            format!("[install]\nprofile = \"{bogus}\"\n"),
        )?;
        let scan_override = run_grdr(
            &["scan", "--json"],
            &dir,
            &[(
                "GRDR_DEFAULTS_FILE",
                override_file.to_str().ok_or("utf8 path")?,
            )],
        )?;
        assert_eq!(scan_override.status.code(), Some(0));
        let scan_doc: Value = serde_json::from_slice(&scan_override.stdout)?;
        assert_eq!(
            scan_doc["install_profile"], service_detected,
            "defaults.toml install.profile={bogus} must not override service-detected profile"
        );
    }

    let explicit = run_grdr(&["scan", "--profile", "protected", "--json"], &dir, &[])?;
    assert_eq!(explicit.status.code(), Some(0));
    let explicit_doc: Value = serde_json::from_slice(&explicit.stdout)?;
    assert_eq!(explicit_doc["install_profile"], "protected");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn doctor_install_details(
    program: &Path,
    dir: &Path,
    state_dir: &Path,
) -> Result<Value, Box<dyn Error>> {
    let out = Command::new(program)
        .args(["doctor", "install", "--json", "--state-dir"])
        .arg(state_dir)
        .current_dir(dir)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("LOCALAPPDATA", dir)
        .env("APPDATA", dir)
        .env("GRDR_TEST_CALLER", "person")
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "doctor install must not fail: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: Value = serde_json::from_slice(&out.stdout)?;
    let schema: Value = serde_json::from_str(&fs::read_to_string(schema_path())?)?;
    let data = envelope.get("data").ok_or("missing data")?;
    validate_against_schema(&schema, data)?;
    let sections = data
        .get("sections")
        .and_then(Value::as_array)
        .ok_or("missing sections")?;
    assert_eq!(sections.len(), 1);
    let section = sections.first().ok_or("missing section")?;
    assert_eq!(section.get("id").and_then(Value::as_str), Some("install"));
    Ok(section.get("details").cloned().ok_or("missing details")?)
}

#[test]
fn doctor_install_section_names_the_method_authority_and_slots() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("install-section")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    fs::write(
        state_dir.join("install.toml"),
        "profile = \"user\"\nupdate_authority = \"managed\"\n",
    )?;

    let details = doctor_install_details(Path::new(grdr_bin()), &dir, &state_dir)?;
    assert_eq!(details["kind"], "install");
    assert!(
        ["msi", "archive", "source", "unknown"]
            .contains(&details["install_method"].as_str().unwrap_or("")),
        "an unpackaged test binary is never reported as msix: {details}"
    );
    assert_eq!(details["update_authority"], "managed");
    assert_eq!(details["slot_state"]["kind"], "none");
    assert!(details.get("package_full_name").is_none());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn doctor_reads_the_package_descriptor_beside_the_program() -> Result<(), Box<dyn Error>> {
    let dir = scratch_dir("install-descriptor")?;
    let package_dir = dir.join("package");
    fs::create_dir_all(&package_dir)?;
    let program = package_dir.join(
        Path::new(grdr_bin())
            .file_name()
            .ok_or("program file name")?,
    );
    fs::copy(grdr_bin(), &program)?;
    fs::write(
        package_dir.join("install-descriptor.toml"),
        "install_method = \"msix\"\n\n[updates]\nauthority = \"managed\"\n",
    )?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    fs::write(
        state_dir.join("install.toml"),
        "profile = \"user\"\nupdate_authority = \"self\"\n",
    )?;

    let details = doctor_install_details(&program, &dir, &state_dir)?;
    assert_ne!(
        details["install_method"], "msix",
        "an unverified descriptor without matching package identity is not trusted as msix"
    );
    assert_eq!(
        details["update_authority"], "self",
        "an unverified descriptor in a user-writable dir does not override install settings"
    );
    assert_eq!(details["slot_state"]["kind"], "none");

    fs::write(
        state_dir.join("host-refusal.txt"),
        "GRDR-DAEM-0025\nmulti-session\u{1b}[31m host\n",
    )?;
    let mut daemon_cmd = Command::new(&program);
    daemon_cmd
        .args(["doctor", "daemon", "--json", "--state-dir"])
        .arg(&state_dir)
        .current_dir(&dir)
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("APPDATA", &dir)
        .env("GRDR_TEST_CALLER", "person")
        .env_remove("GRDR_LOCAL_ENDPOINT")
        .env_remove("GRDR_DECIDE_ENDPOINT");
    // Avoid failing Unix sun_path validation when temp HOME exceeds macOS's 104-byte limit.
    #[cfg(unix)]
    daemon_cmd.env("XDG_RUNTIME_DIR", absent_runtime_dir()?);
    let daemon_out = daemon_cmd.output()?;
    let daemon_env: Value = serde_json::from_slice(&daemon_out.stdout)?;
    let daemon_details = &daemon_env["data"]["sections"][0]["details"];
    assert_eq!(daemon_details["kind"], "host_refused");
    assert_eq!(daemon_details["error_code"], "GRDR-DAEM-0025");
    assert!(
        !daemon_details["detail"]
            .as_str()
            .unwrap_or("")
            .contains('\u{1b}')
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
fn absent_runtime_dir() -> Result<PathBuf, Box<dyn Error>> {
    let platform = if cfg!(target_os = "macos") {
        grdr_wire::endpoint::PlatformKind::MacOs
    } else {
        grdr_wire::endpoint::PlatformKind::Linux
    };
    let id = uuid::Uuid::now_v7().simple().to_string();
    let tag = format!(".g{}", id.get(..8).unwrap_or(&id));
    let candidates = [
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        Some(PathBuf::from(env!("CARGO_TARGET_TMPDIR"))),
        Some(std::env::temp_dir()),
    ];
    for base in candidates.into_iter().flatten() {
        let dir = base.join(&tag);
        let sock = dir.join("guardrails").join("local.sock");
        if grdr_wire::endpoint::validate_unix_endpoint_path(&sock, platform).is_ok() {
            return Ok(dir);
        }
    }
    Err("no valid non-/tmp runtime dir within unix sun_path limit".into())
}
