// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use clap::Args;
use grdr_model::CodedError;
use grdr_server_config::outbox_key::OutboxKeyError;
use grdr_server_config::{
    BOOT_CONFIG_PATH_ENV, BootConfig, BootFileKind, BootSettings, CODE_BOOT_CONFIG_INVALID,
    CODE_BOOT_CONFIG_UNREADABLE, DatabaseReferences,
};
use zeroize::Zeroizing;

use crate::server_preflight::{
    DiskHeadroomProbe, ObjectStoreDataProbe, PgClockProbe, PreflightOptions, S3AddressingStyle,
    env_ssl_cert_file, run_boot_config_failure, run_preflight,
};

/// Connection string cleared from memory on drop and redacted in debug output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretDsn(Zeroizing<String>);

#[derive(Debug, Args)]
// grdr:allow-s4 independent clap CLI switches, no lifecycle
pub struct PreflightArgs {
    /// Boot configuration file to validate and probe.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// Overrides `server.profile`.
    #[arg(long)]
    profile: Option<String>,

    /// Overrides `server.public_url`.
    #[arg(long)]
    public_url: Option<String>,

    /// Overrides `server.data_dir`.
    #[arg(long)]
    data_dir: Option<String>,

    #[arg(long)]
    backup_dir: Option<PathBuf>,

    #[arg(long, env = "GRDR_POSTGRES_DSN", hide_env_values = true)]
    postgres_dsn: Option<SecretDsn>,

    #[arg(long, env = "GRDR_OPERATOR_POSTGRES_DSN", hide_env_values = true)]
    operator_postgres_dsn: Option<SecretDsn>,

    /// Overrides `storage.bus.url`.
    #[arg(long)]
    nats_url: Option<String>,

    /// Overrides `storage.object_store.dir`.
    #[arg(long)]
    object_store_dir: Option<String>,

    /// Overrides `storage.object_store.endpoint`.
    #[arg(long)]
    object_store_endpoint: Option<String>,

    /// Overrides `storage.object_store.bucket`.
    #[arg(long)]
    object_store_bucket: Option<String>,

    /// Overrides `storage.object_store.backup_bucket`.
    #[arg(long)]
    backup_bucket: Option<String>,

    /// Overrides `storage.object_store.path_style` with `true`.
    #[arg(long, default_value_t = false)]
    object_store_path_style: bool,

    #[arg(long = "cert-file", alias = "cert")]
    cert_files: Vec<PathBuf>,

    #[arg(long, default_value_t = false)]
    check_pg_clock: bool,

    #[arg(long, default_value_t = false)]
    check_disk: bool,

    /// Write, read and delete scratch objects in the bucket to prove S3 conformance.
    #[arg(long, default_value_t = false)]
    check_object_store_data: bool,

    #[arg(long)]
    restore_drill_marker: Option<PathBuf>,

    /// Target release version to verify against lifecycle and upgrade-path rules.
    #[arg(long)]
    target: Option<String>,

    /// Current release version override (defaults to lifecycle.toml `[current].version`).
    #[arg(long)]
    from_version: Option<String>,

    /// Explicit stepped upgrade hops from current to target (comma-separated semver values).
    #[arg(long, value_delimiter = ',')]
    hops: Vec<String>,

    #[arg(long, default_value_t = false)]
    json: bool,

    #[arg(long, default_value_t = false)]
    strict: bool,
}

struct ResolvedPreflightBoot {
    boot: BootConfig,
    postgres_dsn: Option<Zeroizing<String>>,
    operator_postgres_dsn: Option<Zeroizing<String>>,
    nats_credentials: Option<Zeroizing<String>>,
    boot_ca_pem: Option<String>,
    ssl_cert_file: Option<PathBuf>,
}

impl SecretDsn {
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }

    pub(crate) fn to_zeroizing(&self) -> Zeroizing<String> {
        self.0.clone()
    }
}

impl fmt::Debug for SecretDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretDsn {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl FromStr for SecretDsn {
    type Err = std::convert::Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(Zeroizing::new(value.to_owned())))
    }
}

impl PreflightArgs {
    fn boot_overrides(&self) -> [(&'static str, Option<&str>); 9] {
        [
            ("server.profile", self.profile.as_deref()),
            ("server.public_url", self.public_url.as_deref()),
            ("server.data_dir", self.data_dir.as_deref()),
            ("storage.bus.url", self.nats_url.as_deref()),
            ("storage.object_store.dir", self.object_store_dir.as_deref()),
            (
                "storage.object_store.endpoint",
                self.object_store_endpoint.as_deref(),
            ),
            (
                "storage.object_store.bucket",
                self.object_store_bucket.as_deref(),
            ),
            (
                "storage.object_store.backup_bucket",
                self.backup_bucket.as_deref(),
            ),
            (
                "storage.object_store.path_style",
                self.object_store_path_style.then_some("true"),
            ),
        ]
    }

    fn resolve_boot(&self, env: &dyn Fn(&str) -> Option<String>) -> Result<BootConfig, CodedError> {
        let mut settings =
            BootSettings::load_installed(self.config.as_deref(), env, &verify_boot_file_trust)?;
        for (key, value) in self.boot_overrides() {
            if let Some(value) = value {
                settings.set(key, value)?;
            }
        }
        settings.resolve()
    }

    fn resolve_all(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        env_ssl_cert: Option<PathBuf>,
    ) -> Result<ResolvedPreflightBoot, CodedError> {
        let boot = self.resolve_boot(env)?;
        boot.validate_server_support()?;
        if let Some(path) = boot.outbox_key_file.as_deref() {
            read_outbox_key(path)?;
        }
        let references = boot.resolve_references(
            self.postgres_dsn.as_ref().map(SecretDsn::to_zeroizing),
            self.operator_postgres_dsn
                .as_ref()
                .map(SecretDsn::to_zeroizing),
            env("GRDR_API_TOKEN").map(Zeroizing::new),
            env("GRDR_OPERATOR_TOKEN").map(Zeroizing::new),
            env("GRDR_ENROLL_TOKEN").map(Zeroizing::new),
            &verify_boot_file_trust,
        )?;
        let ssl_cert_file = boot.tls.ca_file.clone().or(env_ssl_cert);
        Ok(ResolvedPreflightBoot {
            boot,
            postgres_dsn: references.database_dsn,
            operator_postgres_dsn: references.operator_database_dsn,
            nats_credentials: references.bus_credentials,
            boot_ca_pem: references.ca_pem,
            ssl_cert_file,
        })
    }
}

pub fn run_preflight_command(args: &PreflightArgs) -> ExitCode {
    let env = |name: &str| std::env::var(name).ok();
    let resolved = match args.resolve_all(&env, env_ssl_cert_file()) {
        Ok(resolved) => resolved,
        Err(err) => return run_boot_config_failure(&err, args.json),
    };
    if let Err(err) = resolved.boot.validate_storage(DatabaseReferences {
        runtime: resolved.postgres_dsn.is_some(),
        operator: resolved.operator_postgres_dsn.is_some(),
    }) {
        return run_boot_config_failure(&err, args.json);
    }
    let lake = match resolved.boot.resolve_s3_lake(
        &env,
        resolved.boot_ca_pem.as_deref(),
        &verify_boot_file_trust,
    ) {
        Ok(lake) => lake,
        Err(err) => return run_boot_config_failure(&err, args.json),
    };
    let mut opts = PreflightOptions::for_profile(resolved.boot.profile.as_str());
    opts.data_dir = resolved.boot.data_dir.as_deref();
    opts.backup_dir = args.backup_dir.as_deref();
    opts.postgres_dsn = resolved.postgres_dsn.as_deref().map(String::as_str);
    opts.operator_postgres_dsn = resolved
        .operator_postgres_dsn
        .as_deref()
        .map(String::as_str);
    opts.boot_ca_pem = resolved.boot_ca_pem.as_deref();
    opts.nats_url = resolved.boot.bus_url.as_deref();
    opts.nats_credentials = resolved.nats_credentials.as_deref().map(String::as_str);
    opts.object_store_dir = resolved.boot.object_store.dir.as_deref();
    opts.object_store_endpoint = resolved.boot.object_store.endpoint.as_deref();
    opts.object_store_bucket = resolved.boot.object_store.bucket.as_deref();
    opts.backup_bucket = resolved.boot.object_store.backup_bucket.as_deref();
    opts.object_store_region = resolved.boot.object_store.region.as_deref();
    opts.object_store_addressing = if resolved.boot.object_store.path_style {
        S3AddressingStyle::PathStyle
    } else {
        S3AddressingStyle::VirtualHosted
    };
    opts.object_store_prefix = resolved.boot.object_store.prefix.as_deref();
    opts.object_store_credentials = lake.as_ref().map(|lake| &lake.credentials);
    opts.cert_files = &args.cert_files;
    opts.ssl_cert_file = resolved.ssl_cert_file.as_deref();
    opts.pg_clock_probe = if args.check_pg_clock {
        PgClockProbe::Enforce
    } else {
        PgClockProbe::Skip
    };
    opts.disk_headroom_probe = if args.check_disk {
        DiskHeadroomProbe::Enforce
    } else {
        DiskHeadroomProbe::Skip
    };
    opts.object_store_data_probe = if args.check_object_store_data {
        ObjectStoreDataProbe::Run
    } else {
        ObjectStoreDataProbe::Skip
    };
    opts.restore_drill_marker = args.restore_drill_marker.as_deref();
    opts.from_version = args.from_version.as_deref();
    opts.target_version = args.target.as_deref();
    opts.upgrade_hops = &args.hops;
    run_preflight(&opts, args.json, args.strict)
}

pub(crate) fn verify_boot_file_trust(
    file: &File,
    _path: &Path,
    kind: BootFileKind,
) -> Result<(), CodedError> {
    let secret = kind == BootFileKind::Secret;
    grdr_peer_os::fs_open::verify_open_boot_file_trust(file, secret).map_err(|err| {
        let next_step = match kind {
            BootFileKind::BootConfig => {
                "Point --config or GRDR_CONFIG at a regular boot file owned by root or the service user and not writable by others."
            }
            BootFileKind::Secret => {
                "Use a regular secret file owned by root or the service user and readable only by its owner or service group."
            }
            BootFileKind::TrustBundle => {
                "Point tls.ca_file at a regular CA bundle owned by root or the service user and not writable by others."
            }
        };
        CodedError::new(CODE_BOOT_CONFIG_UNREADABLE, err.to_string(), next_step)
    })
}

/// The cluster's shared outbox key, read as cluster servers read it.
pub(crate) fn read_outbox_key(path: &Path) -> Result<grdr_crypto::AeadKey, CodedError> {
    let file = grdr_peer_os::fs_open::open_private_key_file(path).map_err(|err| {
        CodedError::new(
            CODE_BOOT_CONFIG_UNREADABLE,
            err.to_string(),
            "Set storage.outbox.key_file or GRDR_OUTBOX_KEY_FILE to a private regular 32-byte key file.",
        )
    })?;
    grdr_server_config::outbox_key::read_outbox_key(file).map_err(|err| match err {
        OutboxKeyError::Unreadable(_) => CodedError::new(
            CODE_BOOT_CONFIG_UNREADABLE,
            format!("storage.outbox.key_file {}: {err}", path.display()),
            "Set storage.outbox.key_file or GRDR_OUTBOX_KEY_FILE to a private regular 32-byte key file.",
        ),
        OutboxKeyError::WrongLength => CodedError::new(
            CODE_BOOT_CONFIG_INVALID,
            format!("storage.outbox.key_file {}: {err}", path.display()),
            "Provision a 32-byte shared outbox key file on every replica.",
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use clap::Parser;
    use grdr_ports::ProfileKind;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        preflight: PreflightArgs,
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn create_private_scratch_dir(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        #[cfg(not(unix))]
        grdr_peer_os::fs_open::create_private_dir_all(dir).unwrap();
    }

    fn write_boot_file(name: &str, text: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-preflight-boot-{}-{seq}-{name}",
            std::process::id()
        ));
        create_private_scratch_dir(&dir);
        let path = dir.join("server.toml");
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&path, text.as_bytes())
            .unwrap();
        path
    }

    fn parse(args: &[&str]) -> PreflightArgs {
        let mut argv = vec!["preflight"];
        argv.extend_from_slice(args);
        TestCli::parse_from(argv).preflight
    }

    #[test]
    fn unknown_boot_key_fails_preflight_with_coded_error() {
        let path = write_boot_file(
            "unknown",
            "[server]\nprofile = \"embedded\"\nsmtp_host = \"x\"\n",
        );
        let args = parse(&["--config", path.to_str().unwrap(), "--json"]);
        let err = args.resolve_boot(&no_env).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
        assert!(err.message.contains("smtp_host"), "{}", err.message);
        assert_eq!(run_preflight_command(&args), ExitCode::FAILURE);
    }

    #[test]
    fn preflight_reads_the_boot_file_and_flags_override_it() {
        let ca_file = write_boot_file("ca", "test CA contents\n");
        let path = write_boot_file(
            "layers",
            &format!(
                "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\ndata_dir = \"/var/lib/grdr\"\n\n[storage.object_store]\nendpoint = \"https://s3.example.invalid\"\nbucket = \"lake\"\nregion = \"eu-west-1\"\n\n[tls]\nca_file = {:?}\n",
                ca_file.to_str().unwrap()
            ),
        );
        let args = parse(&[
            "--config",
            path.to_str().unwrap(),
            "--object-store-bucket",
            "other",
            "--object-store-path-style",
        ]);
        let resolved = args.resolve_all(&no_env, None).unwrap();
        assert_eq!(resolved.boot.profile, ProfileKind::Ha);
        assert_eq!(resolved.boot.data_dir, Some(PathBuf::from("/var/lib/grdr")));
        assert_eq!(resolved.boot.object_store.bucket.as_deref(), Some("other"));
        assert_eq!(
            resolved.boot.object_store.region.as_deref(),
            Some("eu-west-1")
        );
        assert!(resolved.boot.object_store.path_style);
        assert_eq!(resolved.ssl_cert_file, Some(ca_file));
    }

    #[test]
    fn invalid_keys_and_tls_boot_files_fail_preflight_with_coded_errors() {
        for (name, body, expected_code) in [
            (
                "unpaired-tls",
                "[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\n",
                CODE_BOOT_CONFIG_INVALID,
            ),
            (
                "removed-keys-backend",
                "[keys]\nbackend = \"kms\"\n",
                CODE_BOOT_CONFIG_INVALID,
            ),
            (
                "operator-tls-missing-host",
                "[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
                CODE_BOOT_CONFIG_INVALID,
            ),
            (
                "operator-client-ca-without-op-tls",
                "[tls]\noperator_client_ca_file = \"/etc/grdr/tls/op-ca.crt\"\n",
                CODE_BOOT_CONFIG_INVALID,
            ),
            (
                "missing-operator-token-file",
                "[server.operator]\ntoken_file = \"/nonexistent/grdr/operator.token\"\n",
                CODE_BOOT_CONFIG_UNREADABLE,
            ),
            (
                "missing-trust-bundle",
                "[tls]\nca_file = \"/nonexistent/grdr/ca.crt\"\n",
                CODE_BOOT_CONFIG_UNREADABLE,
            ),
            (
                "bad-listen",
                "[server.api]\nlisten = \"not-an-addr\"\n",
                CODE_BOOT_CONFIG_INVALID,
            ),
        ] {
            let path = write_boot_file(name, body);
            let args = parse(&["--config", path.to_str().unwrap()]);
            let err = args.resolve_all(&no_env, None).err().unwrap();
            assert_eq!(err.code, expected_code, "{name}: {}", err.message);
        }
    }

    #[test]
    fn postgres_dsn_value_wins_over_the_referenced_file() {
        let dsn_path = write_boot_file("dsn", "postgres://file\n");
        let path = write_boot_file(
            "dsn-ref",
            &format!(
                "[storage.database]\ndsn_file = {:?}\n",
                dsn_path.to_str().unwrap()
            ),
        );
        let from_file = parse(&["--config", path.to_str().unwrap()]);
        assert_eq!(
            from_file
                .resolve_all(&no_env, None)
                .unwrap()
                .postgres_dsn
                .as_deref()
                .map(String::as_str),
            Some("postgres://file")
        );
        let from_flag = parse(&[
            "--config",
            path.to_str().unwrap(),
            "--postgres-dsn",
            "postgres://flag",
        ]);
        assert_eq!(
            from_flag
                .resolve_all(&no_env, None)
                .unwrap()
                .postgres_dsn
                .as_deref()
                .map(String::as_str),
            Some("postgres://flag")
        );

        let empty_dsn = write_boot_file("dsn-empty", "  \n");
        let empty_cfg = write_boot_file(
            "dsn-empty-ref",
            &format!(
                "[storage.database]\ndsn_file = {:?}\n",
                empty_dsn.to_str().unwrap()
            ),
        );
        let from_empty = parse(&["--config", empty_cfg.to_str().unwrap()]);
        let err = from_empty.resolve_all(&no_env, None).err().unwrap();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);

        let empty_override = parse(&["--config", path.to_str().unwrap(), "--postgres-dsn", " "]);
        let err = empty_override.resolve_all(&no_env, None).err().unwrap();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    }

    #[test]
    fn preflight_rejects_storage_the_selected_profile_cannot_open() {
        for (name, body) in [
            (
                "embedded-bus",
                "[storage.bus]\nurl = \"tls://localhost:4222\"\n",
            ),
            (
                "ha-missing-storage",
                "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\n",
            ),
        ] {
            let path = write_boot_file(name, body);
            let args = parse(&["--config", path.to_str().unwrap(), "--json"]);
            assert_eq!(run_preflight_command(&args), ExitCode::FAILURE);
        }
    }

    #[test]
    fn preflight_validates_outbox_key_file_when_configured() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-preflight-outbox-key-{}", std::process::id()));
        create_private_scratch_dir(&dir);
        let write_key = |name: &str, bytes: &[u8], _mode: u32| -> PathBuf {
            let path = dir.join(name);
            if (_mode & 0o077) == 0 {
                grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&path, bytes).unwrap();
            } else {
                std::fs::write(&path, bytes).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(_mode))
                        .unwrap();
                }
            }
            path
        };

        let valid_key = write_key("valid.key", &[5_u8; 32], 0o400);
        let valid_cfg = write_boot_file(
            "outbox-valid",
            &format!(
                "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\ndata_dir = \"/var/lib/grdr\"\n\n[storage.outbox]\nkey_file = {:?}\n",
                valid_key.to_str().unwrap()
            ),
        );
        let args = parse(&["--config", valid_cfg.to_str().unwrap()]);
        let resolved = args.resolve_all(&no_env, None).unwrap();
        assert_eq!(resolved.boot.outbox_key_file, Some(valid_key.clone()));
        assert!(
            resolved
                .boot
                .validate_storage(DatabaseReferences {
                    runtime: true,
                    operator: true,
                })
                .is_ok()
        );

        let ha_without_key = write_boot_file(
            "ha-no-outbox-key",
            "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\ndata_dir = \"/var/lib/grdr\"\n",
        );
        assert_eq!(
            run_preflight_command(&parse(&[
                "--config",
                ha_without_key.to_str().unwrap(),
                "--postgres-dsn",
                "postgres://grdr@db.example.invalid/grdr?sslmode=verify-full",
                "--operator-postgres-dsn",
                "postgres://grdr_operator@db.example.invalid/grdr?sslmode=verify-full",
                "--json"
            ])),
            ExitCode::FAILURE
        );

        let short_key = write_key("short.key", &[5_u8; 16], 0o400);
        let short_cfg = write_boot_file(
            "outbox-short",
            &format!(
                "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\n\n[storage.outbox]\nkey_file = {:?}\n",
                short_key.to_str().unwrap()
            ),
        );
        let err = parse(&["--config", short_cfg.to_str().unwrap()])
            .resolve_all(&no_env, None)
            .err()
            .unwrap();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);

        let missing_cfg = write_boot_file(
            "outbox-missing",
            "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\n\n[storage.outbox]\nkey_file = \"/nonexistent/grdr/outbox.key\"\n",
        );
        let err = parse(&["--config", missing_cfg.to_str().unwrap()])
            .resolve_all(&no_env, None)
            .err()
            .unwrap();
        assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);

        #[cfg(unix)]
        {
            let link_key = dir.join("symlink.key");
            std::os::unix::fs::symlink(&valid_key, &link_key).unwrap();
            let link_cfg = write_boot_file(
                "outbox-symlink",
                &format!(
                    "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\n\n[storage.outbox]\nkey_file = {:?}\n",
                    link_key.to_str().unwrap()
                ),
            );
            let err = parse(&["--config", link_cfg.to_str().unwrap()])
                .resolve_all(&no_env, None)
                .err()
                .unwrap();
            assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);

            let public_key = write_key("public.key", &[5_u8; 32], 0o644);
            let public_cfg = write_boot_file(
                "outbox-public",
                &format!(
                    "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.internal\"\n\n[storage.outbox]\nkey_file = {:?}\n",
                    public_key.to_str().unwrap()
                ),
            );
            let err = parse(&["--config", public_cfg.to_str().unwrap()])
                .resolve_all(&no_env, None)
                .err()
                .unwrap();
            assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_preflight_target_and_hops_flags_refuse_forbidden_jump() {
        let forbidden = parse(&["--profile", "embedded", "--target", "0.4.0", "--json"]);
        assert_eq!(forbidden.target.as_deref(), Some("0.4.0"));
        assert_eq!(run_preflight_command(&forbidden), ExitCode::FAILURE);

        let stepped = parse(&[
            "--profile",
            "embedded",
            "--target",
            "0.4.0",
            "--hops",
            "0.1.0,0.3.0,0.4.0",
            "--json",
        ]);
        assert_eq!(
            stepped.hops,
            vec!["0.1.0".to_owned(), "0.3.0".to_owned(), "0.4.0".to_owned()]
        );
        // Embedded without --strict yields Warn -> ExitCode::SUCCESS when upgrade-path passes.
        assert_eq!(run_preflight_command(&stepped), ExitCode::SUCCESS);
    }

    #[test]
    fn preflight_args_debug_redacts_dsns() {
        let mut pw_raw = [0u8; 12];
        grdr_crypto::fill_random(&mut pw_raw).unwrap();
        let pw = grdr_crypto::encode_lower_hex(&pw_raw);
        let op_pw = format!("op-{pw}");
        let args = parse(&[
            "--postgres-dsn",
            &format!("postgres://grdr:{pw}@db.example.invalid/grdr?sslmode=verify-full"),
            "--operator-postgres-dsn",
            &format!(
                "postgres://grdr_operator:{op_pw}@db.example.invalid/grdr?sslmode=verify-full"
            ),
        ]);
        let dbg = format!("{args:?}");
        assert!(!dbg.contains(&pw));
        assert!(!dbg.contains(&op_pw));
        assert!(dbg.contains("[REDACTED]"));
    }
}
