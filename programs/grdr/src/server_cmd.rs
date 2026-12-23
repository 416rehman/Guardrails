// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{ArgMatches, Args, Command, FromArgMatches, Subcommand};

use grdr_server_config::BOOT_CONFIG_PATH_ENV;

use crate::airgap::airgap_site_cmd::{SiteServerCommand, handle_site_server_command};
use crate::egress::{EgressComponent, EgressEvalOptions, NetworkMode, run_egress_command};
use crate::server_lake::{LakeCommand, handle_lake_command};
use crate::server_migrate::schema::{SchemaCliOptions, SchemaMode, run_cli_schema_command};
use crate::server_migrate::trust::TargetFlags;
use crate::server_migrate::{CODE_MIGRATE_SOURCE_INVALID, MigrateOptions, run_migrate_command};
use crate::server_preflight::boot::{PreflightArgs, SecretDsn, run_preflight_command};

/// Cluster settings a host exports for every server, which `--schema` does not use. A value
/// read from the environment is ignored with `--schema`; the same value passed as a flag is
/// refused, since it would have no effect.
const IGNORED_WITH_SCHEMA: [&str; 3] = ["nats_url", "outbox_key_file", "operator_postgres_dsn"];

/// The migrate flags, with a flag that `--schema` would ignore refused at parse time.
#[derive(Debug)]
pub struct ServerMigrateArgs(MigrateFlags);

// grdr:allow-s4 Independent clap CLI flags rather than state machine
#[derive(Debug, Args)]
struct MigrateFlags {
    /// The target cluster's boot configuration; its profile, directories, database, bus and
    /// trust anchors are used unless a flag repeats them.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// Apply schema migrations to the database named by --postgres-dsn or --data-dir.
    #[arg(long, default_value_t = false)]
    schema: bool,

    /// With --schema: also apply contract steps that drop forms older releases read.
    #[arg(long, default_value_t = false, requires = "schema")]
    contract: bool,

    /// With --schema: the embedded data directory holding relational.sqlite3.
    #[arg(long, requires = "schema", conflicts_with = "postgres_dsn")]
    data_dir: Option<PathBuf>,

    /// Target profile: `ha` (PostgreSQL) or `distributed` (PostgreSQL and NATS JetStream);
    /// read from --config when omitted.
    #[arg(long, conflicts_with = "schema")]
    to: Option<String>,

    /// The stopped embedded server's data directory.
    #[arg(long, required_unless_present = "schema", conflicts_with = "schema")]
    from_data_dir: Option<PathBuf>,

    /// The cluster's object-store directory (`storage.object_store.dir`). A cluster whose lake is a
    /// bucket takes it from --config.
    #[arg(long, conflicts_with = "schema")]
    target_object_store_dir: Option<PathBuf>,

    /// The cluster's data directory (`server.data_dir`), which holds its keys and state.
    #[arg(long, conflicts_with = "schema")]
    target_data_dir: Option<PathBuf>,

    #[arg(long, env = "GRDR_POSTGRES_DSN", hide_env_values = true)]
    postgres_dsn: Option<SecretDsn>,

    /// The cluster's operator realm DSN (the `grdr_operator` role), which receives the operator
    /// records the migration moves. --schema ignores GRDR_OPERATOR_POSTGRES_DSN, which cluster
    /// hosts set, and refuses the flag.
    #[arg(long, env = "GRDR_OPERATOR_POSTGRES_DSN", hide_env_values = true)]
    operator_postgres_dsn: Option<SecretDsn>,

    /// NATS JetStream URL for `--to distributed`. --schema ignores GRDR_NATS_URL, which
    /// cluster hosts set, and refuses the flag.
    #[arg(long, env = "GRDR_NATS_URL")]
    nats_url: Option<String>,

    /// The cluster's shared outbox key (`storage.outbox.key_file`), which seals the export
    /// destinations and dead letters the migration moves. --schema ignores
    /// GRDR_OUTBOX_KEY_FILE, which cluster hosts set, and refuses the flag.
    #[arg(long, env = "GRDR_OUTBOX_KEY_FILE")]
    outbox_key_file: Option<PathBuf>,

    /// Finish a migration into this database that an earlier run started but did not complete.
    #[arg(long, default_value_t = false, conflicts_with = "schema")]
    resume: bool,

    /// Migration owner DSN when --postgres-dsn identifies the runtime role.
    #[arg(
        long,
        env = "GRDR_SCHEMA_POSTGRES_DSN",
        hide_env_values = true,
        requires = "schema",
        conflicts_with = "data_dir"
    )]
    migration_dsn: Option<SecretDsn>,

    #[arg(long, default_value_t = false)]
    dry_run: bool,

    #[arg(long, default_value_t = false)]
    json: bool,
}

impl FromArgMatches for ServerMigrateArgs {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        refuse_flags_ignored_with_schema(matches)?;
        MigrateFlags::from_arg_matches(matches).map(Self)
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        refuse_flags_ignored_with_schema(matches)?;
        self.0.update_from_arg_matches(matches)
    }
}

impl Args for ServerMigrateArgs {
    fn augment_args(cmd: Command) -> Command {
        MigrateFlags::augment_args(cmd)
    }

    fn augment_args_for_update(cmd: Command) -> Command {
        MigrateFlags::augment_args_for_update(cmd)
    }
}

fn refuse_flags_ignored_with_schema(matches: &ArgMatches) -> Result<(), clap::Error> {
    if !matches.get_flag("schema") {
        return Ok(());
    }
    match IGNORED_WITH_SCHEMA
        .into_iter()
        .find(|id| matches.value_source(id) == Some(ValueSource::CommandLine))
    {
        Some(id) => Err(clap::Error::raw(
            ErrorKind::ArgumentConflict,
            format!(
                "--{} has no effect with --schema; drop it, or run the migration without --schema.
",
                id.replace('_', "-")
            ),
        )),
        None => Ok(()),
    }
}

#[derive(Debug, Subcommand)]
pub enum ServerCommand {
    /// Set up HTTPS and write the files for a new server.
    Init(Box<crate::server_init::InitArgs>),
    /// Inspect effective outbound server egress destinations (empty in isolated mode unless allow-listed).
    Egress {
        #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
        network_mode: NetworkMode,
        #[arg(long, default_value_t = false)]
        isolated: bool,
        #[arg(long = "allow")]
        allow: Vec<String>,
        #[arg(long = "mirror")]
        mirrors: Vec<String>,
        #[arg(long = "sink")]
        sinks: Vec<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate the boot configuration, then run storage, database, bus, and object-store checks.
    Preflight(Box<PreflightArgs>),
    /// Migrate an embedded installation to HA (PostgreSQL + object storage), or with --schema
    /// apply this release's relational schema migrations in place.
    Migrate(Box<ServerMigrateArgs>),
    /// Back up an embedded server's data directory into an encrypted, signed folder.
    Backup(Box<crate::server_backup::BackupArgs>),
    /// Check a backup's signature and sealed files, and with the passphrase every file inside.
    Verify(Box<crate::server_backup::VerifyArgs>),
    /// Rebuild an embedded server's data directory from a backup.
    Restore(Box<crate::server_backup::RestoreArgs>),
    /// Repair an organisation's lake.
    Lake {
        #[command(subcommand)]
        action: LakeCommand,
    },
    #[command(flatten)]
    Site(Box<SiteServerCommand>),
}

pub fn handle_server_command(cmd: ServerCommand) -> ExitCode {
    match cmd {
        ServerCommand::Init(args) => crate::server_init::run(&args),
        ServerCommand::Egress {
            network_mode,
            isolated,
            allow,
            mirrors,
            sinks,
            json,
        } => {
            let mode = if isolated {
                NetworkMode::Isolated
            } else {
                network_mode
            };
            run_egress_command(
                &EgressEvalOptions {
                    component: EgressComponent::Server,
                    network_mode: mode,
                    state_dir: None,
                    allow_patterns: allow,
                    mirrors,
                    update_sources: Vec::new(),
                    endpoints: grdr_wire::install_settings::InstallEndpoints::default(),
                    server_origin: None,
                    export_sinks: sinks,
                    updates_enabled: false,
                },
                json,
            )
        }
        ServerCommand::Preflight(args) => run_preflight_command(&args),
        ServerCommand::Migrate(args) => {
            let MigrateFlags {
                config,
                schema,
                contract,
                data_dir,
                to,
                from_data_dir,
                target_object_store_dir,
                target_data_dir,
                postgres_dsn,
                operator_postgres_dsn,
                nats_url,
                outbox_key_file,
                resume,
                migration_dsn,
                dry_run,
                json,
            } = args.0;
            match (schema, from_data_dir) {
                (true, _) => run_cli_schema_command(
                    &SchemaCliOptions {
                        config: config.as_deref(),
                        postgres_dsn: postgres_dsn.as_ref().map(SecretDsn::as_str),
                        migration_dsn: migration_dsn.as_ref().map(SecretDsn::as_str),
                        data_dir: data_dir.as_deref(),
                        mode: SchemaMode::from_flags(dry_run, contract),
                    },
                    json,
                ),
                (false, Some(from_data_dir)) => {
                    let target = match crate::server_migrate::trust::resolve_target(
                        config.as_deref(),
                        TargetFlags {
                            to,
                            data_dir: target_data_dir,
                            object_store_dir: target_object_store_dir,
                            postgres_dsn,
                            operator_postgres_dsn,
                            nats_url,
                            outbox_key_file,
                        },
                    ) {
                        Ok(target) => target,
                        Err(err) => {
                            eprintln!("{} (next: {})", err, err.next_step);
                            return ExitCode::FAILURE;
                        }
                    };
                    run_migrate_command(
                        &MigrateOptions {
                            to_profile: target.profile.as_deref(),
                            from_data_dir: &from_data_dir,
                            target_data_dir: target.data_dir.as_deref(),
                            target_object_store_dir: target.object_store_dir.as_deref(),
                            target_s3_lake: target.s3_lake.as_ref(),
                            postgres_dsn: target.postgres_dsn.as_deref().map(String::as_str),
                            operator_postgres_dsn: target
                                .operator_postgres_dsn
                                .as_deref()
                                .map(String::as_str),
                            nats_url: target.bus_url.as_deref(),
                            nats_credentials: target.bus_credentials.as_deref().map(String::as_str),
                            ca_pem: target.ca_pem.as_deref(),
                            keys_config: target.keys_config.as_deref(),
                            outbox_key_file: target.outbox_key_file.as_deref(),
                            dry_run,
                            resume,
                        },
                        json,
                    )
                }
                (false, None) => {
                    eprintln!(
                        "{CODE_MIGRATE_SOURCE_INVALID}: `grdr server migrate` needs --schema, or --from-data-dir with the target cluster."
                    );
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Backup(args) => crate::server_backup::run_backup(&args),
        ServerCommand::Verify(args) => crate::server_backup::run_verify(&args),
        ServerCommand::Restore(args) => crate::server_backup::run_restore(&args),
        ServerCommand::Lake { action } => handle_lake_command(action),
        ServerCommand::Site(site) => handle_site_server_command(*site),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use jiff::Timestamp;

    use super::*;
    use crate::server_preflight::{
        CheckOutcome, DiskHeadroomProbe, PgClockProbe, PreflightOptions, S3AddressingStyle,
        build_preflight_report, build_preflight_report_with_probes, check_loopback_test,
        evaluate_disk_headroom_sample, parse_limits_thresholds_test, run_preflight,
        sign_s3_test_headers,
    };

    const MOCK_IO_WINDOW: Duration = Duration::from_secs(15);
    const MOCK_ACCEPT_POLL: Duration = Duration::from_millis(5);

    /// Accepts one connection or gives up after `MOCK_IO_WINDOW`, so a mock thread always ends
    /// even when the code under test never dials it.
    fn accept_within_window(listener: &std::net::TcpListener) -> Option<std::net::TcpStream> {
        listener.set_nonblocking(true).ok()?;
        let deadline = Instant::now() + MOCK_IO_WINDOW;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).ok()?;
                    stream.set_read_timeout(Some(MOCK_IO_WINDOW)).ok()?;
                    stream.set_write_timeout(Some(MOCK_IO_WINDOW)).ok()?;
                    return Some(stream);
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(MOCK_ACCEPT_POLL);
                }
                Err(_) => return None,
            }
        }
    }

    fn ed25519_pkcs8(seed: [u8; 32]) -> Vec<u8> {
        let mut out = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        out.extend_from_slice(&seed);
        out
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else {
            let len_bytes = val.len().to_be_bytes();
            let trimmed: Vec<u8> = len_bytes.into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | (trimmed.len() as u8));
            out.extend_from_slice(&trimmed);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_cn(name: &str) -> Vec<u8> {
        let attr = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0C, name.as_bytes()),
            ]
            .concat(),
        );
        der_tlv(0x30, &der_tlv(0x31, &attr))
    }

    fn der_asn1_time(epoch_s: i64) -> Vec<u8> {
        let ts = Timestamp::from_second(epoch_s).unwrap();
        let dt = jiff::tz::TimeZone::UTC.to_datetime(ts);
        if dt.year() < 2050 {
            let s = format!(
                "{:02}{:02}{:02}{:02}{:02}{:02}Z",
                dt.year() % 100,
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second()
            );
            der_tlv(0x17, s.as_bytes())
        } else {
            let s = format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}Z",
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second()
            );
            der_tlv(0x18, s.as_bytes())
        }
    }

    fn encode_b64_pem(der: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    }

    struct TestPki {
        ca_der: Vec<u8>,
        leaf_der: Vec<u8>,
        leaf_pkcs8: Vec<u8>,
        ca_pem: String,
        chain_pem: String,
    }

    fn make_test_pki(
        now_s: i64,
        leaf_days_valid: i64,
        san_ip: [u8; 4],
        san_dns: &str,
        server_eku: bool,
    ) -> TestPki {
        use rustls::SignatureScheme;
        use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let mut ca_seed = [0u8; 32];
        let mut leaf_seed = [0u8; 32];
        grdr_crypto::fill_random(&mut ca_seed).unwrap();
        grdr_crypto::fill_random(&mut leaf_seed).unwrap();
        let ca_pkcs8 = ed25519_pkcs8(ca_seed);
        let leaf_pkcs8 = ed25519_pkcs8(leaf_seed);
        let ca_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(ca_pkcs8)).unwrap();
        let leaf_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(leaf_pkcs8.clone())).unwrap();
        let ca_spki = ca_key.public_key().unwrap().to_vec();
        let leaf_spki = leaf_key.public_key().unwrap().to_vec();
        let ed_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2B, 0x65, 0x70]));
        let ca_dn = der_cn("Guardrails Test CA");
        let leaf_dn = der_cn("Guardrails Test Server");

        let ca_bc = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x01, &[0xFF]))),
            ]
            .concat(),
        );
        let ca_ku = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x06])),
            ]
            .concat(),
        );
        let ca_validity = der_tlv(
            0x30,
            &[
                der_asn1_time(now_s - 86_400),
                der_asn1_time(now_s + 365 * 86_400),
            ]
            .concat(),
        );
        let ca_tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                ed_alg.clone(),
                ca_dn.clone(),
                ca_validity,
                ca_dn.clone(),
                ca_spki,
                der_tlv(0xA3, &der_tlv(0x30, &[ca_bc, ca_ku].concat())),
            ]
            .concat(),
        );
        let ca_sig = ca_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .unwrap()
            .sign(&ca_tbs)
            .unwrap();
        let mut ca_bit = vec![0x00];
        ca_bit.extend_from_slice(&ca_sig);
        let ca_der = der_tlv(
            0x30,
            &[ca_tbs, ed_alg.clone(), der_tlv(0x03, &ca_bit)].concat(),
        );

        let leaf_bc = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &[])),
            ]
            .concat(),
        );
        let eku_oid: &[u8] = if server_eku {
            &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
        } else {
            &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
        };
        let leaf_eku = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x25]),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x06, eku_oid))),
            ]
            .concat(),
        );
        let leaf_san = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x11]),
                der_tlv(
                    0x04,
                    &der_tlv(
                        0x30,
                        &[der_tlv(0x82, san_dns.as_bytes()), der_tlv(0x87, &san_ip)].concat(),
                    ),
                ),
            ]
            .concat(),
        );
        let leaf_ku = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])),
            ]
            .concat(),
        );
        let leaf_validity = der_tlv(
            0x30,
            &[
                der_asn1_time(now_s - 86_400),
                der_asn1_time(now_s + leaf_days_valid * 86_400),
            ]
            .concat(),
        );
        let leaf_tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[2]),
                ed_alg.clone(),
                ca_dn,
                leaf_validity,
                leaf_dn,
                leaf_spki,
                der_tlv(
                    0xA3,
                    &der_tlv(0x30, &[leaf_bc, leaf_ku, leaf_eku, leaf_san].concat()),
                ),
            ]
            .concat(),
        );
        let leaf_sig = ca_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .unwrap()
            .sign(&leaf_tbs)
            .unwrap();
        let mut leaf_bit = vec![0x00];
        leaf_bit.extend_from_slice(&leaf_sig);
        let leaf_der = der_tlv(0x30, &[leaf_tbs, ed_alg, der_tlv(0x03, &leaf_bit)].concat());

        let ca_pem = encode_b64_pem(&ca_der);
        let leaf_pem = encode_b64_pem(&leaf_der);
        TestPki {
            ca_der,
            leaf_der,
            leaf_pkcs8,
            chain_pem: format!("{leaf_pem}{ca_pem}"),
            ca_pem,
        }
    }

    struct ChainOpts {
        tamper_intermediate: bool,
        tamper_root: bool,
        root_expired: bool,
        root_path_len: Option<u8>,
        ca_key_cert_sign: bool,
    }

    fn make_three_cert_chain_opts(
        now_s: i64,
        opts: ChainOpts,
    ) -> (String, Vec<u8>, Vec<u8>, Vec<u8>) {
        use rustls::SignatureScheme;
        use rustls::crypto::aws_lc_rs::sign::any_eddsa_type;
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let mut root_seed = [0u8; 32];
        let mut int_seed = [0u8; 32];
        let mut leaf_seed = [0u8; 32];
        grdr_crypto::fill_random(&mut root_seed).unwrap();
        grdr_crypto::fill_random(&mut int_seed).unwrap();
        grdr_crypto::fill_random(&mut leaf_seed).unwrap();
        let root_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(ed25519_pkcs8(root_seed))).unwrap();
        let int_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(ed25519_pkcs8(int_seed))).unwrap();
        let leaf_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(ed25519_pkcs8(leaf_seed))).unwrap();
        let ed_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2B, 0x65, 0x70]));
        let root_dn = der_cn("Guardrails Root CA");
        let int_dn = der_cn("Guardrails Intermediate CA");
        let leaf_dn = der_cn("Guardrails Chain Leaf");
        let root_bc_inner = match opts.root_path_len {
            Some(plen) => [der_tlv(0x01, &[0xFF]), der_tlv(0x02, &[plen])].concat(),
            None => der_tlv(0x01, &[0xFF]),
        };
        let root_bc = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &root_bc_inner)),
            ]
            .concat(),
        );
        let int_bc = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x01, &[0xFF]))),
            ]
            .concat(),
        );
        let ku_bits: &[u8] = if opts.ca_key_cert_sign {
            &[0x01, 0x06]
        } else {
            &[0x07, 0x80]
        };
        let ca_ku = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x03, ku_bits)),
            ]
            .concat(),
        );
        let root_validity = if opts.root_expired {
            der_tlv(
                0x30,
                &[
                    der_asn1_time(now_s - 20 * 86_400),
                    der_asn1_time(now_s - 86_400),
                ]
                .concat(),
            )
        } else {
            der_tlv(
                0x30,
                &[
                    der_asn1_time(now_s - 86_400),
                    der_asn1_time(now_s + 90 * 86_400),
                ]
                .concat(),
            )
        };
        let validity = der_tlv(
            0x30,
            &[
                der_asn1_time(now_s - 86_400),
                der_asn1_time(now_s + 90 * 86_400),
            ]
            .concat(),
        );
        let root_tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                ed_alg.clone(),
                root_dn.clone(),
                root_validity,
                root_dn.clone(),
                root_key.public_key().unwrap().to_vec(),
                der_tlv(0xA3, &der_tlv(0x30, &[root_bc, ca_ku.clone()].concat())),
            ]
            .concat(),
        );
        let mut root_sig = root_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .unwrap()
            .sign(&root_tbs)
            .unwrap();
        if opts.tamper_root {
            root_sig[0] ^= 0xFF;
        }
        let mut root_bit = vec![0x00];
        root_bit.extend_from_slice(&root_sig);
        let root_der = der_tlv(
            0x30,
            &[root_tbs, ed_alg.clone(), der_tlv(0x03, &root_bit)].concat(),
        );

        let int_tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[2]),
                ed_alg.clone(),
                root_dn,
                validity.clone(),
                int_dn.clone(),
                int_key.public_key().unwrap().to_vec(),
                der_tlv(0xA3, &der_tlv(0x30, &[int_bc, ca_ku].concat())),
            ]
            .concat(),
        );
        let mut int_sig = root_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .unwrap()
            .sign(&int_tbs)
            .unwrap();
        if opts.tamper_intermediate {
            int_sig[0] ^= 0xFF;
        }
        let mut int_bit = vec![0x00];
        int_bit.extend_from_slice(&int_sig);
        let int_der = der_tlv(
            0x30,
            &[int_tbs, ed_alg.clone(), der_tlv(0x03, &int_bit)].concat(),
        );

        let leaf_bc = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x13]),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &[])),
            ]
            .concat(),
        );
        let leaf_eku = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x25]),
                der_tlv(
                    0x04,
                    &der_tlv(
                        0x30,
                        &der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
                    ),
                ),
            ]
            .concat(),
        );
        let leaf_san = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x1D, 0x11]),
                der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x82, b"localhost"))),
            ]
            .concat(),
        );
        let leaf_tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[3]),
                ed_alg.clone(),
                int_dn,
                validity,
                leaf_dn,
                leaf_key.public_key().unwrap().to_vec(),
                der_tlv(
                    0xA3,
                    &der_tlv(0x30, &[leaf_bc, leaf_eku, leaf_san].concat()),
                ),
            ]
            .concat(),
        );
        let leaf_sig = int_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .unwrap()
            .sign(&leaf_tbs)
            .unwrap();
        let mut leaf_bit = vec![0x00];
        leaf_bit.extend_from_slice(&leaf_sig);
        let leaf_der = der_tlv(0x30, &[leaf_tbs, ed_alg, der_tlv(0x03, &leaf_bit)].concat());

        let leaf_pem = encode_b64_pem(&leaf_der);
        (leaf_pem, leaf_der, int_der, root_der)
    }

    fn make_three_cert_chain_parts(now_s: i64, tamper_intermediate: bool) -> (String, Vec<u8>) {
        let (leaf_pem, _leaf_der, int_der, root_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate,
                tamper_root: false,
                root_expired: false,
                root_path_len: None,
                ca_key_cert_sign: true,
            },
        );
        let fullchain = format!("{leaf_pem}{}", encode_b64_pem(&int_der));
        (fullchain, root_der)
    }

    fn make_three_cert_chain_pem(now_s: i64, tamper_intermediate: bool) -> String {
        let (fullchain, root_der) = make_three_cert_chain_parts(now_s, tamper_intermediate);
        format!("{fullchain}{}", encode_b64_pem(&root_der))
    }

    fn tls_server_cfg(pki: &TestPki) -> std::sync::Arc<rustls::ServerConfig> {
        use rustls::crypto::aws_lc_rs::default_provider;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let provider = std::sync::Arc::new(default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(pki.leaf_der.clone()),
                    CertificateDer::from(pki.ca_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_pkcs8.clone())),
            )
            .unwrap();
        std::sync::Arc::new(cfg)
    }

    fn accept_pg_ssl_connection(
        listener: &std::net::TcpListener,
        srv_cfg: std::sync::Arc<rustls::ServerConfig>,
    ) -> Option<(std::net::TcpStream, rustls::ServerConnection)> {
        use std::io::{Read, Write};
        for _ in 0..4 {
            let mut tcp = accept_within_window(listener)?;
            let mut hdr = [0u8; 8];
            if tcp.read_exact(&mut hdr).is_err() {
                continue;
            }
            if hdr.get(4..8) != Some(&[0x04, 0xD2, 0x16, 0x2F]) {
                continue;
            }
            tcp.write_all(b"S").ok()?;
            let mut tls_srv = rustls::ServerConnection::new(srv_cfg).ok()?;
            while tls_srv.is_handshaking() {
                tls_srv.complete_io(&mut tcp).ok()?;
            }
            return Some((tcp, tls_srv));
        }
        None
    }

    fn serve_fresh_pg(
        listener: &std::net::TcpListener,
        server: std::sync::Arc<rustls::ServerConfig>,
    ) {
        use std::io::{Read, Write};

        let (mut tcp, mut tls) = accept_pg_ssl_connection(listener, server).unwrap();
        let mut io = rustls::Stream::new(&mut tls, &mut tcp);
        let mut header = [0; 4];
        io.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes(header) as usize;
        io.read_exact(&mut vec![0; len.saturating_sub(4)]).unwrap();
        io.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
            .unwrap();
        io.flush().unwrap();
        serve_pg_version(&mut io);
        serve_empty_pg_ledger(&mut io);
        serve_pg_pairing(&mut io, &["guardrails", "public", "16384", "grdr", "grdr"]);
        read_pg_terminate(&mut io);
    }

    fn serve_operator_pg(
        listener: &std::net::TcpListener,
        server: std::sync::Arc<rustls::ServerConfig>,
    ) {
        use std::io::{Read, Write};

        let (mut tcp, mut tls) = accept_pg_ssl_connection(listener, server).unwrap();
        let mut io = rustls::Stream::new(&mut tls, &mut tcp);
        let mut header = [0; 4];
        io.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes(header) as usize;
        io.read_exact(&mut vec![0; len.saturating_sub(4)]).unwrap();
        io.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
            .unwrap();
        io.flush().unwrap();
        loop {
            let mut qhdr = [0; 5];
            if io.read_exact(&mut qhdr).is_err() {
                break;
            }
            if qhdr[0] == b'X' {
                break;
            }
            assert_eq!(qhdr[0], b'Q');
            let qlen = u32::from_be_bytes(qhdr[1..].try_into().unwrap()) as usize;
            let mut query = vec![0; qlen.saturating_sub(4)];
            io.read_exact(&mut query).unwrap();
            let sql = std::str::from_utf8(&query).unwrap();
            if sql.contains("pg_roles AS target_role") {
                write_pg_row(&mut io, &["true"]);
            } else if sql.contains("current_database()") {
                write_pg_row(
                    &mut io,
                    &[
                        "guardrails",
                        "public",
                        "16384",
                        "grdr_operator",
                        "grdr_operator",
                    ],
                );
            }
            io.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
            io.flush().unwrap();
        }
    }

    fn write_pg_row(io: &mut (impl std::io::Read + std::io::Write), cells: &[&str]) {
        let mut body = Vec::new();
        body.extend_from_slice(&(cells.len() as u16).to_be_bytes());
        for cell in cells {
            body.extend_from_slice(&(cell.len() as i32).to_be_bytes());
            body.extend_from_slice(cell.as_bytes());
        }
        let len = (4usize.saturating_add(body.len())) as u32;
        io.write_all(b"D").unwrap();
        io.write_all(&len.to_be_bytes()).unwrap();
        io.write_all(&body).unwrap();
    }

    fn serve_pg_pairing(io: &mut (impl std::io::Read + std::io::Write), cells: &[&str]) {
        let mut header = [0; 5];
        io.read_exact(&mut header).unwrap();
        assert_eq!(header[0], b'Q');
        let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let mut query = vec![0; len.saturating_sub(4)];
        io.read_exact(&mut query).unwrap();
        assert!(
            std::str::from_utf8(&query)
                .unwrap()
                .contains("current_database()")
        );
        write_pg_row(io, cells);
        io.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
        io.flush().unwrap();
    }

    fn serve_pg_version(io: &mut (impl std::io::Read + std::io::Write)) {
        let mut header = [0; 5];
        io.read_exact(&mut header).unwrap();
        assert_eq!(header[0], b'Q');
        let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let mut query = vec![0; len.saturating_sub(4)];
        io.read_exact(&mut query).unwrap();
        assert!(
            std::str::from_utf8(&query)
                .unwrap()
                .contains("server_version_num")
        );
        io.write_all(&[
            b'D', 0, 0, 0, 16, 0, 1, 0, 0, 0, 6, b'1', b'8', b'0', b'0', b'0', b'4', b'Z', 0, 0, 0,
            5, b'I',
        ])
        .unwrap();
        io.flush().unwrap();
        serve_no_pg_import(io);
    }

    /// Answers the unfinished-import probe with no lease holder.
    fn serve_no_pg_import(io: &mut (impl std::io::Read + std::io::Write)) {
        let mut header = [0; 5];
        io.read_exact(&mut header).unwrap();
        assert_eq!(header[0], b'Q');
        let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let mut query = vec![0; len.saturating_sub(4)];
        io.read_exact(&mut query).unwrap();
        assert!(
            std::str::from_utf8(&query)
                .unwrap()
                .contains("grdr_job_lease")
        );
        io.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
        io.flush().unwrap();
    }

    fn serve_empty_pg_ledger(io: &mut (impl std::io::Read + std::io::Write)) {
        let mut header = [0; 5];
        io.read_exact(&mut header).unwrap();
        assert_eq!(header[0], b'Q');
        let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        let mut query = vec![0; len.saturating_sub(4)];
        io.read_exact(&mut query).unwrap();
        assert!(
            std::str::from_utf8(&query)
                .unwrap()
                .contains("to_regclass('schema_migrations')")
        );
        io.write_all(&[
            b'D', 0, 0, 0, 15, 0, 1, 0, 0, 0, 5, b'f', b'a', b'l', b's', b'e', b'Z', 0, 0, 0, 5,
            b'I',
        ])
        .unwrap();
        io.flush().unwrap();
    }

    fn read_pg_terminate(io: &mut impl std::io::Read) {
        let mut header = [0; 5];
        io.read_exact(&mut header).unwrap();
        assert_eq!(header[0], b'X');
    }

    /// clap treats a value from the environment as explicit, so a setting cluster hosts
    /// export must never conflict with --schema, or the upgrade step fails on every host.
    #[test]
    fn migrate_settings_read_from_the_environment_never_conflict_with_schema() {
        use clap::Args as _;
        let mut cmd = ServerMigrateArgs::augment_args(clap::Command::new("migrate"));
        cmd.build();
        let schema = cmd
            .get_arguments()
            .find(|arg| arg.get_id() == "schema")
            .unwrap()
            .clone();
        let from_env: Vec<_> = cmd
            .get_arguments()
            .filter(|arg| arg.get_env().is_some())
            .collect();
        assert!(from_env.iter().any(|arg| arg.get_id() == "outbox_key_file"));
        for arg in from_env {
            let conflicts_schema = cmd
                .get_arg_conflicts_with(arg)
                .iter()
                .chain(cmd.get_arg_conflicts_with(&schema).iter())
                .any(|other| other.get_id() == "schema" || other.get_id() == arg.get_id());
            assert!(
                !conflicts_schema,
                "--{} conflicts with --schema",
                arg.get_id()
            );
        }
    }

    /// `PATH` stands in for the cluster host's environment: every test host sets it.
    #[test]
    fn schema_ignores_cluster_settings_from_the_environment_but_refuses_them_as_flags() {
        let mut cmd = ServerMigrateArgs::augment_args(Command::new("migrate"));
        for id in IGNORED_WITH_SCHEMA {
            cmd = cmd.mut_arg(id, |arg| arg.env("PATH"));
        }
        let from_env = cmd
            .clone()
            .try_get_matches_from(["migrate", "--schema"])
            .unwrap();
        for id in IGNORED_WITH_SCHEMA {
            assert_eq!(from_env.value_source(id), Some(ValueSource::EnvVariable));
        }
        assert!(ServerMigrateArgs::from_arg_matches(&from_env).is_ok());

        for (flag, value) in [
            ("--outbox-key-file", "outbox.key"),
            ("--nats-url", "nats://bus:4222"),
            (
                "--operator-postgres-dsn",
                "postgres://grdr_operator@db/grdr",
            ),
        ] {
            let explicit = cmd
                .clone()
                .try_get_matches_from(["migrate", "--schema", flag, value])
                .unwrap();
            let err = ServerMigrateArgs::from_arg_matches(&explicit).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
            assert!(err.to_string().contains(flag), "{err}");
        }
        let without_schema = cmd
            .try_get_matches_from(["migrate", "--from-data-dir", "data", "--nats-url", "x"])
            .unwrap();
        assert!(ServerMigrateArgs::from_arg_matches(&without_schema).is_ok());
    }

    #[test]
    fn server_preflight_validates_all_profiles() {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let base =
            std::env::temp_dir().join(format!("grdr-pf-prof-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        let obj_dir = base.join("objects");
        std::fs::create_dir_all(&obj_dir).unwrap();

        let pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let ca_path = base.join("ca.pem");
        std::fs::write(&ca_path, &pki.ca_pem).unwrap();

        let embedded = build_preflight_report(&PreflightOptions::for_profile("embedded"));
        assert_eq!(embedded.overall, CheckOutcome::Warn);

        let strict_code = run_preflight(&PreflightOptions::for_profile("embedded"), true, true);
        assert_eq!(strict_code, ExitCode::FAILURE);

        let ha_bad = build_preflight_report(&PreflightOptions::for_profile("ha"));
        assert_eq!(ha_bad.overall, CheckOutcome::Fail);

        let mut dist_opts = PreflightOptions::for_profile("distributed");
        dist_opts.postgres_dsn =
            Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
        dist_opts.operator_postgres_dsn =
            Some("postgres://grdr_operator@pg.example.test:5432/guardrails?sslmode=verify-full");
        dist_opts.nats_url = Some("tls://nats.example.test:4222");
        dist_opts.object_store_dir = Some(&obj_dir);
        let dist_ok = build_preflight_report(&dist_opts);
        assert_eq!(dist_ok.overall, CheckOutcome::Pass, "{:?}", dist_ok.checks);

        let mut missing_op = PreflightOptions::for_profile("ha");
        missing_op.postgres_dsn =
            Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
        missing_op.object_store_dir = Some(&obj_dir);
        let missing_op_rep = build_preflight_report(&missing_op);
        assert_eq!(missing_op_rep.overall, CheckOutcome::Fail);
        assert!(missing_op_rep.checks.iter().any(|c| {
            c.id.as_deref() == Some("PF-06")
                && c.name == "postgres_operator_dsn"
                && c.outcome == CheckOutcome::Fail
        }));

        // Plain nats:// and non-verify-full sslmodes (require/verify-ca/prefer) must Fail.
        for bad_ssl in ["disable", "prefer", "require", "verify-ca"] {
            let dsn = format!("postgres://grdr@pg.example.test:5432/guardrails?sslmode={bad_ssl}");
            let mut opts = PreflightOptions::for_profile("ha");
            opts.postgres_dsn = Some(&dsn);
            opts.object_store_dir = Some(&obj_dir);
            let rep = build_preflight_report(&opts);
            assert_eq!(
                rep.overall,
                CheckOutcome::Fail,
                "expected Fail for {bad_ssl}"
            );
        }
        let mut plain_nats = PreflightOptions::for_profile("distributed");
        plain_nats.postgres_dsn =
            Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
        plain_nats.nats_url = Some("nats://127.0.0.1:4222");
        plain_nats.object_store_dir = Some(&obj_dir);
        assert_eq!(
            build_preflight_report(&plain_nats).overall,
            CheckOutcome::Fail
        );

        // Real rustls TLS handshake tests on both PG SSLRequest and NATS tls://.
        let srv_cfg = tls_server_cfg(&pki);
        let pg_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pg_addr = pg_listener.local_addr().unwrap();
        let srv_cfg_pg = srv_cfg.clone();
        let srv_cfg_op = srv_cfg.clone();
        let pg_listener_op = pg_listener.try_clone().unwrap();
        let pg_thread = std::thread::spawn(move || {
            serve_fresh_pg(&pg_listener, srv_cfg_pg);
            serve_operator_pg(&pg_listener_op, srv_cfg_op);
        });

        let nats_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nats_addr = nats_listener.local_addr().unwrap();
        let seed = grdr_bus_nats::encode_user_seed(&[17; 32]);
        let expected_nkey = grdr_bus_nats::public_nkey_from_seed(&seed).unwrap();
        let credentials =
            format!("-----BEGIN USER NKEY SEED-----\n{seed}\n------END USER NKEY SEED------\n");
        let nats_thread = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let mut tcp = accept_within_window(&nats_listener).unwrap();
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(6)))
                .unwrap();
            let mut tls_srv = rustls::ServerConnection::new(srv_cfg).unwrap();
            while tls_srv.is_handshaking() {
                tls_srv.complete_io(&mut tcp).unwrap();
            }
            let stream = rustls::Stream::new(&mut tls_srv, &mut tcp);
            let mut stream = BufReader::new(stream);
            stream
                .get_mut()
                .write_all(b"INFO {\"server_id\":\"test\",\"version\":\"2.15.2\",\"jetstream\":true,\"auth_required\":true,\"nonce\":\"test-challenge\"}\r\n")
                .unwrap();
            stream.get_mut().flush().unwrap();
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            let connect: serde_json::Value =
                serde_json::from_str(line.strip_prefix("CONNECT ").unwrap()).unwrap();
            assert_eq!(connect["nkey"], expected_nkey);
            assert!(connect["sig"].as_str().is_some_and(|sig| !sig.is_empty()));
            line.clear();
            stream.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), "PING");
            stream.get_mut().write_all(b"PONG\r\n").unwrap();
            stream.get_mut().flush().unwrap();
            // Answer the JetStream account-info request the readiness check sends.
            line.clear();
            stream.read_line(&mut line).unwrap();
            let sid = line.split_whitespace().nth(2).unwrap().to_string();
            for expected in ["UNSUB", "PUB $JS.API.INFO"] {
                line.clear();
                stream.read_line(&mut line).unwrap();
                assert!(line.starts_with(expected), "{line}");
            }
            let inbox = line.split_whitespace().nth(2).unwrap().to_string();
            line.clear();
            stream.read_line(&mut line).unwrap();
            let info = br#"{"streams":0,"consumers":0,"limits":{"max_storage":-1}}"#;
            let frame = format!("MSG {inbox} {sid} {}\r\n", info.len());
            stream.get_mut().write_all(frame.as_bytes()).unwrap();
            stream.get_mut().write_all(info).unwrap();
            stream.get_mut().write_all(b"\r\n").unwrap();
            stream.get_mut().flush().unwrap();
        });

        let live_pg = format!("postgres://grdr@{pg_addr}/guardrails?sslmode=verify-full");
        let live_op_pg =
            format!("postgres://grdr_operator@{pg_addr}/guardrails?sslmode=verify-full");
        let live_nats = format!("tls://{nats_addr}");
        let certs = vec![ca_path];
        let mut live_opts = PreflightOptions::for_profile("distributed");
        live_opts.postgres_dsn = Some(&live_pg);
        live_opts.operator_postgres_dsn = Some(&live_op_pg);
        live_opts.nats_url = Some(&live_nats);
        live_opts.nats_credentials = Some(&credentials);
        live_opts.object_store_dir = Some(&obj_dir);
        live_opts.cert_files = &certs;
        live_opts.boot_ca_pem = Some(&pki.ca_pem);
        let live_ok = build_preflight_report_with_probes(&live_opts, true);
        let _ = pg_thread.join();
        let _ = nats_thread.join();
        assert_eq!(live_ok.overall, CheckOutcome::Pass, "{:?}", live_ok.checks);
        assert!(live_ok.checks.iter().any(|c| {
            c.name == "relational_schema"
                && c.outcome == CheckOutcome::Pass
                && c.detail.contains("Pending: 0001_expand_core_tables")
        }));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn server_preflight_enforces_lifecycle_upgrade_path_and_hops() {
        let mut allowed = PreflightOptions::for_profile("embedded");
        allowed.target_version = Some("0.3.0");
        let rep_ok = build_preflight_report(&allowed);
        assert!(
            rep_ok
                .checks
                .iter()
                .any(|c| { c.name == "compat_upgrade_path" && c.outcome == CheckOutcome::Pass }),
            "{:?}",
            rep_ok.checks
        );

        let mut forbidden = PreflightOptions::for_profile("embedded");
        forbidden.target_version = Some("0.4.0");
        let rep_bad = build_preflight_report(&forbidden);
        assert_eq!(rep_bad.overall, CheckOutcome::Fail);
        let jump_chk = rep_bad
            .checks
            .iter()
            .find(|c| c.name == "compat_upgrade_path")
            .expect("compat_upgrade_path check present");
        assert_eq!(jump_chk.outcome, CheckOutcome::Fail);
        assert_eq!(jump_chk.code.as_deref(), Some("GRDR-COMPAT-0004"));
        assert!(
            jump_chk
                .remedy
                .as_deref()
                .is_some_and(|r| r.contains("0.1.0 -> 0.3.0 -> 0.4.0")),
            "{jump_chk:?}"
        );

        let hops = vec!["0.1.0".to_owned(), "0.3.0".to_owned(), "0.4.0".to_owned()];
        let mut stepped = PreflightOptions::for_profile("embedded");
        stepped.target_version = Some("0.4.0");
        stepped.upgrade_hops = &hops;
        let rep_hops = build_preflight_report(&stepped);
        assert!(
            rep_hops
                .checks
                .iter()
                .any(|c| { c.name == "compat_upgrade_path" && c.outcome == CheckOutcome::Pass }),
            "{:?}",
            rep_hops.checks
        );

        let mut bad_rollback = PreflightOptions::for_profile("embedded");
        bad_rollback.from_version = Some("0.4.0");
        bad_rollback.target_version = Some("0.2.0");
        let rep_rb = build_preflight_report(&bad_rollback);
        assert_eq!(rep_rb.overall, CheckOutcome::Fail);
    }

    fn spawn_s3_mock(
        tls: std::sync::Arc<rustls::ServerConfig>,
        requests: usize,
        date_hdr: Option<String>,
        (versioning_status, versioning_body): (u16, &'static str),
        lifecycle_status: u16,
        lifecycle_body: &'static str,
        object_lock_body: &'static str,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen_headers = Vec::new();
            for _ in 0..requests {
                let Some(tcp) = accept_within_window(&listener) else {
                    break;
                };
                let Ok(conn) = rustls::ServerConnection::new(std::sync::Arc::clone(&tls)) else {
                    break;
                };
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen_headers.push(req.clone());
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("HEAD ") {
                    ("200 OK", "")
                } else if first_line.contains("?versioning") {
                    let st = if versioning_status == 200 {
                        "200 OK"
                    } else if versioning_status == 403 {
                        "403 Forbidden"
                    } else {
                        "404 Not Found"
                    };
                    (st, versioning_body)
                } else if first_line.contains("?lifecycle") {
                    let st = if lifecycle_status == 200 {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    (st, lifecycle_body)
                } else if first_line.contains("?object-lock") {
                    ("200 OK", object_lock_body)
                } else {
                    ("200 OK", "<ListAllMyBucketsResult/>")
                };
                let date_line = date_hdr
                    .as_ref()
                    .map(|d| format!("Date: {d}\r\n"))
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{date_line}Content-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
            seen_headers
        });
        (addr, handle)
    }

    fn fmt_http_date_utc(epoch_s: i64) -> String {
        const WDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let ts = Timestamp::from_second(epoch_s).unwrap();
        let dt = jiff::tz::TimeZone::UTC.to_datetime(ts);
        let wd = WDAYS[dt.weekday().to_monday_zero_offset() as usize];
        let mo = MONTHS[(dt.month() as usize) - 1];
        format!(
            "{wd}, {:02} {mo} {:04} {:02}:{:02}:{:02} +0000",
            dt.day(),
            dt.year(),
            dt.hour(),
            dt.minute(),
            dt.second()
        )
    }

    #[test]
    fn server_preflight_s3_object_lock_lifecycle_and_http_skew() {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let ok_date = fmt_http_date_utc(now_s);

        // AWS SigV4 header calculation produces valid AWS4-HMAC-SHA256 Authorization.
        let mut ak_raw = [0u8; 10];
        let mut sk_raw = [0u8; 20];
        grdr_crypto::fill_random(&mut ak_raw).unwrap();
        grdr_crypto::fill_random(&mut sk_raw).unwrap();
        let test_ak = format!("TESTKEY{}", grdr_crypto::encode_lower_hex(&ak_raw));
        let test_sk = grdr_crypto::encode_lower_hex(&sk_raw);
        let sig_hdrs = sign_s3_test_headers(
            "GET",
            "https://s3.us-east-1.amazonaws.com/grdr-backup?object-lock",
            &test_ak,
            &test_sk,
            "us-east-1",
            1_700_000_000,
        )
        .unwrap();
        let expected_prefix = format!(
            "AWS4-HMAC-SHA256 Credential={test_ak}/20231114/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        );
        assert!(
            sig_hdrs
                .iter()
                .any(|(k, v)| k == "Authorization" && v.starts_with(&expected_prefix))
        );

        // Reject userinfo, non-loopback http://, and [::1]@attacker.example bypasses.
        assert!(!check_loopback_test("[::1]@attacker.example"));
        assert!(check_loopback_test("[::1]:8333"));
        assert!(check_loopback_test("127.0.0.1:8333"));
        for bad_s3_url in [
            "http://s3.example.com",
            "https://user:pass@s3.example.com",
            "http://[::1]@attacker.example:8333",
            "https://s3.example.com?foo=bar",
        ] {
            let mut uopts = PreflightOptions::for_profile("ha");
            uopts.postgres_dsn =
                Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
            uopts.object_store_endpoint = Some(bad_s3_url);
            uopts.object_store_bucket = Some("grdr-lake");
            uopts.backup_bucket = Some("grdr-backup");
            let urep = build_preflight_report(&uopts);
            assert_eq!(urep.overall, CheckOutcome::Fail, "must reject {bad_s3_url}");
        }

        let base =
            std::env::temp_dir().join(format!("grdr-pf-s3-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let ca_path = base.join("ca.pem");
        std::fs::write(&ca_path, &pki.ca_pem).unwrap();

        let srv_cfg = tls_server_cfg(&pki);
        let srv_cfg_op = srv_cfg.clone();
        let pg_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pg_listener_op = pg_listener.try_clone().unwrap();
        let pg_addr = pg_listener.local_addr().unwrap();
        let pg_thread = std::thread::spawn(move || {
            serve_fresh_pg(&pg_listener, srv_cfg);
            serve_operator_pg(&pg_listener_op, srv_cfg_op);
        });
        let pg_dsn = format!("postgres://grdr@{pg_addr}/guardrails?sslmode=verify-full");
        let op_pg_dsn =
            format!("postgres://grdr_operator@{pg_addr}/guardrails?sslmode=verify-full");

        let (s3_addr, s3_ok_thread) = spawn_s3_mock(
            tls_server_cfg(&pki),
            5,
            Some(ok_date.clone()),
            (
                200,
                "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            ),
            200,
            "<LifecycleConfiguration><Rule><ID>r1</ID><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>35</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>",
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>35</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
        );
        let endpoint = format!("https://{s3_addr}");
        let certs = vec![ca_path];
        let mut ok_opts = PreflightOptions::for_profile("ha");
        ok_opts.postgres_dsn = Some(&pg_dsn);
        ok_opts.operator_postgres_dsn = Some(&op_pg_dsn);
        ok_opts.boot_ca_pem = Some(&pki.ca_pem);
        ok_opts.object_store_endpoint = Some(&endpoint);
        ok_opts.object_store_bucket = Some("grdr-lake");
        ok_opts.backup_bucket = Some("grdr-backup");
        ok_opts.object_store_addressing = S3AddressingStyle::PathStyle;
        ok_opts.cert_files = &certs;
        let ok_rep = build_preflight_report_with_probes(&ok_opts, true);
        let _ = s3_ok_thread.join();
        let _ = pg_thread.join();
        // The data-plane probe writes real objects, so it runs only on request; the
        // grdr-blob probe tests cover it against a versioned bucket.
        let (data_plane, rest): (Vec<_>, Vec<_>) = ok_rep
            .checks
            .iter()
            .partition(|c| c.name == "object_store_data_plane");
        assert!(
            rest.iter().all(|c| c.outcome == CheckOutcome::Pass),
            "{:?}",
            ok_rep.checks
        );
        assert!(
            data_plane.iter().any(|c| c.outcome == CheckOutcome::Warn
                && c.code.as_deref() == Some("GRDR-PREFLIGHT-0003")),
            "{:?}",
            ok_rep.checks
        );
        let mut data_opts = PreflightOptions::for_profile("ha");
        data_opts.object_store_endpoint = Some(&endpoint);
        data_opts.object_store_bucket = Some("grdr-lake");
        data_opts.object_store_data_probe = crate::server_preflight::ObjectStoreDataProbe::Run;
        let data_rep = build_preflight_report_with_probes(&data_opts, true);
        assert!(
            data_rep
                .checks
                .iter()
                .any(|c| c.name == "object_store_data_plane"
                    && c.outcome == CheckOutcome::Fail
                    && c.detail.contains("needs object-store credentials")),
            "{:?}",
            data_rep.checks
        );

        // Fail on missing Date, 403, missing Expiration rule, GOVERNANCE lock, DTD injection.
        let pg_dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pg_dead_dsn = format!(
            "postgres://grdr@{}/guardrails?sslmode=verify-full",
            pg_dead.local_addr().unwrap()
        );
        let (bad_s3, s3_bad_thread) = spawn_s3_mock(
            tls_server_cfg(&pki),
            5,
            None,
            (403, "AccessDenied"),
            200,
            "<LifecycleConfiguration><Rule><Status>Enabled</Status></Rule></LifecycleConfiguration>",
            "<!DOCTYPE x [<!ENTITY a 'b'>]><ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
        );
        let bad_endpoint = format!("https://{bad_s3}");
        let mut bad_opts = PreflightOptions::for_profile("ha");
        bad_opts.postgres_dsn = Some(&pg_dead_dsn);
        bad_opts.object_store_endpoint = Some(&bad_endpoint);
        bad_opts.object_store_bucket = Some("grdr-lake");
        bad_opts.backup_bucket = Some("grdr-backup");
        bad_opts.object_store_addressing = S3AddressingStyle::PathStyle;
        bad_opts.cert_files = &certs;
        let bad_rep = build_preflight_report_with_probes(&bad_opts, true);
        let _ = s3_bad_thread.join();
        drop(pg_dead);
        assert_eq!(bad_rep.overall, CheckOutcome::Fail);
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "http_clock_skew" && c.outcome == CheckOutcome::Fail)
        );
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "object_store_bucket_versioning"
                    && c.outcome == CheckOutcome::Fail
                    && c.code.as_deref() == Some("GRDR-PREFLIGHT-0003"))
        );
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "object_store_bucket_lifecycle"
                    && c.outcome == CheckOutcome::Fail)
        );
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "backup_bucket_object_lock"
                    && c.outcome == CheckOutcome::Fail
                    && c.code.as_deref() == Some("GRDR-PREFLIGHT-0003"))
        );

        // VirtualHosted on IP literal must instruct passing --object-store-path-style.
        let (vh_s3, vh_thread) = spawn_s3_mock(
            tls_server_cfg(&pki),
            1,
            Some(ok_date),
            (200, ""),
            200,
            "",
            "",
        );
        let vh_endpoint = format!("https://{vh_s3}");
        let mut vh_opts = PreflightOptions::for_profile("ha");
        vh_opts.postgres_dsn =
            Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
        vh_opts.object_store_endpoint = Some(&vh_endpoint);
        vh_opts.object_store_bucket = Some("grdr-lake");
        vh_opts.backup_bucket = Some("grdr-backup");
        vh_opts.object_store_addressing = S3AddressingStyle::VirtualHosted;
        vh_opts.cert_files = &certs;
        let vh_rep = build_preflight_report_with_probes(&vh_opts, true);
        let _ = vh_thread.join();
        assert!(vh_rep.checks.iter().any(|c| {
            c.outcome == CheckOutcome::Fail
                && c.detail
                    .contains("pass --object-store-path-style for IP endpoints")
        }));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn server_preflight_pg_wire_clock_skew_and_ssl_request() {
        use std::io::{Read, Write};
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let base =
            std::env::temp_dir().join(format!("grdr-pf-pgtls-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let obj_dir = base.join("objects");
        std::fs::create_dir_all(&obj_dir).unwrap();

        let pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let ca_path = base.join("ca.pem");
        std::fs::write(&ca_path, &pki.ca_pem).unwrap();

        let epoch_str = (now_s - 30).to_string();
        let srv_cfg = tls_server_cfg(&pki);
        let pg_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pg_addr = pg_listener.local_addr().unwrap();
        let pg_thread = std::thread::spawn(move || {
            let (mut stream, mut tls_srv) =
                accept_pg_ssl_connection(&pg_listener, srv_cfg).unwrap();
            let mut io = rustls::Stream::new(&mut tls_srv, &mut stream);
            let mut startup_len_buf = [0u8; 4];
            io.read_exact(&mut startup_len_buf).unwrap();
            let startup_len = u32::from_be_bytes(startup_len_buf) as usize;
            let mut startup_body = vec![0u8; startup_len.saturating_sub(4)];
            io.read_exact(&mut startup_body).unwrap();
            io.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
                .unwrap();
            io.flush().unwrap();
            serve_pg_version(&mut io);

            let mut msg_hdr = [0u8; 5];
            io.read_exact(&mut msg_hdr).unwrap();
            assert_eq!(msg_hdr[0], b'Q');
            let q_len =
                u32::from_be_bytes([msg_hdr[1], msg_hdr[2], msg_hdr[3], msg_hdr[4]]) as usize;
            let mut q_body = vec![0u8; q_len.saturating_sub(4)];
            io.read_exact(&mut q_body).unwrap();

            let val_bytes = epoch_str.as_bytes();
            let row_len = (4 + 2 + 4 + val_bytes.len()) as u32;
            let mut row = vec![b'D'];
            row.extend_from_slice(&row_len.to_be_bytes());
            row.extend_from_slice(&1i16.to_be_bytes());
            row.extend_from_slice(&(val_bytes.len() as i32).to_be_bytes());
            row.extend_from_slice(val_bytes);
            row.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
            io.write_all(&row).unwrap();
            io.flush().unwrap();

            let mut term_buf = [0u8; 5];
            let _ = io.read_exact(&mut term_buf);
            io.conn.send_close_notify();
            let _ = io.conn.complete_io(&mut io.sock);
        });

        let certs = vec![ca_path];
        let dsn = format!("postgres://grdr@{pg_addr}/guardrails?sslmode=verify-full");
        let mut opts = PreflightOptions::for_profile("ha");
        opts.postgres_dsn = Some(&dsn);
        opts.object_store_dir = Some(&obj_dir);
        opts.cert_files = &certs;
        opts.boot_ca_pem = Some(&pki.ca_pem);
        opts.pg_clock_probe = PgClockProbe::Enforce;
        let rep = build_preflight_report_with_probes(&opts, true);
        let _ = pg_thread.join();
        assert_eq!(rep.overall, CheckOutcome::Fail);
        assert!(
            rep.checks
                .iter()
                .any(|c| c.name == "postgres_tls_negotiation" && c.outcome == CheckOutcome::Pass)
        );
        assert!(rep.checks.iter().any(|c| c.name == "postgres_clock_skew"
            && c.outcome == CheckOutcome::Fail
            && c.code.as_deref() == Some("GRDR-PREFLIGHT-0001")));

        let ssl_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ssl_addr = ssl_listener.local_addr().unwrap();
        let ssl_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Some(mut s) = accept_within_window(&ssl_listener) {
                    let mut b = [0u8; 64];
                    if s.read(&mut b).unwrap_or(0) == 8 && b[4..8] == [0x04, 0xD2, 0x16, 0x2F] {
                        let _ = s.write_all(b"N");
                    }
                }
            }
        });
        let ssl_dsn = format!("postgres://grdr@{ssl_addr}/guardrails?sslmode=verify-full");
        let mut ssl_opts = PreflightOptions::for_profile("ha");
        ssl_opts.postgres_dsn = Some(&ssl_dsn);
        ssl_opts.object_store_dir = Some(&obj_dir);
        ssl_opts.pg_clock_probe = PgClockProbe::Enforce;
        let ssl_rep = build_preflight_report_with_probes(&ssl_opts, true);
        let _ = ssl_thread.join();
        assert_eq!(ssl_rep.overall, CheckOutcome::Fail);
        assert!(
            ssl_rep
                .checks
                .iter()
                .any(|c| c.name == "postgres_tls_negotiation"
                    && c.outcome == CheckOutcome::Fail
                    && c.code.as_deref() == Some("GRDR-PREFLIGHT-0005"))
        );

        // Reject sslmode=require/disable on PF-06 without opening any TCP/TLS connection.
        let untouched_pg = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let untouched_addr = untouched_pg.local_addr().unwrap();
        untouched_pg.set_nonblocking(true).unwrap();
        for bad_ssl in ["require", "disable"] {
            let bad_dsn = format!("postgres://grdr@{untouched_addr}/guardrails?sslmode={bad_ssl}");
            let mut bopts = PreflightOptions::for_profile("ha");
            bopts.postgres_dsn = Some(&bad_dsn);
            bopts.object_store_dir = Some(&obj_dir);
            bopts.pg_clock_probe = PgClockProbe::Enforce;
            let brep = build_preflight_report_with_probes(&bopts, true);
            assert_eq!(brep.overall, CheckOutcome::Fail);
            assert!(
                brep.checks
                    .iter()
                    .any(|c| c.name == "postgres_18_dsn" && c.outcome == CheckOutcome::Fail)
            );
            assert!(
                !brep.checks.iter().any(
                    |c| c.name == "postgres_tls_negotiation" || c.name == "postgres_clock_skew"
                ),
                "must fail early before any TCP/TLS connection on {bad_ssl}"
            );
            assert!(
                untouched_pg.accept().is_err(),
                "no TCP connection may be dialed on {bad_ssl}"
            );
        }

        // Reject ReadyForQuery before SCRAM ServerFinal (auth code 12) completes.
        let scram_cfg = tls_server_cfg(&pki);
        let scram_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let scram_addr = scram_listener.local_addr().unwrap();
        let scram_thread = std::thread::spawn(move || {
            let (mut stream, mut tls_srv) =
                accept_pg_ssl_connection(&scram_listener, scram_cfg).unwrap();
            let mut io = rustls::Stream::new(&mut tls_srv, &mut stream);
            let mut hdr = [0u8; 4];
            if io.read_exact(&mut hdr).is_ok() {
                let total = u32::from_be_bytes(hdr) as usize;
                let rem = total.saturating_sub(4).min(4096);
                let mut sbody = vec![0u8; rem];
                let _ = io.read_exact(&mut sbody);
            }
            let mut msg = vec![b'R', 0, 0, 0, 23, 0, 0, 0, 10];
            msg.extend_from_slice(b"SCRAM-SHA-256\0\0");
            let _ = io.write_all(&msg);
            let _ = io.flush();
            let mut tag_len = [0u8; 5];
            if io.read_exact(&mut tag_len).is_ok() {
                let p_len =
                    u32::from_be_bytes([tag_len[1], tag_len[2], tag_len[3], tag_len[4]]) as usize;
                let rem = p_len.saturating_sub(4).min(4096);
                let mut pbody = vec![0u8; rem];
                let _ = io.read_exact(&mut pbody);
            }
            let _ = io.write_all(&[b'Z', 0, 0, 0, 5, b'I']);
            let _ = io.flush();
            let mut drain = [0u8; 32];
            let _ = io.read(&mut drain);
        });
        let mut scram_pw_raw = [0u8; 16];
        grdr_crypto::fill_random(&mut scram_pw_raw).unwrap();
        let scram_pw = grdr_crypto::encode_lower_hex(&scram_pw_raw);
        let scram_dsn =
            format!("postgres://grdr:{scram_pw}@{scram_addr}/guardrails?sslmode=verify-full");
        let mut scram_opts = PreflightOptions::for_profile("ha");
        scram_opts.postgres_dsn = Some(&scram_dsn);
        scram_opts.object_store_dir = Some(&obj_dir);
        scram_opts.cert_files = &certs;
        scram_opts.boot_ca_pem = Some(&pki.ca_pem);
        scram_opts.pg_clock_probe = PgClockProbe::Enforce;
        let scram_rep = build_preflight_report_with_probes(&scram_opts, true);
        let _ = scram_thread.join();
        assert!(scram_rep.checks.iter().any(|c| {
            c.name == "postgres_clock_skew"
                && c.outcome == CheckOutcome::Fail
                && c.detail.contains("before completing authentication")
        }));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn server_preflight_certs_backups_drills_and_headroom() {
        let base =
            std::env::temp_dir().join(format!("grdr-pf-host-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let backup_dir = base.join("backups");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let ok_pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let soon_pki = make_test_pki(now_s, 5, [127, 0, 0, 1], "localhost", true);
        let bad_eku_pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", false);

        let ok_cert = base.join("ok.pem");
        std::fs::write(&ok_cert, &ok_pki.chain_pem).unwrap();
        let soon_cert = base.join("soon.pem");
        std::fs::write(&soon_cert, &soon_pki.chain_pem).unwrap();
        let bad_eku_cert = base.join("bad-eku.pem");
        std::fs::write(&bad_eku_cert, &bad_eku_pki.chain_pem).unwrap();
        let bad_b64_cert = base.join("bad-b64.pem");
        std::fs::write(
            &bad_b64_cert,
            "-----BEGIN CERTIFICATE-----\nAA=A\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        std::fs::write(backup_dir.join("snap-latest.sqlite3"), b"snap").unwrap();
        let fresh_drill = format!(
            "{{\"completed_at\":\"{}\"}}",
            Timestamp::from_second(now_s - 86_400).unwrap()
        );
        std::fs::write(backup_dir.join("restore-drill.json"), fresh_drill).unwrap();

        let certs_ok = vec![ok_cert];
        let mut ok_opts = PreflightOptions::for_profile("embedded");
        ok_opts.data_dir = Some(&data_dir);
        ok_opts.backup_dir = Some(&backup_dir);
        ok_opts.cert_files = &certs_ok;
        let ok_rep = build_preflight_report(&ok_opts);
        assert_eq!(ok_rep.overall, CheckOutcome::Pass, "{:?}", ok_rep.checks);

        // Expiring cert, bad EKU cert, corrupt Base64 PEM, tampered intermediate CA chain, and corrupt drill.
        let chain_ok = base.join("chain-ok.pem");
        std::fs::write(&chain_ok, make_three_cert_chain_pem(now_s, false)).unwrap();
        let chain_tampered = base.join("chain-tampered.pem");
        std::fs::write(&chain_tampered, make_three_cert_chain_pem(now_s, true)).unwrap();

        let chain_ok_certs = vec![chain_ok];
        let mut chain_ok_opts = PreflightOptions::for_profile("embedded");
        chain_ok_opts.data_dir = Some(&data_dir);
        chain_ok_opts.cert_files = &chain_ok_certs;
        assert_eq!(
            build_preflight_report(&chain_ok_opts).overall,
            CheckOutcome::Pass
        );

        // [leaf, intermediate] fullchain.pem without inline root passes when signed by built-in roots,
        // while unanchored or tampered [leaf, intermediate] still fails PF-09.
        let (fullchain_pem, root_der) = make_three_cert_chain_parts(now_s, false);
        let fullchain_path = base.join("fullchain.pem");
        std::fs::write(&fullchain_path, fullchain_pem).unwrap();
        let builtin_roots = vec![rustls::pki_types::CertificateDer::from(root_der)];
        let fc_paths = vec![fullchain_path.clone()];
        let fc_builtin_checks = crate::server_preflight::probe_certs_with_builtin_roots_test(
            &fc_paths,
            &builtin_roots,
            now_s,
        );
        assert_eq!(
            fc_builtin_checks.len(),
            2,
            "built-in roots check count mismatch"
        );
        assert!(
            fc_builtin_checks
                .iter()
                .all(|c| c.outcome == CheckOutcome::Pass),
            "expected all built-in root checks to pass"
        );
        let mut unanchored_opts = PreflightOptions::for_profile("embedded");
        unanchored_opts.data_dir = Some(&data_dir);
        unanchored_opts.cert_files = &fc_paths;
        assert_eq!(
            build_preflight_report(&unanchored_opts).overall,
            CheckOutcome::Fail
        );
        let (bad_fullchain_pem, _) = make_three_cert_chain_parts(now_s, true);
        let bad_fullchain_path = base.join("fullchain-tampered.pem");
        std::fs::write(&bad_fullchain_path, bad_fullchain_pem).unwrap();
        let bad_fc_checks = crate::server_preflight::probe_certs_with_builtin_roots_test(
            &[bad_fullchain_path],
            &builtin_roots,
            now_s,
        );
        assert!(
            bad_fc_checks
                .iter()
                .any(|c| c.outcome == CheckOutcome::Fail),
            "expected tampered fullchain to fail check"
        );

        for bad_cert_path in [soon_cert, bad_eku_cert, bad_b64_cert, chain_tampered] {
            let bad_certs = vec![bad_cert_path];
            let mut bopts = PreflightOptions::for_profile("embedded");
            bopts.data_dir = Some(&data_dir);
            bopts.cert_files = &bad_certs;
            assert_eq!(build_preflight_report(&bopts).overall, CheckOutcome::Fail);
        }

        // --check-disk with --object-store-dir and without --data-dir still probes object_store_dir.
        let obj_only_dir = base.join("obj-only");
        std::fs::create_dir_all(&obj_only_dir).unwrap();
        let mut obj_disk_opts = PreflightOptions::for_profile("ha");
        obj_disk_opts.postgres_dsn =
            Some("postgres://grdr@pg.example.test:5432/guardrails?sslmode=verify-full");
        obj_disk_opts.object_store_dir = Some(&obj_only_dir);
        obj_disk_opts.disk_headroom_probe = DiskHeadroomProbe::Enforce;
        let obj_disk_rep = build_preflight_report(&obj_disk_opts);
        let obj_disk_chk = obj_disk_rep
            .checks
            .iter()
            .find(|c| c.name == "disk_headroom")
            .expect("disk_headroom probe must run when only --object-store-dir is passed");
        assert!(
            obj_disk_chk.detail.starts_with("Disk free space on ")
                && obj_disk_chk.detail.contains("obj-only"),
            "unexpected object-store disk_headroom check: {obj_disk_chk:?}"
        );
        if obj_disk_chk.detail.contains("(>= 30%)") {
            assert_eq!(obj_disk_chk.outcome, CheckOutcome::Pass);
        } else {
            assert!(obj_disk_chk.detail.contains("(< 30% required)"));
            assert_eq!(obj_disk_chk.outcome, CheckOutcome::Fail);
        }
        let obj_missing = base.join("obj-missing");
        let mut obj_missing_opts = PreflightOptions::for_profile("ha");
        obj_missing_opts.postgres_dsn = obj_disk_opts.postgres_dsn;
        obj_missing_opts.object_store_dir = Some(&obj_missing);
        obj_missing_opts.disk_headroom_probe = DiskHeadroomProbe::Enforce;
        let obj_missing_rep = build_preflight_report(&obj_missing_opts);
        assert!(obj_missing_rep.checks.iter().any(|c| {
            c.name == "disk_headroom"
                && c.outcome == CheckOutcome::Fail
                && c.detail.contains("obj-missing")
        }));

        let corrupt_drill_path = base.join("corrupt-drill.json");
        std::fs::write(&corrupt_drill_path, "{corrupt json").unwrap();
        let mut drill_opts = PreflightOptions::for_profile("embedded");
        drill_opts.data_dir = Some(&data_dir);
        drill_opts.backup_dir = Some(&backup_dir);
        drill_opts.restore_drill_marker = Some(&corrupt_drill_path);
        let drill_rep = build_preflight_report(&drill_opts);
        assert_eq!(drill_rep.overall, CheckOutcome::Fail);
        assert!(
            drill_rep
                .checks
                .iter()
                .any(|c| c.name == "restore_drill_age" && c.outcome == CheckOutcome::Fail)
        );

        // Future completed_at timestamp must fail PF-11 rather than clamping to 0d.
        let future_drill_path = base.join("future-drill.json");
        let future_drill = format!(
            "{{\"completed_at\":\"{}\"}}",
            Timestamp::from_second(now_s + 7_200).unwrap()
        );
        std::fs::write(&future_drill_path, future_drill).unwrap();
        let mut future_opts = PreflightOptions::for_profile("embedded");
        future_opts.data_dir = Some(&data_dir);
        future_opts.restore_drill_marker = Some(&future_drill_path);
        let future_rep = build_preflight_report(&future_opts);
        assert_eq!(future_rep.overall, CheckOutcome::Fail);
        assert!(
            future_rep
                .checks
                .iter()
                .any(|c| c.name == "restore_drill_age"
                    && c.outcome == CheckOutcome::Fail
                    && c.detail.contains("exceeds host clock"))
        );

        // Missing explicit --restore-drill-marker must fail instead of falling back to backup_dir/data_dir.
        let missing_drill_path = base.join("missing-explicit-drill.json");
        let mut missing_drill_opts = PreflightOptions::for_profile("embedded");
        missing_drill_opts.data_dir = Some(&data_dir);
        missing_drill_opts.backup_dir = Some(&backup_dir);
        missing_drill_opts.restore_drill_marker = Some(&missing_drill_path);
        let missing_drill_rep = build_preflight_report(&missing_drill_opts);
        assert_eq!(missing_drill_rep.overall, CheckOutcome::Fail);
        assert!(
            missing_drill_rep
                .checks
                .iter()
                .any(|c| c.name == "restore_drill_age"
                    && c.outcome == CheckOutcome::Fail
                    && c.detail.contains("does not exist"))
        );

        // Future backup file mtime must fail PF-10 rather than clamping age to 0s.
        let future_bak_dir = base.join("future-backups");
        std::fs::create_dir_all(&future_bak_dir).unwrap();
        let future_bak = future_bak_dir.join("snap-future.sqlite3");
        let bak_file = std::fs::File::create(&future_bak).unwrap();
        bak_file
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(7_200))
            .unwrap();
        let mut future_bak_opts = PreflightOptions::for_profile("embedded");
        future_bak_opts.data_dir = Some(&data_dir);
        future_bak_opts.backup_dir = Some(&future_bak_dir);
        let future_bak_rep = build_preflight_report(&future_bak_opts);
        assert!(
            future_bak_rep
                .checks
                .iter()
                .any(|c| c.name == "backup_recency"
                    && c.outcome == CheckOutcome::Fail
                    && c.detail.contains("future mtime"))
        );

        // --check-disk on missing path must Fail (not silently omitted).
        let missing_dir = base.join("does-not-exist");
        let mut disk_opts = PreflightOptions::for_profile("embedded");
        disk_opts.data_dir = Some(&missing_dir);
        disk_opts.disk_headroom_probe = DiskHeadroomProbe::Enforce;
        let disk_rep = build_preflight_report(&disk_opts);
        assert_eq!(disk_rep.overall, CheckOutcome::Fail);
        assert!(
            disk_rep
                .checks
                .iter()
                .any(|c| c.name == "disk_headroom" && c.outcome == CheckOutcome::Fail)
        );

        // Malformed limits.toml must fail closed.
        assert!(
            parse_limits_thresholds_test("[server.preflight]\nbackup_max_age_hours = not_a_num\n")
                .is_err()
        );

        let low_disk = evaluate_disk_headroom_sample("/var/lib/grdr", 1_000, 200, 30);
        assert_eq!(low_disk.outcome, CheckOutcome::Fail);
        let ok_disk = evaluate_disk_headroom_sample("/var/lib/grdr", 1_000, 500, 30);
        assert_eq!(ok_disk.outcome, CheckOutcome::Pass);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[ignore = "requires GRDR_TEST_SYSTEM_CA_BUNDLE to point to a stock system bundle"]
    fn server_preflight_stock_system_ca_bundle() {
        use crate::server_preflight::{build_s3_client_with_ssl_test, build_tls_cfg_with_ssl_test};

        let bundle = std::env::var_os("GRDR_TEST_SYSTEM_CA_BUNDLE").unwrap();
        let path = std::path::Path::new(&bundle);
        let mut opts = PreflightOptions::for_profile("embedded");
        opts.ssl_cert_file = Some(path);
        let report = build_preflight_report(&opts);
        assert_ne!(report.overall, CheckOutcome::Fail, "{report:?}");
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id.as_deref() == Some("PF-09") && c.outcome == CheckOutcome::Pass)
        );
        assert!(build_tls_cfg_with_ssl_test(&[], Some(path)).is_ok());
        assert!(build_s3_client_with_ssl_test(&[], Some(path)).is_ok());
    }

    #[test]
    fn server_preflight_ssl_cert_file_and_symlink_boundaries() {
        use crate::server_preflight::{
            build_s3_client_with_ssl_test, build_tls_cfg_with_ssl_test, probe_certs_with_ssl_test,
        };
        use base64::Engine as _;

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let base =
            std::env::temp_dir().join(format!("grdr-pf-sslfile-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        let trust_dir = base.join("trust");
        std::fs::create_dir_all(&trust_dir).unwrap();

        let (fullchain_pem, root_der) = make_three_cert_chain_parts(now_s, false);
        let fullchain_path = base.join("fullchain.pem");
        std::fs::write(&fullchain_path, &fullchain_pem).unwrap();

        let b64 = base64::engine::general_purpose::STANDARD.encode(&root_der);
        let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        let ca_file = trust_dir.join("ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();
        let bad_pem = base.join("malformed.pem");
        std::fs::write(&bad_pem, "not pem").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::set_permissions(&bad_pem, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        for bad_ssl in [
            std::path::PathBuf::from("relative-ca.pem"),
            base.join("..").join("ca.pem"),
            std::path::PathBuf::from(r"\\server\share\ca.pem"),
            trust_dir.clone(),
            bad_pem.clone(),
        ] {
            assert!(
                build_tls_cfg_with_ssl_test(&[], Some(&bad_ssl)).is_err(),
                "expected TLS config failure for {}",
                bad_ssl.display()
            );
            assert!(
                build_s3_client_with_ssl_test(&[], Some(&bad_ssl)).is_err(),
                "expected S3 client TLS failure for {}",
                bad_ssl.display()
            );
            let checks = probe_certs_with_ssl_test(
                std::slice::from_ref(&fullchain_path),
                Some(&bad_ssl),
                now_s,
            );
            assert!(
                checks
                    .iter()
                    .any(|c| c.id.as_deref() == Some("PF-09") && c.outcome == CheckOutcome::Fail),
                "expected PF-09 fail for {}",
                bad_ssl.display()
            );
        }

        assert!(build_s3_client_with_ssl_test(&[], Some(&ca_file)).is_ok());

        // Standalone SSL_CERT_FILE (cert_files = &[]) must pass for valid CA and fail closed for
        // leaf-only, corrupt DER, bad self-signature CA, expired CA, pathLen=0 root over ICA, and !keyCertSign CA.
        let ssl_only_ok = probe_certs_with_ssl_test(&[], Some(&ca_file), now_s);
        assert!(
            !ssl_only_ok.is_empty() && ssl_only_ok.iter().all(|c| c.outcome == CheckOutcome::Pass),
            "expected standalone valid SSL_CERT_FILE to pass"
        );

        let near_expiry = now_s + 85 * 86_400;
        let ambient_checks = probe_certs_with_ssl_test(&[], Some(&ca_file), near_expiry);
        assert!(
            ambient_checks
                .iter()
                .all(|c| c.outcome != CheckOutcome::Fail)
        );
        assert!(
            ambient_checks
                .iter()
                .any(|c| c.outcome == CheckOutcome::Warn && c.detail.contains("expires in 5d"))
        );
        let explicit_checks =
            probe_certs_with_ssl_test(std::slice::from_ref(&ca_file), None, near_expiry);
        assert!(
            explicit_checks
                .iter()
                .any(|c| c.outcome == CheckOutcome::Fail && c.detail.contains("expires in 5d"))
        );

        let leaf_only_pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let leaf_only_file = trust_dir.join("leaf-only.pem");
        std::fs::write(&leaf_only_file, encode_b64_pem(&leaf_only_pki.leaf_der)).unwrap();
        let corrupt_der_file = trust_dir.join("corrupt-der.pem");
        std::fs::write(&corrupt_der_file, encode_b64_pem(&[0x30, 0x03, 0x01])).unwrap();

        let (ok_leaf_pem, _, ok_int_der, ok_root_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: false,
                tamper_root: false,
                root_expired: false,
                root_path_len: None,
                ca_key_cert_sign: true,
            },
        );
        let enterprise_ssl_bundle = trust_dir.join("enterprise-ssl.pem");
        std::fs::write(
            &enterprise_ssl_bundle,
            format!(
                "{}{}",
                encode_b64_pem(&ok_root_der),
                encode_b64_pem(&ok_int_der)
            ),
        )
        .unwrap();
        let split_leaf_file = base.join("split-leaf.pem");
        std::fs::write(&split_leaf_file, ok_leaf_pem).unwrap();

        let (_, _, _, bad_root_sig_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: false,
                tamper_root: true,
                root_expired: false,
                root_path_len: None,
                ca_key_cert_sign: true,
            },
        );
        let bad_sig_ssl_file = trust_dir.join("bad-sig-root.pem");
        std::fs::write(&bad_sig_ssl_file, encode_b64_pem(&bad_root_sig_der)).unwrap();

        let (_, _, _, expired_root_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: false,
                tamper_root: false,
                root_expired: true,
                root_path_len: None,
                ca_key_cert_sign: true,
            },
        );
        let expired_ssl_file = trust_dir.join("expired-root.pem");
        std::fs::write(&expired_ssl_file, encode_b64_pem(&expired_root_der)).unwrap();

        let (plen_leaf_pem, _, plen_int_der, plen_root_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: false,
                tamper_root: false,
                root_expired: false,
                root_path_len: Some(0),
                ca_key_cert_sign: true,
            },
        );
        let pathlen0_chain_file = base.join("pathlen0-chain.pem");
        std::fs::write(
            &pathlen0_chain_file,
            format!(
                "{}{}{}",
                plen_leaf_pem,
                encode_b64_pem(&plen_int_der),
                encode_b64_pem(&plen_root_der)
            ),
        )
        .unwrap();

        let (noku_leaf_pem, _, noku_int_der, noku_root_der) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: false,
                tamper_root: false,
                root_expired: false,
                root_path_len: None,
                ca_key_cert_sign: false,
            },
        );
        let nokeysign_chain_file = base.join("no-keycertsign-chain.pem");
        std::fs::write(
            &nokeysign_chain_file,
            format!(
                "{}{}{}",
                noku_leaf_pem,
                encode_b64_pem(&noku_int_der),
                encode_b64_pem(&noku_root_der)
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for f in [
                &leaf_only_file,
                &corrupt_der_file,
                &enterprise_ssl_bundle,
                &bad_sig_ssl_file,
                &expired_ssl_file,
            ] {
                std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }

        for bad_ssl_file in [
            &leaf_only_file,
            &corrupt_der_file,
            &bad_sig_ssl_file,
            &expired_ssl_file,
        ] {
            let checks = probe_certs_with_ssl_test(&[], Some(bad_ssl_file), now_s);
            assert!(
                checks
                    .iter()
                    .any(|c| c.id.as_deref() == Some("PF-09") && c.outcome == CheckOutcome::Fail),
                "expected standalone SSL_CERT_FILE failure for {}",
                bad_ssl_file.display()
            );
            assert!(
                build_tls_cfg_with_ssl_test(&[], Some(bad_ssl_file)).is_err(),
                "expected TLS config failure for SSL_CERT_FILE {}",
                bad_ssl_file.display()
            );
            assert!(
                build_s3_client_with_ssl_test(&[], Some(bad_ssl_file)).is_err(),
                "expected S3 client failure for SSL_CERT_FILE {}",
                bad_ssl_file.display()
            );
        }

        assert!(build_tls_cfg_with_ssl_test(&[], Some(&enterprise_ssl_bundle)).is_ok());
        assert!(build_s3_client_with_ssl_test(&[], Some(&enterprise_ssl_bundle)).is_ok());
        assert!(
            build_tls_cfg_with_ssl_test(
                std::slice::from_ref(&split_leaf_file),
                Some(&enterprise_ssl_bundle)
            )
            .is_ok()
        );
        assert!(
            build_s3_client_with_ssl_test(
                std::slice::from_ref(&split_leaf_file),
                Some(&enterprise_ssl_bundle)
            )
            .is_ok()
        );

        let split_checks = probe_certs_with_ssl_test(
            std::slice::from_ref(&split_leaf_file),
            Some(&enterprise_ssl_bundle),
            now_s,
        );
        assert!(
            !split_checks.is_empty()
                && split_checks.iter().all(|c| c.outcome == CheckOutcome::Pass),
            "expected split SSL_CERT_FILE root+intermediate to verify --cert-file leaf"
        );

        let (_, _, untrusted_intermediate, _) = make_three_cert_chain_opts(
            now_s,
            ChainOpts {
                tamper_intermediate: true,
                tamper_root: false,
                root_expired: false,
                root_path_len: None,
                ca_key_cert_sign: true,
            },
        );
        let rejected_entries = format!(
            "-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n{}{}{}{}{}",
            encode_b64_pem(&[0x30, 0x03, 0x01]),
            encode_b64_pem(&leaf_only_pki.leaf_der),
            encode_b64_pem(&bad_root_sig_der),
            encode_b64_pem(&expired_root_der),
            encode_b64_pem(&untrusted_intermediate),
        );
        let mixed_bundle = trust_dir.join("mixed.pem");
        std::fs::write(
            &mixed_bundle,
            format!(
                "{rejected_entries}{}{}",
                encode_b64_pem(&ok_root_der),
                encode_b64_pem(&ok_int_der)
            ),
        )
        .unwrap();
        let explicit_leaf = std::slice::from_ref(&split_leaf_file);
        let checks = probe_certs_with_ssl_test(explicit_leaf, Some(&mixed_bundle), now_s);
        assert!(
            !checks.iter().any(|c| c.outcome == CheckOutcome::Fail),
            "mixed system CA bundle should pass preflight"
        );
        for (idx, reason) in [
            "Invalid Base64",
            "Malformed X.509",
            "keyCertSign",
            "signature verification",
            "expired",
            "trust-chain",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                checks.iter().any(|c| c.outcome == CheckOutcome::Warn
                    && c.code.as_deref() == Some("GRDR-PREFLIGHT-0004")
                    && c.detail
                        .contains(&format!("Skipped certificate #{idx} in SSL_CERT_FILE"))
                    && c.detail.contains(reason)),
                "missing PF-09 warning for certificate #{idx}"
            );
        }
        assert!(build_tls_cfg_with_ssl_test(explicit_leaf, Some(&mixed_bundle)).is_ok());
        assert!(build_s3_client_with_ssl_test(explicit_leaf, Some(&mixed_bundle)).is_ok());

        let rejected_bundle = trust_dir.join("rejected.pem");
        std::fs::write(&rejected_bundle, rejected_entries).unwrap();
        let intermediate_only = trust_dir.join("intermediate-only.pem");
        std::fs::write(&intermediate_only, encode_b64_pem(&ok_int_der)).unwrap();
        let explicit_root_file = trust_dir.join("explicit-root.pem");
        std::fs::write(&explicit_root_file, encode_b64_pem(&ok_root_der)).unwrap();
        let explicit_root = std::slice::from_ref(&explicit_root_file);
        for bundle in [&rejected_bundle, &intermediate_only] {
            let checks = probe_certs_with_ssl_test(explicit_root, Some(bundle), now_s);
            assert!(
                checks.iter().any(|c| c.outcome == CheckOutcome::Fail
                    && c.detail.contains("no usable root CA certificates")),
                "system CA bundle without a usable root should fail preflight"
            );
            assert!(build_tls_cfg_with_ssl_test(explicit_root, Some(bundle)).is_err());
            assert!(build_s3_client_with_ssl_test(explicit_root, Some(bundle)).is_err());
        }

        let explicit_mixed = std::slice::from_ref(&mixed_bundle);
        let checks = probe_certs_with_ssl_test(explicit_mixed, Some(&enterprise_ssl_bundle), now_s);
        assert!(
            checks.iter().any(|c| c.outcome == CheckOutcome::Fail),
            "explicit mixed certificate file should fail preflight"
        );
        assert!(build_tls_cfg_with_ssl_test(explicit_mixed, Some(&enterprise_ssl_bundle)).is_err());
        assert!(
            build_s3_client_with_ssl_test(explicit_mixed, Some(&enterprise_ssl_bundle)).is_err()
        );

        for bad_cert_file in [
            &leaf_only_file,
            &corrupt_der_file,
            &bad_sig_ssl_file,
            &expired_ssl_file,
            &pathlen0_chain_file,
            &nokeysign_chain_file,
        ] {
            assert!(
                build_tls_cfg_with_ssl_test(std::slice::from_ref(bad_cert_file), None).is_err(),
                "expected TLS config failure for --cert {}",
                bad_cert_file.display()
            );
            assert!(
                build_s3_client_with_ssl_test(std::slice::from_ref(bad_cert_file), None).is_err(),
                "expected S3 client failure for --cert {}",
                bad_cert_file.display()
            );
        }

        for constraint_bad in [&pathlen0_chain_file, &nokeysign_chain_file] {
            let checks =
                probe_certs_with_ssl_test(std::slice::from_ref(constraint_bad), None, now_s);
            assert!(
                checks
                    .iter()
                    .any(|c| c.id.as_deref() == Some("PF-09") && c.outcome == CheckOutcome::Fail),
                "expected CA constraint failure for {}",
                constraint_bad.display()
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ca_link = base.join("ca-link.pem");
            std::os::unix::fs::symlink(&ca_file, &ca_link).unwrap();
            assert!(build_tls_cfg_with_ssl_test(&[], Some(&ca_link)).is_ok());
            assert!(build_s3_client_with_ssl_test(&[], Some(&ca_link)).is_ok());
            let link_checks = probe_certs_with_ssl_test(
                std::slice::from_ref(&fullchain_path),
                Some(&ca_link),
                now_s,
            );
            assert!(
                !link_checks.is_empty()
                    && link_checks.iter().all(|c| c.outcome == CheckOutcome::Pass),
                "expected symlinked SSL_CERT_FILE to verify fullchain"
            );

            // Direct --cert symlink must remain strictly refused.
            let cert_link_checks =
                probe_certs_with_ssl_test(std::slice::from_ref(&ca_link), None, now_s);
            assert!(
                cert_link_checks
                    .iter()
                    .any(|c| c.id.as_deref() == Some("PF-09") && c.outcome == CheckOutcome::Fail)
            );

            // Dangling symlink SSL_CERT_FILE must fail closed.
            let dangling = base.join("dangling.pem");
            std::os::unix::fs::symlink(base.join("nonexistent.pem"), &dangling).unwrap();
            assert!(build_tls_cfg_with_ssl_test(&[], Some(&dangling)).is_err());

            // Group-writable SSL_CERT_FILE target must fail closed on Unix.
            std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o664)).unwrap();
            assert!(build_tls_cfg_with_ssl_test(&[], Some(&ca_link)).is_err());
            assert!(build_s3_client_with_ssl_test(&[], Some(&ca_link)).is_err());
            std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o644)).unwrap();

            // Non-sticky group-writable ancestor directory must fail closed on Unix.
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(build_tls_cfg_with_ssl_test(&[], Some(&ca_file)).is_err());
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn server_preflight_pg_wire_tls_full_scram_and_tamper_rejection() {
        use base64::Engine as _;
        use grdr_crypto::{encode_lower_hex, fill_random, hmac_sha256, pbkdf2_hmac_sha256};
        use std::io::{Read, Write};

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let base =
            std::env::temp_dir().join(format!("grdr-pf-scram-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&base);
        let obj_dir = base.join("objects");
        std::fs::create_dir_all(&obj_dir).unwrap();

        let pki = make_test_pki(now_s, 60, [127, 0, 0, 1], "localhost", true);
        let ca_path = base.join("ca.pem");
        std::fs::write(&ca_path, &pki.ca_pem).unwrap();

        let mut pw_raw = [0u8; 16];
        fill_random(&mut pw_raw).unwrap();
        let pw = encode_lower_hex(&pw_raw);

        for (use_plus, tamper_sig) in [(false, false), (true, false), (true, true)] {
            let srv_cfg = tls_server_cfg(&pki);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let pw_srv = pw.clone();
            let leaf_der = pki.leaf_der.clone();
            let srv_handle = std::thread::spawn(move || {
                let (mut stream, mut tls_srv) =
                    accept_pg_ssl_connection(&listener, srv_cfg).unwrap();
                let mut io = rustls::Stream::new(&mut tls_srv, &mut stream);
                let mut hdr = [0u8; 4];
                io.read_exact(&mut hdr).unwrap();
                let total = u32::from_be_bytes(hdr) as usize;
                let mut startup = vec![0u8; total.saturating_sub(4)];
                io.read_exact(&mut startup).unwrap();

                let mech_payload: &[u8] = if use_plus {
                    b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0"
                } else {
                    b"SCRAM-SHA-256\0\0"
                };
                let init_len = u32::try_from(mech_payload.len() + 8).unwrap();
                let mut sasl_init = vec![b'R'];
                sasl_init.extend_from_slice(&init_len.to_be_bytes());
                sasl_init.extend_from_slice(&10i32.to_be_bytes());
                sasl_init.extend_from_slice(mech_payload);
                io.write_all(&sasl_init).unwrap();
                io.flush().unwrap();

                let mut tag_len = [0u8; 5];
                io.read_exact(&mut tag_len).unwrap();
                let p1_len =
                    u32::from_be_bytes([tag_len[1], tag_len[2], tag_len[3], tag_len[4]]) as usize;
                let mut p1_body = vec![0u8; p1_len.saturating_sub(4)];
                io.read_exact(&mut p1_body).unwrap();
                let nul = p1_body.iter().position(|&b| b == 0).unwrap();
                let gs2 = std::str::from_utf8(&p1_body[nul + 5..]).unwrap();
                let (c_first_bare, cbind_b64) = if use_plus {
                    let bare = gs2.strip_prefix("p=tls-server-end-point,,").unwrap();
                    let mut cbind = b"p=tls-server-end-point,,".to_vec();
                    cbind.extend_from_slice(&grdr_crypto::sha256_digest(&leaf_der));
                    (
                        bare,
                        base64::engine::general_purpose::STANDARD.encode(cbind),
                    )
                } else {
                    let bare = gs2.strip_prefix("y,,").unwrap();
                    (
                        bare,
                        base64::engine::general_purpose::STANDARD.encode(b"y,,"),
                    )
                };

                let mut salt = uuid::Uuid::now_v7().into_bytes();
                fill_random(&mut salt).unwrap();
                let mut snonce = [0u8; 12];
                fill_random(&mut snonce).unwrap();
                let full_nonce = format!(
                    "{}{}",
                    c_first_bare.strip_prefix("n=,r=").unwrap(),
                    base64::engine::general_purpose::STANDARD.encode(snonce)
                );
                let srv_first = format!(
                    "r={full_nonce},s={},i=4096",
                    base64::engine::general_purpose::STANDARD.encode(salt)
                );
                let sf_len = u32::try_from(srv_first.len() + 8).unwrap();
                let mut r11 = vec![b'R'];
                r11.extend_from_slice(&sf_len.to_be_bytes());
                r11.extend_from_slice(&11i32.to_be_bytes());
                r11.extend_from_slice(srv_first.as_bytes());
                io.write_all(&r11).unwrap();
                io.flush().unwrap();

                io.read_exact(&mut tag_len).unwrap();
                let p2_len =
                    u32::from_be_bytes([tag_len[1], tag_len[2], tag_len[3], tag_len[4]]) as usize;
                let mut p2_body = vec![0u8; p2_len.saturating_sub(4)];
                io.read_exact(&mut p2_body).unwrap();

                let hi = pbkdf2_hmac_sha256(pw_srv.as_bytes(), &salt, 4096).unwrap();
                let srv_key = hmac_sha256(&*hi, b"Server Key");
                let auth_msg = format!("{c_first_bare},{srv_first},c={cbind_b64},r={full_nonce}");
                let mut srv_sig = hmac_sha256(&srv_key, auth_msg.as_bytes());
                if tamper_sig {
                    srv_sig[0] ^= 0xff;
                }
                let final_str = format!(
                    "v={}",
                    base64::engine::general_purpose::STANDARD.encode(srv_sig)
                );
                let r12_len = u32::try_from(final_str.len() + 8).unwrap();
                let mut r12 = vec![b'R'];
                r12.extend_from_slice(&r12_len.to_be_bytes());
                r12.extend_from_slice(&12i32.to_be_bytes());
                r12.extend_from_slice(final_str.as_bytes());
                let _ = io.write_all(&r12);
                let _ = io.flush();
                if tamper_sig {
                    let mut drain = [0u8; 16];
                    let _ = io.read(&mut drain);
                    return;
                }
                let mut ok_z = vec![b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'];
                io.write_all(&ok_z).unwrap();
                io.flush().unwrap();
                let _ = &mut ok_z;
                serve_pg_version(&mut io);

                io.read_exact(&mut tag_len).unwrap();
                let q_len =
                    u32::from_be_bytes([tag_len[1], tag_len[2], tag_len[3], tag_len[4]]) as usize;
                let mut q_body = vec![0u8; q_len.saturating_sub(4)];
                io.read_exact(&mut q_body).unwrap();
                let val_str = Timestamp::now().as_second().to_string();
                let val_bytes = val_str.as_bytes();
                let row_len = (4 + 2 + 4 + val_bytes.len()) as u32;
                let mut row = vec![b'D'];
                row.extend_from_slice(&row_len.to_be_bytes());
                row.extend_from_slice(&1i16.to_be_bytes());
                row.extend_from_slice(&(val_bytes.len() as i32).to_be_bytes());
                row.extend_from_slice(val_bytes);
                row.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                io.write_all(&row).unwrap();
                io.flush().unwrap();
                serve_empty_pg_ledger(&mut io);
                read_pg_terminate(&mut io);
            });

            let certs = vec![ca_path.clone()];
            let dsn = format!("postgres://grdr:{pw}@{addr}/guardrails?sslmode=verify-full");
            let mut opts = PreflightOptions::for_profile("ha");
            opts.postgres_dsn = Some(&dsn);
            opts.object_store_dir = Some(&obj_dir);
            opts.cert_files = &certs;
            opts.boot_ca_pem = Some(&pki.ca_pem);
            opts.pg_clock_probe = PgClockProbe::Enforce;
            let rep = build_preflight_report_with_probes(&opts, true);
            srv_handle.join().unwrap();

            assert!(
                rep.checks.iter().any(
                    |c| c.name == "postgres_tls_negotiation" && c.outcome == CheckOutcome::Pass
                )
            );
            if tamper_sig {
                assert!(rep.checks.iter().any(|c| {
                    c.name == "postgres_clock_skew"
                        && c.outcome == CheckOutcome::Fail
                        && c.detail.contains("mismatch")
                }));
            } else {
                assert!(
                    rep.checks
                        .iter()
                        .any(|c| c.name == "postgres_clock_skew" && c.outcome == CheckOutcome::Pass),
                    "expected SCRAM+TLS clock skew pass: {:?}",
                    rep.checks
                );
                assert!(
                    rep.checks.iter().any(|c| {
                        c.name == "relational_schema" && c.outcome == CheckOutcome::Pass
                    })
                );
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn migrate_flags_debug_redacts_dsns() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestCli {
            #[command(flatten)]
            migrate: ServerMigrateArgs,
        }

        let mut pw_raw = [0u8; 12];
        grdr_crypto::fill_random(&mut pw_raw).unwrap();
        let pw = grdr_crypto::encode_lower_hex(&pw_raw);
        let op_pw = format!("op-{pw}");
        let mig_pw = format!("mig-{pw}");
        let parsed = TestCli::parse_from([
            "migrate",
            "--schema",
            "--postgres-dsn",
            &format!("postgres://grdr_runtime:{pw}@db.example.invalid/grdr?sslmode=verify-full"),
            "--migration-dsn",
            &format!("postgres://grdr_owner:{mig_pw}@db.example.invalid/grdr?sslmode=verify-full"),
        ]);
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains(&pw));
        assert!(!dbg.contains(&mig_pw));
        assert!(dbg.contains("[REDACTED]"));

        let parsed_import = TestCli::parse_from([
            "migrate",
            "--from-data-dir",
            "/tmp/src",
            "--postgres-dsn",
            &format!("postgres://grdr_runtime:{pw}@db.example.invalid/grdr?sslmode=verify-full"),
            "--operator-postgres-dsn",
            &format!(
                "postgres://grdr_operator:{op_pw}@db.example.invalid/grdr?sslmode=verify-full"
            ),
        ]);
        let dbg_import = format!("{parsed_import:?}");
        assert!(!dbg_import.contains(&pw));
        assert!(!dbg_import.contains(&op_pw));
        assert!(dbg_import.contains("[REDACTED]"));
    }
}
