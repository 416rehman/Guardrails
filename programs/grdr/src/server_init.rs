// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "server_init_certs.rs"]
mod certs;
#[path = "server_init_enrol.rs"]
mod enrol;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use certs::{TlsCertFiles, absolute, mounted_identity, read_ca, setup_failure};
use clap::{Args, ValueEnum};
use grdr_model::CodedError;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, sync_parent_dir};
use grdr_ports::server_boot::TlsCaKeys;
use grdr_server_config::render::{
    InstalledDefaults, RenderApiBoot, RenderBootConfig, RenderOperatorBoot, RenderServerBoot,
    RenderTlsBoot, is_unconfigured_defaults, read_installed_defaults,
};
use grdr_server_config::{
    BOOT_CONFIG_PATH_ENV, BootFileKind, BootSettings, CODE_BOOT_CONFIG_UNREADABLE,
    DatabaseReferences, check_distinct_tls_hosts, check_listeners_distinct,
};
use grdr_wire::x509_ca::x509_spki_sha256_hex;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use time::{Duration, OffsetDateTime};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::enrol_tls::{OriginTrust, https_origin};
use crate::fs_safe::{
    atomic_write_bytes, ensure_private_target_dir, secure_remove_dir_tree_nofollow,
};
use enrol::{EnrolmentMaterial, signed_enrolment_file};

/// The private CA certificate `--tls private-ca` writes beside the server's certificates.
const PRIVATE_CA_FILE: &str = "ca.pem";

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TlsMode {
    PrivateCa,
    Mounted,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Directory holding server data and generated credentials.
    #[arg(long, env = "GRDR_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Where to write server.toml. Defaults to server.toml in the data directory.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,
    /// HTTPS origin used by machines, including any published port.
    #[arg(long)]
    server_origin: String,
    #[arg(long, default_value = "0.0.0.0:8443")]
    bind: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:44444")]
    operator_bind: SocketAddr,
    /// Hostname or IP used to reach the Operator Plane.
    #[arg(long, default_value = "localhost", value_parser = Host::parse)]
    operator_host: Host,
    #[arg(long, value_enum, default_value = "private-ca")]
    tls: TlsMode,
    #[arg(long)]
    cert_file: Option<PathBuf>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    operator_cert_file: Option<PathBuf>,
    #[arg(long)]
    operator_key_file: Option<PathBuf>,
    /// Trust anchors for the console, when using a mounted private certificate.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    operator_client_ca_file: Option<PathBuf>,
    #[arg(long, default_value = "90", value_parser = clap::value_parser!(u16).range(1..=397))]
    leaf_valid_days: u16,
}

/// What `grdr server init` wrote, and the fingerprint a machine pins to join by it.
#[derive(Debug)]
struct Initialised {
    config: PathBuf,
    enrolment: PathBuf,
    fingerprint: String,
    fleet_key_fingerprint: String,
    server_key_fingerprint: String,
    fleet_pinned_key: String,
    server_pinned_key: String,
}

struct LocalCaKeys(PathBuf);

impl TlsCaKeys for LocalCaKeys {
    fn store_ca_key(&self, pkcs8: &[u8]) -> Result<(), String> {
        write(&self.0, pkcs8, true)
    }
}

pub fn run(args: &InitArgs) -> ExitCode {
    match initialise(args) {
        Ok(Initialised {
            config,
            enrolment,
            fingerprint,
            fleet_key_fingerprint,
            server_key_fingerprint,
            fleet_pinned_key,
            server_pinned_key,
        }) => {
            println!("Server configuration written to {}", config.display());
            println!("Enrolment file written to {}", enrolment.display());
            println!("Server certificate fingerprint: sha256:{fingerprint}");
            println!("Fleet signing key fingerprint: {fleet_key_fingerprint}");
            println!("Server signing key fingerprint: {server_key_fingerprint}");
            println!("Pinned key (fleet): {fleet_pinned_key}");
            println!("Pinned key (server): {server_pinned_key}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("GRDR-BOOT-0003: {err}");
            ExitCode::FAILURE
        }
    }
}

fn initialise(args: &InitArgs) -> Result<Initialised, String> {
    let trust = match (args.tls, args.ca_file.as_ref()) {
        (TlsMode::PrivateCa, _) | (TlsMode::Mounted, Some(_)) => OriginTrust::PinnedRoots,
        (TlsMode::Mounted, None) => OriginTrust::PublicRoots,
    };
    let origin = https_origin(&args.server_origin, trust).map_err(|err| err.to_string())?;
    let console_host = origin.host_str().ok_or("missing console host")?.to_owned();
    let operator_host = args.operator_host.to_string();
    check_distinct_tls_hosts(&console_host, &operator_host).map_err(|err| err.to_string())?;
    if args.bind.port() == 0 || args.operator_bind.port() == 0 {
        return Err("configure two distinct, nonzero listener addresses".into());
    }
    check_listeners_distinct(
        &args.bind.to_string(),
        &args.operator_bind.to_string(),
        None,
    )
    .map_err(|err| err.to_string())?;
    let mut default_candidates: Vec<&Path> = Vec::new();
    if let Some(cfg) = args.config.as_deref() {
        default_candidates.push(cfg);
    }
    default_candidates.push(Path::new("/etc/grdr/server.toml"));
    default_candidates.push(Path::new("/etc/grdr-server/server.toml"));
    let installed = read_installed_defaults(&default_candidates, &init_boot_file_trust)
        .map_err(|err| err.to_string())?;
    let raw_data_dir = args
        .data_dir
        .clone()
        .or_else(|| installed.data_dir.clone())
        .ok_or("configure --data-dir")?;
    let data = absolute(&raw_data_dir)?;
    ensure_private_target_dir(&data).map_err(|err| err.to_string())?;
    let config = args
        .config
        .as_deref()
        .map(absolute)
        .transpose()?
        .unwrap_or_else(|| data.join("server.toml"));
    let config_dir = config
        .parent()
        .ok_or("server configuration requires a parent directory")?;
    ensure_private_target_dir(config_dir).map_err(|err| err.to_string())?;
    let lock_path = config.with_added_extension("init-lock");
    crate::fs_safe::reject_symlinks_on_existing_prefixes(&lock_path)
        .map_err(|err| err.to_string())?;
    let lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .map_err(|err| err.to_string())?;
    grdr_peer_os::fs_open::set_private_file_mode(&lock).map_err(|err| err.to_string())?;
    lock.try_lock()
        .map_err(|err| format!("cannot lock {}: {err}", config.display()))?;
    match fs::symlink_metadata(&config) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || has_bootstrap_dir(&data)? {
                return Err(format!("{} already exists", config.display()));
            }
            if !is_unconfigured_defaults(&config, &init_boot_file_trust)
                .map_err(|err| err.to_string())?
            {
                return Err(format!("{} already exists", config.display()));
            }
        }
        Err(err) => return Err(format!("cannot inspect {}: {err}", config.display())),
    }

    let material = data.join(format!("bootstrap-{}", uuid::Uuid::now_v7()));
    ensure_private_target_dir(&material).map_err(|err| err.to_string())?;
    match write_installation(args, origin, &config, &data, &material, &installed) {
        Ok((enrolment, fingerprint, keys)) => {
            sync_parent_dir(config_dir).map_err(|err| err.to_string())?;
            Ok(Initialised {
                config,
                enrolment,
                fingerprint,
                fleet_key_fingerprint: keys.fleet_key_fingerprint,
                server_key_fingerprint: keys.server_key_fingerprint,
                fleet_pinned_key: keys.fleet_pinned_key,
                server_pinned_key: keys.server_pinned_key,
            })
        }
        Err(err) => {
            secure_remove_dir_tree_nofollow(&material).map_err(|cleanup| {
                format!("{err}; cannot remove {}: {cleanup}", material.display())
            })?;
            Err(err)
        }
    }
}

fn has_bootstrap_dir(data: &Path) -> Result<bool, String> {
    let entries =
        fs::read_dir(data).map_err(|err| format!("cannot read {}: {err}", data.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot inspect {}: {err}", data.display()))?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("bootstrap-")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_boot_file_trust(
    file: &fs::File,
    _path: &Path,
    kind: BootFileKind,
) -> Result<(), CodedError> {
    grdr_peer_os::fs_open::verify_open_boot_file_trust(file, kind == BootFileKind::Secret).map_err(
        |err| {
            CodedError::new(
                CODE_BOOT_CONFIG_UNREADABLE,
                err.to_string(),
                "Ensure boot files are owned by root or the service account without group/world write bits.",
            )
        },
    )
}

fn write_installation(
    args: &InitArgs,
    origin: Url,
    config: &Path,
    data: &Path,
    material: &Path,
    installed: &InstalledDefaults,
) -> Result<(PathBuf, String, EnrolmentMaterial), String> {
    let limits = crate::brand::cli_limits()?;
    let max_pem_bytes = limits.server_tls_max_pem_bytes;
    let host = origin.host().ok_or("missing console host")?.to_owned();
    let (console_tls, operator_tls, ca) = match args.tls {
        TlsMode::PrivateCa => {
            if args.cert_file.is_some()
                || args.key_file.is_some()
                || args.operator_cert_file.is_some()
                || args.operator_key_file.is_some()
                || args.ca_file.is_some()
            {
                return Err("select --tls mounted to supply certificates".into());
            }
            let ca_keys = LocalCaKeys(material.join("ca-key.pkcs8"));
            let (console, operator, ca) = private_ca(
                material,
                &ca_keys,
                &host,
                &args.operator_host,
                args.leaf_valid_days,
            )?;
            (console, operator, Some(ca))
        }
        TlsMode::Mounted => {
            let ca = args
                .ca_file
                .as_deref()
                .map(|path| read_ca(path, max_pem_bytes))
                .transpose()?;
            let console = mounted_identity(
                args.cert_file.as_deref(),
                args.key_file.as_deref(),
                &host,
                Some(&args.operator_host),
                ca.as_ref().map(|(_, roots)| roots),
                max_pem_bytes,
            )?;
            let operator = mounted_identity(
                args.operator_cert_file.as_deref(),
                args.operator_key_file.as_deref(),
                &args.operator_host,
                Some(&host),
                None,
                max_pem_bytes,
            )?;
            (console, operator, ca.map(|(pem, _)| pem))
        }
    };
    let fingerprint = leaf_spki_fingerprint(&console_tls.cert_file, max_pem_bytes)?;
    let client_ca_file = args
        .operator_client_ca_file
        .as_deref()
        .map(absolute)
        .transpose()?;
    if let Some(path) = &client_ca_file {
        read_ca(path, max_pem_bytes)?;
    }
    let (api_token_file, _) = write_token(material, "console-token")?;
    let (operator_token_file, _) = write_token(material, "operator-token")?;
    let (enrol_token_file, enrol_token) = write_token(material, "enrol-token")?;
    let enrol_path = material.join("enrol.toml");
    let public_url = origin.origin().ascii_serialization();
    let enrol_material = signed_enrolment_file(data, &public_url, enrol_token, ca)?;
    let write_result = (|| -> Result<(), String> {
        let max_credential_bytes = limits.enrolment_credential_max_bytes;
        if u64::try_from(enrol_material.bytes.len()).map_err(|err| err.to_string())?
            > max_credential_bytes
        {
            return Err("enrolment file exceeds the size limit".into());
        }
        write(&enrol_path, enrol_material.bytes.as_bytes(), true)?;
        let ca_file = match args.tls {
            TlsMode::PrivateCa => Some(material.join(PRIVATE_CA_FILE)),
            TlsMode::Mounted => args.ca_file.as_deref().map(absolute).transpose()?,
        };
        let boot = RenderBootConfig {
            server: RenderServerBoot {
                profile: Some("embedded".into()),
                data_dir: Some(data.to_owned()),
                public_url: Some(public_url),
                enroll_token_file: Some(enrol_token_file),
                api: RenderApiBoot {
                    listen: Some(args.bind.to_string()),
                    web_dir: installed.api_web_dir.clone(),
                    token_file: Some(api_token_file),
                },
                operator: RenderOperatorBoot {
                    host: Some(args.operator_host.to_string()),
                    listen: Some(args.operator_bind.to_string()),
                    web_dir: installed.operator_web_dir.clone(),
                    token_file: Some(operator_token_file),
                },
            },
            tls: RenderTlsBoot {
                cert_file: Some(console_tls.cert_file),
                key_file: Some(console_tls.key_file),
                next_cert_file: None,
                next_key_file: None,
                operator_cert_file: Some(operator_tls.cert_file),
                operator_key_file: Some(operator_tls.key_file),
                ca_file,
                operator_client_ca_file: client_ca_file,
            },
        };
        let text = boot.to_toml().map_err(|err| err.to_string())?;
        let validated = BootSettings::load_from_str(&text, config, &|_| None)
            .and_then(BootSettings::resolve)
            .map_err(|err| err.to_string())?;
        validated
            .validate_server_support()
            .and_then(|()| validated.validate_storage(DatabaseReferences::NONE))
            .map_err(|err| err.to_string())?;
        sync_parent_dir(material).map_err(|err| err.to_string())?;
        sync_parent_dir(data).map_err(|err| err.to_string())?;
        write(config, text.as_bytes(), true)?;
        Ok(())
    })();
    if let Err(err) = write_result {
        enrol_material.cleanup_created();
        return Err(err);
    }
    Ok((enrol_path, fingerprint, enrol_material))
}

/// The SPKI pin of the console certificate, the value `grdr join --server-fingerprint` takes.
fn leaf_spki_fingerprint(cert_file: &Path, max_pem_bytes: u64) -> Result<String, String> {
    let pem = certs::read_mounted_pem(cert_file, max_pem_bytes, false)?;
    let leaf = CertificateDer::pem_slice_iter(&pem)
        .next()
        .ok_or("the console certificate file holds no certificate")?
        .map_err(|err| err.to_string())?;
    x509_spki_sha256_hex(leaf.as_ref()).map_err(str::to_owned)
}

fn private_ca(
    material: &Path,
    ca_keys: &dyn TlsCaKeys,
    console_host: &Host,
    operator_host: &Host,
    leaf_days: u16,
) -> Result<(TlsCertFiles, TlsCertFiles, String), String> {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Guardrails Server CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(3650);

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| setup_failure("failed to generate CA keypair"))?;
    ca_keys.store_ca_key(&Zeroizing::new(ca_key.serialize_der()))?;
    let issuer = CertifiedIssuer::self_signed(params, ca_key)
        .map_err(|_| setup_failure("failed to self-sign CA certificate"))?;
    let ca_pem = issuer.pem();
    write(&material.join(PRIVATE_CA_FILE), ca_pem.as_bytes(), false)?;
    let console = issue_leaf(material, "console", console_host, &issuer, now, leaf_days)?;
    let operator = issue_leaf(material, "operator", operator_host, &issuer, now, leaf_days)?;
    Ok((console, operator, ca_pem))
}

fn issue_leaf(
    material: &Path,
    plane: &str,
    host: &Host,
    issuer: &CertifiedIssuer<'_, KeyPair>,
    now: OffsetDateTime,
    leaf_days: u16,
) -> Result<TlsCertFiles, String> {
    let san = match host {
        Host::Domain(name) => name.clone(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    let mut params = CertificateParams::new(vec![san])
        .map_err(|_| setup_failure("invalid certificate subject alternative name"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("Guardrails {plane}"));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(i64::from(leaf_days));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|_| setup_failure("failed to generate leaf keypair"))?;
    let cert = params
        .signed_by(&key, issuer)
        .map_err(|_| setup_failure("failed to sign leaf certificate"))?;
    let cert_file = material.join(format!("{plane}.pem"));
    let key_file = material.join(format!("{plane}-key.pem"));
    write(&cert_file, cert.pem().as_bytes(), false)?;
    let pem = Zeroizing::new(key.serialize_pem());
    write(&key_file, pem.as_bytes(), true)?;
    Ok(TlsCertFiles {
        cert_file,
        key_file,
    })
}

fn write_token(dir: &Path, name: &str) -> Result<(PathBuf, Zeroizing<String>), String> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    grdr_crypto::fill_random(entropy.as_mut()).map_err(|_| "cannot generate server credential")?;
    let token = Zeroizing::new(grdr_crypto::sha256_hex(entropy.as_ref()));
    let path = dir.join(name);
    write(&path, token.as_bytes(), true)?;
    Ok((path, token))
}

fn write(path: &Path, data: &[u8], private: bool) -> Result<(), String> {
    atomic_write_bytes(path, data, private).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airgap::server_keys::{KeysBackendArgs, ServerProfileArg};
    use clap::Parser as _;
    use grdr_server_config::state_layout::SIGNING_KEY_FILE;
    use grdr_wire::enrolment_file::{EnrolmentFile, key_fingerprint};
    use rustls::RootCertStore;
    use rustls_pki_types::PrivateKeyDer;

    #[derive(clap::Parser)]
    struct InitCommand {
        #[command(flatten)]
        args: InitArgs,
    }

    #[test]
    fn private_ca_init_creates_distinct_credentials_and_never_overwrites_boot_config() {
        let data_dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-{}", uuid::Uuid::now_v7()));
        let command = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--server-origin",
            "https://guardrails.example:8443",
        ])
        .expect("init args");
        let Initialised {
            config,
            enrolment: enrollment,
            fingerprint,
            fleet_key_fingerprint,
            server_key_fingerprint,
            fleet_pinned_key,
            server_pinned_key,
        } = initialise(&command.args).expect("first install");
        assert!(grdr_model::enrolment::is_spki_pin(&fingerprint));
        #[cfg(windows)]
        {
            let material = enrollment.parent().expect("bootstrap directory");
            let key = fs::File::open(material.join("ca-key.pkcs8")).expect("CA key");
            grdr_peer_os::fs_open::verify_open_file_trust(&key, false)
                .expect("CA key must be private");
        }
        let text = fs::read_to_string(&config).expect("config");
        let boot =
            grdr_server_config::BootSettings::load(Some(&config), &|_| None, &init_boot_file_trust)
                .expect("boot config loads")
                .resolve()
                .expect("boot config resolves");
        boot.validate_server_support()
            .expect("boot config passes server support checks");
        let file: EnrolmentFile =
            toml::from_str(&fs::read_to_string(enrollment).expect("enrolment file")).expect("TOML");
        let console_token =
            fs::read_to_string(boot.api.token_file.as_ref().expect("console token path"))
                .expect("console token");
        let operator_token = fs::read_to_string(
            boot.operator
                .token_file
                .as_ref()
                .expect("operator token path"),
        )
        .expect("operator token");
        let enrol_token = fs::read_to_string(
            boot.enroll_token_file
                .as_ref()
                .expect("enrolment token path"),
        )
        .expect("enrolment token");
        assert_eq!(file.token, enrol_token);
        assert_ne!(console_token, operator_token);
        assert_ne!(file.token, console_token);
        assert_ne!(file.token, operator_token);
        assert!(!text.contains(&file.token));
        let identity = file.verified_identity().expect("signed by its fleet key");
        assert_eq!(identity.server_origin, "https://guardrails.example:8443");
        let limits = grdr_schema::limits::load_embedded_limits()
            .expect("limits")
            .server
            .keys;
        let max_set = usize::try_from(limits.max_deployment_key_set_bytes).expect("max set bytes");
        let set = grdr_keys::OnlineKeySet::read(
            &data_dir.join(grdr_server_config::state_layout::DEPLOYMENT_KEYS_FILE),
            max_set,
        )
        .expect("read online key set")
        .expect("online key set must be placed");
        let port = grdr_keys::open_existing_key_port(
            &grdr_keys::KeyBackendConfig::default(),
            &data_dir.join(grdr_server_config::state_layout::ROOT_KEY_FILE),
            &limits,
        )
        .expect("root key must exist");
        let fleet_role =
            grdr_update::tuf_role_name(grdr_update::TufRole::Fleet).expect("fleet role name");
        let fleet_key = set
            .open_role(port.as_ref(), &fleet_role)
            .expect("open placed fleet key");
        let server_key =
            grdr_crypto::load_or_create_keypair(&data_dir.join(SIGNING_KEY_FILE)).expect("key");
        assert_ne!(fleet_key.key_id(), server_key.key_id());
        assert_eq!(
            identity.fleet_key.public_key_b64,
            fleet_key.public_key_b64()
        );
        assert_eq!(
            fleet_key_fingerprint,
            key_fingerprint(&fleet_key.public_key_b64()).expect("fleet key fingerprint")
        );
        assert_eq!(
            server_key_fingerprint,
            key_fingerprint(&server_key.public_key_b64()).expect("server key fingerprint")
        );
        assert_ne!(fleet_key_fingerprint, server_key_fingerprint);
        assert_ne!(fleet_key_fingerprint, format!("sha256:{fingerprint}"));
        assert!(fleet_pinned_key.contains("checkin-reply"));
        assert!(fleet_pinned_key.contains(&fleet_key.public_key_b64()));
        assert!(!server_pinned_key.contains("checkin-reply"));
        assert!(server_pinned_key.contains("policy-bundle"));
        assert!(server_pinned_key.contains(&server_key.public_key_b64()));
        let stored_id = grdr_server_config::identity::read_deployment_id(
            &data_dir,
            limits.max_deployment_id_bytes,
        )
        .expect("read deployment id")
        .expect("deployment id must be stored");
        assert_eq!(identity.deployment_id, stored_id);
        assert_eq!(identity.deployment_id, set.deployment_id);
        assert_eq!(
            boot.public_origin("0.0.0.0:8443".parse().expect("bind"))
                .expect("public origin")
                .as_str(),
            identity.server_origin.as_str()
        );
        assert!(
            identity
                .server_tls_anchors
                .as_ref()
                .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE"))
        );
        let grdr_server_config::ServerTlsConfig::KeyPair {
            cert_file: console, ..
        } = boot.tls.server
        else {
            panic!("console TLS missing");
        };
        let grdr_server_config::ServerTlsConfig::KeyPair {
            cert_file: operator,
            ..
        } = boot.tls.operator
        else {
            panic!("operator TLS missing");
        };
        assert_ne!(
            fs::read(console).expect("Console certificate"),
            fs::read(operator).expect("Operator certificate")
        );
        assert!(initialise(&command.args).is_err());
        assert_eq!(text, fs::read_to_string(&config).expect("original config"));
        fs::remove_dir_all(data_dir).expect("remove test data");
    }

    #[test]
    fn setup_replaces_unconfigured_placeholder_once_and_refuses_overwrite() {
        let root = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-pkg-{}", uuid::Uuid::now_v7()));
        let data_dir = root.join("data");
        crate::fs_safe::ensure_safe_dir_all(&data_dir, false).expect("data dir");
        let placeholder = root.join("server.toml");
        write(
            &placeholder,
            b"[server]\ndata_dir = \"/var/lib/grdr-server\"\n[server.api]\nweb_dir = \"/usr/share/grdr/web\"\n",
            true,
        )
        .expect("write placeholder");
        let command = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--config",
            placeholder.to_str().expect("UTF-8 placeholder path"),
            "--server-origin",
            "https://guardrails.example:8443",
        ])
        .expect("init args");
        assert!(initialise(&command.args).is_ok());
        let resolved = grdr_server_config::BootSettings::load(
            Some(&placeholder),
            &|_| None,
            &init_boot_file_trust,
        )
        .expect("load updated placeholder")
        .resolve()
        .expect("resolve updated placeholder");
        assert_eq!(
            resolved.api.web_dir.as_deref(),
            Some(Path::new("/usr/share/grdr/web"))
        );
        assert!(initialise(&command.args).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn setup_rejects_a_shared_console_and_operator_hostname() {
        let data_dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-{}", uuid::Uuid::now_v7()));
        let command = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--server-origin",
            "https://guardrails.example:8443",
            "--operator-host",
            "Guardrails.Example.",
        ])
        .expect("init args");
        assert!(
            initialise(&command.args)
                .expect_err("shared hostname")
                .contains("distinct")
        );
        assert!(!data_dir.exists());

        let loopback_cmd = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--server-origin",
            "https://127.0.0.1:8443",
            "--operator-host",
            "ops.guardrails.example",
            "--tls",
            "mounted",
        ])
        .expect("loopback init args");
        assert!(
            initialise(&loopback_cmd.args)
                .expect_err("loopback origin without a pinned root")
                .contains("loopback")
        );
        assert!(
            check_distinct_tls_hosts("127.0.0.1", "localhost")
                .expect_err("loopback alias")
                .message
                .contains("distinct")
        );
        assert!(!data_dir.exists());

        let overlap_cmd = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--server-origin",
            "https://guardrails.example:8443",
            "--operator-host",
            "ops.guardrails.example",
            "--bind",
            "0.0.0.0:8443",
            "--operator-bind",
            "127.0.0.1:8443",
        ])
        .expect("overlap init args");
        assert!(
            initialise(&overlap_cmd.args)
                .expect_err("overlapping listeners")
                .contains("overlap")
        );
        assert!(!data_dir.exists());
    }

    #[test]
    fn enrolment_anchors_contain_only_certificates() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-{}", uuid::Uuid::now_v7()));
        grdr_peer_os::fs_open::create_private_dir_all(&dir).expect("private temporary directory");
        let path = dir.join("bundle.pem");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().expect("CA key");
        let cert = params.self_signed(&key).expect("CA certificate");
        let bundle = format!("{}{}", cert.pem(), key.serialize_pem());
        atomic_write_bytes(&path, bundle.as_bytes(), true).expect("write bundle");

        let (anchors, _) = read_ca(&path, 128 * 1024).expect("CA anchors");
        assert!(
            PrivateKeyDer::from_pem_slice(anchors.as_bytes()).is_err(),
            "enrolment must never copy a private key"
        );
        assert_eq!(
            CertificateDer::from_pem_slice(anchors.as_bytes()).expect("exported CA"),
            cert.der().clone()
        );
        fs::remove_dir_all(dir).expect("remove test data");
    }

    #[test]
    fn mounted_console_requires_the_configured_name_and_private_anchor() {
        let ca = |name: &str| {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            CertifiedIssuer::self_signed(params, KeyPair::generate().expect("CA key"))
                .expect("CA certificate")
        };
        let issuer = ca("site CA");
        let other = ca("other CA");
        let key = KeyPair::generate().expect("leaf key");
        let mut params = CertificateParams::new(vec!["console.example".into()]).expect("SAN");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &issuer).expect("site certificate");
        let chain = [leaf.der().clone()];
        let roots = |cert: &CertificateDer<'static>| {
            let mut roots = RootCertStore::empty();
            roots.add(cert.clone()).expect("trust anchor");
            roots
        };
        let issuer_roots = roots(issuer.der());
        let other_roots = roots(other.der());
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("console.example".into()),
                Some(&Host::Domain("operator.example".into())),
                Some(&issuer_roots)
            )
            .is_ok()
        );
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("console.example".into()),
                Some(&Host::Domain("operator.example".into())),
                None
            )
            .is_ok()
        );
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("operator.example".into()),
                None,
                Some(&issuer_roots)
            )
            .is_err()
        );
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("console.example".into()),
                None,
                Some(&other_roots)
            )
            .is_err()
        );

        let mut wildcard = CertificateParams::new(vec!["*.example".into()]).expect("SAN");
        wildcard.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        wildcard.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let wildcard_leaf = wildcard.signed_by(&key, &issuer).expect("wildcard");
        assert!(
            certs::validate_mounted_chain(
                &[wildcard_leaf.der().clone()],
                &Host::Domain("console.example".into()),
                Some(&Host::Domain("operator.example".into())),
                Some(&issuer_roots),
            )
            .is_err()
        );

        let mut no_ku = CertificateParams::new(vec!["console.example".into()]).expect("SAN");
        no_ku.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let bad_leaf = no_ku
            .signed_by(&KeyPair::generate().expect("k"), &issuer)
            .expect("bad leaf");
        assert!(
            certs::validate_mounted_chain(
                &[bad_leaf.der().clone()],
                &Host::Domain("console.example".into()),
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn custom_config_outside_data_dir_gets_private_dacls_and_failure_wipes_material() {
        let root = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-sep-{}", uuid::Uuid::now_v7()));
        let data_dir = root.join("data");
        let cfg_dir = root.join("cfg");
        crate::fs_safe::ensure_safe_dir_all(&data_dir, false).expect("pre-existing dir");
        crate::fs_safe::ensure_safe_dir_all(&cfg_dir, false).expect("pre-existing cfg dir");
        let cfg_path = cfg_dir.join("custom-server.toml");
        let command = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--config",
            cfg_path.to_str().expect("utf8"),
            "--server-origin",
            "https://guardrails.example:8443",
        ])
        .expect("init args");
        let written_cfg = initialise(&command.args).expect("install").config;
        let cfg_file = open_nofollow_file(&written_cfg, OpenNofollowAccess::ReadOnly, 0o600)
            .expect("open server.toml");
        grdr_peer_os::fs_open::verify_open_private_file(&cfg_file)
            .expect("external server.toml must have private permissions/DACL");

        let bad_cmd = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--config",
            root.join("cfg2/second.toml").to_str().expect("utf8"),
            "--server-origin",
            "https://guardrails.example:8443",
            "--tls",
            "mounted",
        ])
        .expect("bad mounted args");
        assert!(initialise(&bad_cmd.args).is_err());
        let bootstrap_leftovers: Vec<_> = fs::read_dir(&data_dir)
            .expect("data_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("bootstrap-"))
            .collect();
        assert_eq!(bootstrap_leftovers.len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn init_reuses_preplaced_online_key_set() {
        let data_dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-preplaced-{}", uuid::Uuid::now_v7()));
        crate::fs_safe::ensure_private_target_dir(&data_dir).expect("data dir");
        let backend = KeysBackendArgs {
            profile: ServerProfileArg::Embedded,
            data_dir: Some(data_dir.clone()),
            object_store_dir: None,
            keys_config: None,
        };
        let store = backend
            .open_for_place("pre-ceremony", Some("dep-preplaced-0001"))
            .expect("open for place");
        let placed = store
            .place("pre-ceremony", Some("dep-preplaced-0001"))
            .expect("place");
        let placed_fleet = placed
            .keys
            .iter()
            .find(|k| k.role == grdr_update::TufRole::Fleet)
            .expect("fleet key");

        let command = InitCommand::try_parse_from([
            "init",
            "--data-dir",
            data_dir.to_str().expect("UTF-8 temp path"),
            "--server-origin",
            "https://guardrails.example:8443",
        ])
        .expect("init args");
        let init = initialise(&command.args).expect("init with preplaced keys");
        let file: EnrolmentFile =
            toml::from_str(&fs::read_to_string(init.enrolment).expect("enrolment file"))
                .expect("TOML");
        let identity = file
            .verified_identity()
            .expect("signed by preplaced fleet key");
        assert_eq!(identity.deployment_id, "dep-preplaced-0001");
        assert_eq!(identity.fleet_key.key_id, placed_fleet.key_id);
        assert_eq!(
            identity.fleet_key.public_key_b64,
            placed_fleet.public_key_b64
        );
        let _ = fs::remove_dir_all(data_dir);
    }

    #[test]
    fn init_refuses_matching_signing_key_and_corrupt_or_foreign_key_sets() {
        use grdr_server_config::state_layout::{DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE};

        let make_preplaced = |tag: &str| {
            let dir = crate::fs_safe::private_test_base_dir()
                .join(format!("grdr-init-{tag}-{}", uuid::Uuid::now_v7()));
            crate::fs_safe::ensure_private_target_dir(&dir).expect("data dir");
            let backend = KeysBackendArgs {
                profile: ServerProfileArg::Embedded,
                data_dir: Some(dir.clone()),
                object_store_dir: None,
                keys_config: None,
            };
            let store = backend
                .open_for_place("pre-ceremony", Some("dep-preplaced-0002"))
                .expect("open for place");
            store
                .place("pre-ceremony", Some("dep-preplaced-0002"))
                .expect("place");
            (dir, store)
        };
        let init_cmd = |dir: &Path| {
            InitCommand::try_parse_from([
                "init",
                "--data-dir",
                dir.to_str().expect("UTF-8 temp path"),
                "--server-origin",
                "https://guardrails.example:8443",
            ])
            .expect("init args")
        };

        let (same_dir, same_store) = make_preplaced("same-key");
        let (_, fleet_key) = same_store.fleet_signer().expect("fleet key");
        grdr_crypto::write_private_key_bytes(
            &same_dir.join(SIGNING_KEY_FILE),
            fleet_key.seed_b64().as_bytes(),
            grdr_crypto::KeyFileScope::User,
            true,
        )
        .expect("write matching signing key");
        assert!(
            initialise(&init_cmd(&same_dir).args)
                .expect_err("matching key refused")
                .contains("matches")
        );
        assert!(!same_dir.join("server.toml").exists());
        assert!(same_dir.join(DEPLOYMENT_KEYS_FILE).exists());
        assert!(same_dir.join(ROOT_KEY_FILE).exists());
        assert!(same_dir.join(SIGNING_KEY_FILE).exists());
        let _ = fs::remove_dir_all(same_dir);

        let (tampered_dir, _) = make_preplaced("tampered");
        fs::write(
            tampered_dir.join(DEPLOYMENT_KEYS_FILE),
            b"{\"deployment_id\":1}",
        )
        .expect("tamper set");
        assert!(initialise(&init_cmd(&tampered_dir).args).is_err());
        assert!(!tampered_dir.join("server.toml").exists());
        let _ = fs::remove_dir_all(tampered_dir);

        let (wrong_root_dir, _) = make_preplaced("wrong-root");
        fs::remove_file(wrong_root_dir.join(ROOT_KEY_FILE)).expect("remove root");
        let limits = grdr_schema::limits::load_embedded_limits()
            .expect("limits")
            .server
            .keys;
        grdr_keys::open_key_port(
            &grdr_keys::KeyBackendConfig::default(),
            &wrong_root_dir.join(ROOT_KEY_FILE),
            &limits,
        )
        .expect("replacement root");
        assert!(initialise(&init_cmd(&wrong_root_dir).args).is_err());
        assert!(!wrong_root_dir.join("server.toml").exists());
        let _ = fs::remove_dir_all(wrong_root_dir);

        let (non_local_dir, _) = make_preplaced("non-local");
        let set_path = non_local_dir.join(DEPLOYMENT_KEYS_FILE);
        let mut set_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&set_path).expect("read set")).expect("json");
        set_json["kek"]["backend"] = serde_json::json!("aws-kms");
        fs::write(&set_path, serde_json::to_vec(&set_json).expect("encode"))
            .expect("write non-local set");
        assert!(initialise(&init_cmd(&non_local_dir).args).is_err());
        assert!(!non_local_dir.join("server.toml").exists());
        let _ = fs::remove_dir_all(non_local_dir);

        let cleanup_dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-init-cleanup-{}", uuid::Uuid::now_v7()));
        crate::fs_safe::ensure_private_target_dir(&cleanup_dir).expect("cleanup dir");
        let mat = signed_enrolment_file(
            &cleanup_dir,
            "https://guardrails.example:8443",
            Zeroizing::new("tok".into()),
            None,
        )
        .expect("fresh material");
        let keys_lock =
            cleanup_dir.join(grdr_server_config::state_layout::DEPLOYMENT_KEYS_LOCK_FILE);
        let root_lock = cleanup_dir.join(grdr_server_config::state_layout::ROOT_KEY_LOCK_FILE);
        assert!(cleanup_dir.join(DEPLOYMENT_KEYS_FILE).exists());
        assert!(cleanup_dir.join(SIGNING_KEY_FILE).exists());
        assert!(keys_lock.exists());
        assert!(root_lock.exists());
        assert!(!enrol::is_not_found(Path::new("invalid\0path")));
        assert!(!enrol::is_not_found(
            &cleanup_dir.join(DEPLOYMENT_KEYS_FILE)
        ));
        mat.cleanup_created();
        assert!(!cleanup_dir.join(DEPLOYMENT_KEYS_FILE).exists());
        assert!(!cleanup_dir.join(ROOT_KEY_FILE).exists());
        assert!(!cleanup_dir.join(SIGNING_KEY_FILE).exists());
        assert!(
            !cleanup_dir
                .join(grdr_server_config::state_layout::DEPLOYMENT_ID_FILE)
                .exists()
        );
        assert!(keys_lock.exists(), "lock files must never be unlinked");
        assert!(root_lock.exists(), "lock files must never be unlinked");
        let _ = fs::remove_dir_all(cleanup_dir);
    }
}
