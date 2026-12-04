// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "server_init_certs.rs"]
mod certs;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use certs::{absolute, cert_error, mounted_identity, read_ca};
use clap::{Args, ValueEnum};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, sync_parent_dir};
use grdr_ports::server_boot::{BootConfig, OperatorBoot, ServerBoot, TlsCaKeys, TlsFiles};
use grdr_wire::enrolment_file::{ENROLMENT_FILE_VERSION, EnrolmentFile};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::enrol_tls::https_origin;
use crate::fs_safe::{
    atomic_write_bytes, ensure_private_target_dir, secure_remove_dir_tree_nofollow,
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TlsMode {
    PrivateCa,
    Mounted,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Directory holding server data and generated credentials.
    #[arg(long, env = "GRDR_DATA_DIR")]
    data_dir: PathBuf,
    /// Where to write server.toml. Defaults to server.toml in the data directory.
    #[arg(long, env = "GRDR_SERVER_CONFIG")]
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

struct LocalCaKeys(PathBuf);

impl TlsCaKeys for LocalCaKeys {
    fn store_ca_key(&self, pkcs8: &[u8]) -> Result<(), String> {
        write(&self.0, pkcs8, true)
    }
}

pub fn run(args: &InitArgs) -> ExitCode {
    match initialise(args) {
        Ok((config, enrolment)) => {
            println!("Server configuration written to {}", config.display());
            println!("Enrolment file written to {}", enrolment.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("GRDR-BOOT-0003: {err}");
            ExitCode::FAILURE
        }
    }
}

fn initialise(args: &InitArgs) -> Result<(PathBuf, PathBuf), String> {
    let origin = https_origin(&args.server_origin).map_err(|err| err.to_string())?;
    let operator_host = args.operator_host.to_string();
    if origin.host_str().is_some_and(|host| {
        host.trim_end_matches('.')
            .eq_ignore_ascii_case(operator_host.trim_end_matches('.'))
    }) {
        return Err("the Console and Operator Plane require distinct hostnames".into());
    }
    if args.bind == args.operator_bind || args.bind.port() == 0 || args.operator_bind.port() == 0 {
        return Err("configure two distinct, nonzero listener addresses".into());
    }
    let data = absolute(&args.data_dir)?;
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
        Ok(_) => return Err(format!("{} already exists", config.display())),
        Err(err) => return Err(format!("cannot inspect {}: {err}", config.display())),
    }

    let material = data.join(format!("bootstrap-{}", uuid::Uuid::now_v7()));
    ensure_private_target_dir(&material).map_err(|err| err.to_string())?;
    match write_installation(args, origin, &config, &data, &material) {
        Ok(enrolment) => {
            sync_parent_dir(config_dir).map_err(|err| err.to_string())?;
            Ok((config, enrolment))
        }
        Err(err) => {
            secure_remove_dir_tree_nofollow(&material).map_err(|cleanup| {
                format!("{err}; cannot remove {}: {cleanup}", material.display())
            })?;
            Err(err)
        }
    }
}

fn write_installation(
    args: &InitArgs,
    origin: Url,
    config: &Path,
    data: &Path,
    material: &Path,
) -> Result<PathBuf, String> {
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
                ca.as_ref().map(|(_, roots)| roots),
                max_pem_bytes,
            )?;
            let operator = mounted_identity(
                args.operator_cert_file.as_deref(),
                args.operator_key_file.as_deref(),
                &args.operator_host,
                None,
                max_pem_bytes,
            )?;
            (console, operator, ca.map(|(pem, _)| pem))
        }
    };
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
    let enrol_bytes = Zeroizing::new(
        toml::to_string(&EnrolmentFile {
            version: ENROLMENT_FILE_VERSION,
            server_origin: public_url.clone(),
            token: enrol_token.to_string(),
            server_tls_anchors: ca,
        })
        .map_err(|_| "cannot encode enrolment file")?,
    );
    let max_credential_bytes = limits.enrolment_credential_max_bytes;
    if u64::try_from(enrol_bytes.len()).map_err(|err| err.to_string())? > max_credential_bytes {
        return Err("enrolment file exceeds the size limit".into());
    }
    write(&enrol_path, enrol_bytes.as_bytes(), true)?;
    let boot = BootConfig {
        server: ServerBoot {
            bind: Some(args.bind),
            public_url: Some(public_url),
            profile: Some("embedded".into()),
            data_dir: Some(data.to_owned()),
            api_token_file: Some(api_token_file),
            enrol_token_file: Some(enrol_token_file),
            tls: console_tls,
        },
        operator: OperatorBoot {
            host: Some(args.operator_host.to_string()),
            bind: Some(args.operator_bind),
            token_file: Some(operator_token_file),
            client_ca_file,
            tls: operator_tls,
        },
    };
    let text = toml::to_string(&boot).map_err(|_| "cannot encode server configuration")?;
    sync_parent_dir(material).map_err(|err| err.to_string())?;
    sync_parent_dir(data).map_err(|err| err.to_string())?;
    write(config, text.as_bytes(), true)?;
    Ok(enrol_path)
}

fn private_ca(
    material: &Path,
    ca_keys: &dyn TlsCaKeys,
    console_host: &Host,
    operator_host: &Host,
    leaf_days: u16,
) -> Result<(TlsFiles, TlsFiles, String), String> {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Guardrails Server CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(3650);

    let ca_key = KeyPair::generate().map_err(|_| cert_error("failed to generate CA keypair"))?;
    ca_keys.store_ca_key(&Zeroizing::new(ca_key.serialize_der()))?;
    let issuer = CertifiedIssuer::self_signed(params, ca_key)
        .map_err(|_| cert_error("failed to self-sign CA certificate"))?;
    let ca_pem = issuer.pem();
    write(&material.join("ca.pem"), ca_pem.as_bytes(), false)?;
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
) -> Result<TlsFiles, String> {
    let san = match host {
        Host::Domain(name) => name.clone(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };
    let mut params = CertificateParams::new(vec![san])
        .map_err(|_| cert_error("invalid certificate subject alternative name"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, format!("Guardrails {plane}"));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(i64::from(leaf_days));
    let key = KeyPair::generate().map_err(|_| cert_error("failed to generate leaf keypair"))?;
    let cert = params
        .signed_by(&key, issuer)
        .map_err(|_| cert_error("failed to sign leaf certificate"))?;
    let cert_file = material.join(format!("{plane}.pem"));
    let key_file = material.join(format!("{plane}-key.pem"));
    write(&cert_file, cert.pem().as_bytes(), false)?;
    let pem = Zeroizing::new(key.serialize_pem());
    write(&key_file, pem.as_bytes(), true)?;
    Ok(TlsFiles {
        cert_file: Some(cert_file),
        key_file: Some(key_file),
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
    use clap::Parser as _;
    use rustls::RootCertStore;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};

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
        let (config, enrollment) = initialise(&command.args).expect("first install");
        #[cfg(windows)]
        {
            let material = enrollment.parent().expect("bootstrap directory");
            let key = fs::File::open(material.join("ca-key.pkcs8")).expect("CA key");
            grdr_peer_os::fs_open::verify_open_file_trust(&key, false)
                .expect("CA key must be private");
        }
        let text = fs::read_to_string(&config).expect("config");
        let boot: BootConfig = toml::from_str(&text).expect("boot config");
        let file: EnrolmentFile =
            toml::from_str(&fs::read_to_string(enrollment).expect("enrolment file")).expect("TOML");
        let console_token =
            fs::read_to_string(boot.server.api_token_file.expect("console token path"))
                .expect("console token");
        let operator_token =
            fs::read_to_string(boot.operator.token_file.expect("operator token path"))
                .expect("operator token");
        let enrol_token =
            fs::read_to_string(boot.server.enrol_token_file.expect("enrolment token path"))
                .expect("enrolment token");
        assert_eq!(file.token, enrol_token);
        assert_ne!(console_token, operator_token);
        assert_ne!(file.token, console_token);
        assert_ne!(file.token, operator_token);
        assert!(!text.contains(&file.token));
        assert_eq!(file.server_origin, "https://guardrails.example:8443");
        assert_eq!(
            boot.server.public_url.as_deref(),
            Some(file.server_origin.as_str())
        );
        assert!(
            file.server_tls_anchors
                .as_ref()
                .is_some_and(|pem| pem.contains("BEGIN CERTIFICATE"))
        );
        let console = boot.server.tls.cert_file.expect("console cert");
        let operator = boot.operator.tls.cert_file.expect("Operator cert");
        assert_ne!(
            fs::read(console).expect("Console certificate"),
            fs::read(operator).expect("Operator certificate")
        );
        assert!(initialise(&command.args).is_err());
        assert_eq!(text, fs::read_to_string(config).expect("original config"));
        fs::remove_dir_all(data_dir).expect("remove test data");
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
                .contains("distinct hostnames")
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
                Some(&issuer_roots)
            )
            .is_ok()
        );
        assert!(
            certs::validate_mounted_chain(&chain, &Host::Domain("console.example".into()), None)
                .is_ok()
        );
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("operator.example".into()),
                Some(&issuer_roots)
            )
            .is_err()
        );
        assert!(
            certs::validate_mounted_chain(
                &chain,
                &Host::Domain("console.example".into()),
                Some(&other_roots)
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
        let (written_cfg, _) = initialise(&command.args).expect("install");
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
}
