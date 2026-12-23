// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::File;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_model::CodedError;
use grdr_server_config::{
    BOOT_CONFIG_PATH_ENV, BootFileKind, BootSettings, CODE_BOOT_CONFIG_UNREADABLE,
};

#[derive(Debug, Args)]
pub struct BootFlags {
    /// Boot configuration file.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// `server.profile`.
    #[arg(long)]
    profile: Option<String>,

    /// Console and API listen address, in host:port form.
    #[arg(long)]
    bind: Option<String>,

    /// Externally visible origin of the Console and token service.
    #[arg(long)]
    public_url: Option<String>,

    /// `server.release_manifest`: the release-manifest.json the Connect page lists installers from.
    #[arg(long)]
    release_manifest: Option<String>,

    /// `server.api.allowed_origins`: a browser origin that may call the API; repeat for more.
    #[arg(long = "allowed-origin", value_name = "ORIGIN")]
    allowed_origins: Vec<String>,

    /// Operator Plane listen address, in host:port form.
    #[arg(long)]
    operator_bind: Option<String>,

    /// Status-only listener for /livez and /readyz, in host:port form.
    #[arg(long)]
    management_bind: Option<String>,

    /// Listener for the Prometheus /metrics scrape, in host:port form.
    #[arg(long)]
    metrics_bind: Option<String>,

    /// `server.data_dir`.
    #[arg(long)]
    data_dir: Option<String>,

    /// `server.principals_file`: JSON file of configured principals.
    #[arg(long)]
    principals_file: Option<String>,

    /// `server.api.web_dir`.
    #[arg(long)]
    web_dir: Option<String>,

    /// `server.operator.web_dir`.
    #[arg(long)]
    operator_web_dir: Option<String>,

    /// `storage.bus.url`.
    #[arg(long)]
    nats_url: Option<String>,

    /// `storage.object_store.dir`.
    #[arg(long)]
    object_store_dir: Option<String>,

    /// Console HTTPS certificate chain PEM path.
    #[arg(long)]
    tls_cert_file: Option<String>,

    /// Console HTTPS private key PEM path.
    #[arg(long)]
    tls_key_file: Option<String>,

    /// Staged Console certificate chain PEM path with a new key, served once pinned devices accept it.
    #[arg(long)]
    tls_next_cert_file: Option<String>,

    /// Private key PEM path of the staged Console certificate.
    #[arg(long)]
    tls_next_key_file: Option<String>,

    /// Operator Plane HTTPS certificate chain PEM path.
    #[arg(long)]
    operator_tls_cert_file: Option<String>,

    /// Operator Plane HTTPS private key PEM path.
    #[arg(long)]
    operator_tls_key_file: Option<String>,

    /// Hostname or IP covered by the Operator Plane TLS certificate.
    #[arg(long)]
    operator_host: Option<String>,

    /// Optional PEM client CA bundle for Operator Plane mTLS.
    #[arg(long)]
    operator_client_ca_file: Option<String>,
}

impl BootFlags {
    pub fn load(self, env: &dyn Fn(&str) -> Option<String>) -> Result<BootSettings, CodedError> {
        let mut settings =
            BootSettings::load_installed(self.config.as_deref(), env, &verify_boot_file_trust)?;
        let flags = [
            ("server.profile", self.profile),
            ("server.api.listen", self.bind),
            ("server.public_url", self.public_url),
            ("server.release_manifest", self.release_manifest),
            ("server.operator.host", self.operator_host),
            ("server.operator.listen", self.operator_bind),
            ("server.management.listen", self.management_bind),
            ("server.metrics.listen", self.metrics_bind),
            ("server.data_dir", self.data_dir),
            ("server.principals_file", self.principals_file),
            ("server.api.web_dir", self.web_dir),
            ("server.operator.web_dir", self.operator_web_dir),
            ("storage.bus.url", self.nats_url),
            ("storage.object_store.dir", self.object_store_dir),
            ("tls.cert_file", self.tls_cert_file),
            ("tls.key_file", self.tls_key_file),
            ("tls.next_cert_file", self.tls_next_cert_file),
            ("tls.next_key_file", self.tls_next_key_file),
            ("tls.operator_cert_file", self.operator_tls_cert_file),
            ("tls.operator_key_file", self.operator_tls_key_file),
            ("tls.operator_client_ca_file", self.operator_client_ca_file),
        ];
        for (key, value) in flags {
            if let Some(value) = value {
                settings.set(key, &value)?;
            }
        }
        if !self.allowed_origins.is_empty() {
            settings.set(
                "server.api.allowed_origins",
                &self.allowed_origins.join(","),
            )?;
        }
        Ok(settings)
    }

    #[cfg(test)]
    pub fn resolve(
        self,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<grdr_server_config::BootConfig, CodedError> {
        self.load(env)?.resolve()
    }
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
                "Use a regular boot configuration file owned by root or the service user and not writable by others."
            }
            BootFileKind::Secret => {
                "Use a regular secret file owned by root or the service user and readable only by owner or service group."
            }
            BootFileKind::TrustBundle => {
                "Use a regular CA bundle owned by root or the service user and not writable by others."
            }
        };
        CodedError::new(CODE_BOOT_CONFIG_UNREADABLE, err.to_string(), next_step)
    })
}

#[cfg(test)]
pub(crate) fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if candidate.is_absolute()
                && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                    .and_then(|dir| {
                        grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                    })
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

#[cfg(test)]
pub(crate) fn create_private_scratch_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    #[cfg(not(unix))]
    grdr_peer_os::fs_open::create_private_dir_all(dir).unwrap();
}
