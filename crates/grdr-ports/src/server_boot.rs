// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub trait TlsCaKeys {
    fn store_ca_key(&self, pkcs8: &[u8]) -> Result<(), String>;
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BootConfig {
    pub server: ServerBoot,
    pub operator: OperatorBoot,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerBoot {
    pub bind: Option<SocketAddr>,
    pub public_url: Option<String>,
    pub profile: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_token_file: Option<PathBuf>,
    pub enrol_token_file: Option<PathBuf>,
    pub tls: TlsFiles,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OperatorBoot {
    pub host: Option<String>,
    pub bind: Option<SocketAddr>,
    pub token_file: Option<PathBuf>,
    pub client_ca_file: Option<PathBuf>,
    pub tls: TlsFiles,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsFiles {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}
