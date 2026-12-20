// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use grdr_server_config::BootSettings;
use grdr_server_config::state_layout::same_dir;
use zeroize::Zeroizing;

use crate::server_migrate::CODE_MIGRATE_INVALID_TARGET;
use crate::server_preflight::boot::{SecretDsn, verify_boot_file_trust};

/// What the operator passed on the command line for the target cluster.
pub(crate) struct TargetFlags {
    pub(crate) to: Option<String>,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) object_store_dir: Option<PathBuf>,
    pub(crate) postgres_dsn: Option<SecretDsn>,
    pub(crate) operator_postgres_dsn: Option<SecretDsn>,
    pub(crate) nats_url: Option<String>,
    pub(crate) outbox_key_file: Option<PathBuf>,
}

/// The target cluster, read from its boot configuration when one is given so the migration
/// writes exactly where, and trusts exactly what, the cluster server will.
pub(crate) struct TargetSettings {
    pub(crate) profile: Option<String>,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) object_store_dir: Option<PathBuf>,
    pub(crate) postgres_dsn: Option<Zeroizing<String>>,
    pub(crate) operator_postgres_dsn: Option<Zeroizing<String>>,
    pub(crate) bus_url: Option<String>,
    pub(crate) bus_credentials: Option<Zeroizing<String>>,
    pub(crate) ca_pem: Option<String>,
    pub(crate) outbox_key_file: Option<PathBuf>,
}

pub(crate) fn resolve_target(
    config: Option<&Path>,
    flags: TargetFlags,
) -> Result<TargetSettings, CodedError> {
    let dsn = flags.postgres_dsn.map(SecretDsn::into_zeroizing);
    let operator_dsn = flags.operator_postgres_dsn.map(SecretDsn::into_zeroizing);
    let Some(config) = config else {
        return Ok(TargetSettings {
            profile: flags.to,
            data_dir: flags.data_dir,
            object_store_dir: flags.object_store_dir,
            postgres_dsn: dsn,
            operator_postgres_dsn: operator_dsn,
            bus_url: flags.nats_url,
            bus_credentials: None,
            ca_pem: None,
            outbox_key_file: flags.outbox_key_file,
        });
    };
    let env = |name: &str| std::env::var(name).ok();
    let boot =
        BootSettings::load_installed(Some(config), &env, &verify_boot_file_trust)?.resolve()?;
    let refs =
        boot.resolve_references(dsn, operator_dsn, None, None, None, &verify_boot_file_trust)?;
    if boot.profile == ProfileKind::Embedded {
        return Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            format!(
                "`{}` configures an embedded server, not a cluster.",
                config.display()
            ),
            "Pass the boot configuration of the ha or distributed server you are migrating to.",
        ));
    }
    let profile = agree(
        "--to",
        flags.to,
        Some(boot.profile.as_str().to_string()),
        |a, b| ProfileKind::parse(a).ok() == ProfileKind::parse(b).ok(),
    )?;
    let data_dir = agree(
        "--target-data-dir",
        flags.data_dir,
        boot.data_dir.clone(),
        |a, b| same_dir(a, b),
    )?;
    let object_store_dir = agree(
        "--target-object-store-dir",
        flags.object_store_dir,
        boot.object_store.dir.clone(),
        |a, b| same_dir(a, b),
    )?;
    let bus_url = agree(
        "--nats-url",
        flags.nats_url,
        boot.bus_url.clone(),
        |a, b| a.trim() == b.trim(),
    )?;
    let outbox_key_file = agree(
        "--outbox-key-file",
        flags.outbox_key_file,
        boot.outbox_key_file.clone(),
        |a, b| same_dir(a, b),
    )?;
    Ok(TargetSettings {
        profile,
        data_dir,
        object_store_dir,
        postgres_dsn: refs.database_dsn,
        operator_postgres_dsn: refs.operator_database_dsn,
        bus_url,
        bus_credentials: refs.bus_credentials,
        ca_pem: refs.ca_pem,
        outbox_key_file,
    })
}

/// A flag may repeat the configuration but never contradict it.
fn agree<T: std::fmt::Debug>(
    flag: &str,
    from_flag: Option<T>,
    from_config: Option<T>,
    same: impl Fn(&T, &T) -> bool,
) -> Result<Option<T>, CodedError> {
    match (from_flag, from_config) {
        (Some(f), Some(c)) if !same(&f, &c) => Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            format!("{flag} {f:?} contradicts the target configuration ({c:?})."),
            format!("Drop {flag} and let the target's boot configuration decide."),
        )),
        (Some(f), _) => Ok(Some(f)),
        (None, c) => Ok(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_may_repeat_the_target_configuration_but_not_contradict_it() {
        let same = |a: &String, b: &String| a == b;
        assert_eq!(
            agree("--to", Some("ha".to_string()), Some("ha".to_string()), same).unwrap(),
            Some("ha".to_string())
        );
        assert_eq!(
            agree("--to", None, Some("ha".to_string()), same).unwrap(),
            Some("ha".to_string())
        );
        let err = agree(
            "--to",
            Some("distributed".to_string()),
            Some("ha".to_string()),
            same,
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_MIGRATE_INVALID_TARGET);
    }

    #[test]
    fn without_a_configuration_the_flags_describe_the_target() {
        let target = resolve_target(
            None,
            TargetFlags {
                to: Some("ha".into()),
                data_dir: None,
                object_store_dir: Some(PathBuf::from("objects")),
                postgres_dsn: Some(SecretDsn::from("postgres://grdr@db/grdr".to_owned())),
                operator_postgres_dsn: None,
                nats_url: None,
                outbox_key_file: None,
            },
        )
        .unwrap();
        assert_eq!(target.profile.as_deref(), Some("ha"));
        assert_eq!(target.object_store_dir, Some(PathBuf::from("objects")));
        assert!(target.bus_credentials.is_none());
    }
}
