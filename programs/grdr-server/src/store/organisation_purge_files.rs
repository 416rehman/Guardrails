// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::Path;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::operator_namespaces::OPERATOR_DISK_PURGES;
use grdr_ports::{OperatorKvRepo as _, OrgId};
use grdr_rel_sqlite::purge_organisation_file;
use grdr_server_config::state_layout;

use super::super::organisation::OrganisationDirectory;

const PER_ORG_STATE_FILES: &[&str] = &[
    state_layout::SIGNING_KEY_FILE,
    state_layout::ENROLMENT_DIGEST_KEY_FILE,
    state_layout::FEDERATION_FILE,
    state_layout::DEPLOYMENT_ID_FILE,
    state_layout::RESPOND_FILE,
];
const ORGANISATION_SQLITE_FILES: &[&str] = &[
    state_layout::JOBS_FILE,
    state_layout::BUS_FILE,
    state_layout::LAKE_CATALOGUE_FILE,
    state_layout::OUTBOX_JOBS_FILE,
];

pub(super) fn disk_holds_local_state(
    dir: &Path,
    org: &OrgId,
    primary_org: &OrgId,
    directory: &OrganisationDirectory,
) -> Result<bool, CodedError> {
    if directory
        .get_operator_kv(OPERATOR_DISK_PURGES, org.as_str())?
        .is_some()
    {
        return Ok(false);
    }
    if directory
        .initial()?
        .is_some_and(|current| &current.id != org && current.has_tenant_data())
    {
        return Ok(false);
    }
    let marker = dir.join(state_layout::ORGANISATION_DELETED_FILE);
    let marked = marker.is_file()
        && (org == primary_org
            || fs::read_to_string(&marker).is_ok_and(|raw| raw.trim() == org.as_str()));
    Ok(!marked)
}

pub(super) fn purge_disk_local(
    dir: &Path,
    org: &OrgId,
    directory: &OrganisationDirectory,
) -> Result<(), CodedError> {
    purge_local_files(dir, org)?;
    directory.put_operator_kv(OPERATOR_DISK_PURGES, org.as_str(), "true")?;
    let no_other_live = directory
        .initial()?
        .is_none_or(|current| &current.id == org || !current.has_tenant_data());
    if no_other_live {
        let marker = dir.join(state_layout::ORGANISATION_DELETED_FILE);
        fs::write(&marker, org.as_str()).map_err(|err| removal_failed(&marker, &err))?;
    }
    Ok(())
}

pub(crate) fn purge_local_files(dir: &Path, org: &OrgId) -> Result<(), CodedError> {
    for name in ORGANISATION_SQLITE_FILES {
        purge_organisation_file(&dir.join(name), org)?;
    }
    for path in PER_ORG_STATE_FILES.iter().map(|name| dir.join(name)) {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(removal_failed(&path, &err)),
        }
    }
    let secrets = dir.join(state_layout::OUTBOX_SECRETS_DIR);
    match fs::remove_dir_all(&secrets) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(removal_failed(&secrets, &err)),
    }
}

pub(crate) fn removal_failed(path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!(
            "Removing deleted organisation state {}: {err}",
            path.display()
        ),
        "Verify state directory permissions.",
    )
}

pub(super) fn join_error(err: &tokio::task::JoinError) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Tenant task failed while deleting an organisation: {err}"),
        "Inspect server logs and retry.",
    )
}
