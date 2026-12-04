// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

const E1: MigrationStep = MigrationStep {
    version: 1,
    name: "0001_expand_a",
    phase: MigrationPhase::Expand,
    release: "0.1.0",
    requires: 0,
};
const E2: MigrationStep = MigrationStep {
    version: 2,
    name: "0002_expand_b",
    phase: MigrationPhase::Expand,
    release: "0.2.0",
    requires: 0,
};
const B2: MigrationStep = MigrationStep {
    version: 2,
    name: "0002_backfill_a",
    phase: MigrationPhase::Backfill,
    release: "0.2.0",
    requires: 0,
};
const C3: MigrationStep = MigrationStep {
    version: 3,
    name: "0003_contract_a",
    phase: MigrationPhase::Contract,
    release: "0.3.0",
    requires: 2,
};
const C3_SAME_RELEASE: MigrationStep = MigrationStep {
    version: 3,
    name: "0003_contract_a",
    phase: MigrationPhase::Contract,
    release: "0.2.0",
    requires: 2,
};
const E3_ON_DIVERGED_BRANCH: MigrationStep = MigrationStep {
    version: 3,
    name: "0003_expand_c",
    phase: MigrationPhase::Expand,
    release: "0.3.0",
    requires: 0,
};

const V1: &[DialectMigration] = &[DialectMigration {
    step: &E1,
    sql: "a",
}];
const V3: &[DialectMigration] = &[
    DialectMigration {
        step: &E1,
        sql: "a",
    },
    DialectMigration {
        step: &E2,
        sql: "b",
    },
    DialectMigration {
        step: &C3,
        sql: "c",
    },
];

#[derive(Default)]
struct MemLedger {
    rows: Vec<MigrationRecord>,
    ran: Vec<String>,
}

impl SchemaLedger for MemLedger {
    fn applied(&mut self) -> Result<Vec<MigrationRecord>, CodedError> {
        Ok(self.rows.clone())
    }

    fn apply(&mut self, step: &MigrationStep, sql: &str) -> Result<(), CodedError> {
        self.ran.push(sql.into());
        self.rows.push(MigrationRecord {
            version: step.version,
            name: step.name.into(),
            phase: step.phase,
            release: step.release.into(),
            requires: step.requires,
            applied_at: "t".into(),
        });
        Ok(())
    }
}

#[test]
fn shared_steps_validate() {
    let list: Vec<DialectMigration> = crate::RELATIONAL_SCHEMA_STEPS
        .iter()
        .map(|step| DialectMigration { step, sql: "" })
        .collect();
    validate_catalogue(&list).unwrap();
}

#[test]
fn additive_migration_does_not_repair_an_out_of_order_ledger() {
    let mut ledger = MemLedger::default();
    ledger.apply(&E2, "already applied").unwrap();
    let err = run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_DIVERGED);
    assert_eq!(ledger.ran, ["already applied"]);
}

#[test]
fn backfill_runs_at_start_and_keeps_older_releases_compatible() {
    let catalogue = [
        V1[0],
        DialectMigration {
            step: &B2,
            sql: "backfill",
        },
    ];
    let mut ledger = MemLedger::default();
    let pending = run_schema(&mut ledger, &catalogue, SchemaApply::Inspect).unwrap();
    assert_eq!(pending.status.pending[1].phase, MigrationPhase::Backfill);
    assert_eq!(
        pending.status.ensure_ready().unwrap_err().code,
        CODE_MIGRATION_PENDING
    );
    run_schema(&mut ledger, &catalogue, SchemaApply::Additive).unwrap();
    assert_eq!(ledger.ran, ["a", "backfill"]);

    let older = SchemaStatus::compute(V1, ledger.rows).unwrap();
    assert_eq!(older.unknown[0].phase, MigrationPhase::Backfill);
    older.ensure_ready().unwrap();
}

#[test]
fn additive_runs_leave_contract_pending() {
    let mut ledger = MemLedger::default();
    let before = run_schema(&mut ledger, V3, SchemaApply::Inspect).unwrap();
    assert_eq!(
        before.status.ensure_ready().unwrap_err().code,
        CODE_MIGRATION_PENDING
    );
    let report = run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap();
    assert_eq!(ledger.ran, ["a", "b"]);
    assert_eq!(report.status.pending.len(), 1);
    assert_eq!(report.status.pending[0].phase, MigrationPhase::Contract);
    report.status.ensure_ready().unwrap();

    let retry = run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap();
    assert!(retry.applied_now.is_empty());
    assert_eq!(retry.status.pending.len(), 1);
    assert_eq!(retry.status.required_version, 0);
}

#[test]
fn explicit_contract_applies_everything_once() {
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V3, SchemaApply::Contract).unwrap();
    run_schema(&mut ledger, V3, SchemaApply::Contract).unwrap();
    assert_eq!(ledger.ran, ["a", "b", "c"]);
}

#[test]
fn older_program_runs_on_newer_expand_but_refuses_contract() {
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap();
    let old = run_schema(&mut ledger, V1, SchemaApply::Additive).unwrap();
    assert_eq!(old.status.unknown.len(), 1);
    assert!(old.status.is_runnable());

    run_schema(&mut ledger, V3, SchemaApply::Contract).unwrap();
    let err = run_schema(&mut ledger, V1, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_SCHEMA_TOO_NEW);
    assert!(
        err.message
            .contains("needs a program that knows migration 2")
    );
    let inspected = run_schema(&mut ledger, V1, SchemaApply::Inspect).unwrap();
    assert!(!inspected.status.is_runnable());
}

#[test]
fn unreadable_ledger_row_is_strict() {
    let row = MigrationRecord::from_stored(99, "manual".into(), "?", "".into(), None, "t".into());
    assert_eq!(row.requires, 99);
    let mut ledger = MemLedger {
        rows: vec![row],
        ran: Vec::new(),
    };
    let err = run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_SCHEMA_TOO_NEW);
}

#[test]
fn unknown_expand_without_release_fails_closed() {
    let row = MigrationRecord::from_stored(
        99,
        "future".into(),
        "expand",
        "".into(),
        Some(0),
        "t".into(),
    );
    let status = SchemaStatus::compute(V3, vec![row]).unwrap();
    assert_eq!(
        status.ensure_runnable().unwrap_err().code,
        CODE_MIGRATION_SCHEMA_TOO_NEW
    );
}

#[test]
fn applied_contract_requires_an_applied_expand() {
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V3, SchemaApply::Contract).unwrap();
    ledger.rows.retain(|row| row.version != E2.version);

    let err = run_schema(&mut ledger, V1, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_DIVERGED);
    assert_eq!(ledger.ran, ["a", "b", "c"]);
}

#[test]
fn unknown_contract_cannot_claim_an_expand_from_the_same_release() {
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V3, SchemaApply::Contract).unwrap();
    ledger.rows[2].release = E2.release.into();

    let err = run_schema(&mut ledger, &V3[..2], SchemaApply::Inspect).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_DIVERGED);
}

#[test]
fn diverged_name_is_refused() {
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V1, SchemaApply::Additive).unwrap();
    ledger.rows[0].name = "other".into();
    let err = run_schema(&mut ledger, V1, SchemaApply::Inspect).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_DIVERGED);
}

#[test]
fn unexpected_version_inside_known_history_is_refused() {
    let catalogue = [
        V3[0],
        DialectMigration {
            step: &E3_ON_DIVERGED_BRANCH,
            sql: "c",
        },
    ];
    let mut ledger = MemLedger::default();
    run_schema(&mut ledger, V3, SchemaApply::Additive).unwrap();

    let err = run_schema(&mut ledger, &catalogue, SchemaApply::Additive).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_DIVERGED);
    assert_eq!(ledger.ran, ["a", "b"]);
}

#[test]
fn catalogue_rules_reject_contract_in_its_expand_release() {
    let bad = [
        DialectMigration { step: &E1, sql: "" },
        DialectMigration { step: &E2, sql: "" },
        DialectMigration {
            step: &C3_SAME_RELEASE,
            sql: "",
        },
    ];
    let err = validate_catalogue(&bad).unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_CATALOGUE);
    let reversed = [V3[1], V3[0]];
    assert!(validate_catalogue(&reversed).is_err());
    assert!(ReleaseVersion::parse("1.2").is_none());
    assert!(ReleaseVersion::parse("1.+2.0").is_none());
    assert!(ReleaseVersion::parse("1.2.3-").is_none());
    assert!(ReleaseVersion::parse("1.2.3+").is_none());
    assert!(ReleaseVersion::parse("1.2.3-rc 1").is_none());
    assert_eq!(
        ReleaseVersion::parse("1.2.3-rc.1").unwrap(),
        ReleaseVersion(1, 2, 3)
    );
    const QUOTED_NAME: MigrationStep = MigrationStep {
        version: 1,
        name: "0001_bad'name",
        phase: MigrationPhase::Expand,
        release: "0.1.0",
        requires: 0,
    };
    const CONTROL_NAME: MigrationStep = MigrationStep {
        version: 1,
        name: "0001_bad\nname",
        ..QUOTED_NAME
    };
    assert_eq!(
        validate_catalogue(&[DialectMigration {
            step: &QUOTED_NAME,
            sql: ""
        }])
        .unwrap_err()
        .code,
        CODE_MIGRATION_CATALOGUE
    );
    assert_eq!(
        validate_catalogue(&[DialectMigration {
            step: &CONTROL_NAME,
            sql: ""
        }])
        .unwrap_err()
        .code,
        CODE_MIGRATION_CATALOGUE
    );

    const ORPHAN_CONTRACT: MigrationStep = MigrationStep {
        version: 1,
        name: "0001_contract_without_expand",
        phase: MigrationPhase::Contract,
        release: "0.2.0",
        requires: 0,
    };
    assert_eq!(
        validate_catalogue(&[DialectMigration {
            step: &ORPHAN_CONTRACT,
            sql: ""
        }])
        .unwrap_err()
        .code,
        CODE_MIGRATION_CATALOGUE
    );
}
