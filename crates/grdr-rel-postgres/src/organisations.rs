// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{OperatorKvRepo, OrgId};

use crate::config::{CODE_PG_IO, CODE_PG_RLS, PostgresConfig};
use crate::store::PostgresRelationalStore;
use crate::wire::WireStatement;

const ROLE_SCOPE: &str = "
    WITH reachable_roles AS (
        SELECT oid, rolsuper, rolbypassrls FROM pg_catalog.pg_roles
        WHERE pg_has_role(oid, 'MEMBER')
    ),
    tenant_tables AS (
        SELECT relation.* FROM pg_catalog.pg_class AS relation
        WHERE relation.relkind IN ('r', 'p')
        AND (relation.relnamespace = to_regnamespace(current_schema()) OR pg_table_is_visible(relation.oid))
        AND relation.relnamespace IS DISTINCT FROM to_regnamespace('pg_catalog')
        AND relation.relnamespace IS DISTINCT FROM to_regnamespace('information_schema')
        AND NOT (
            relation.relname = 'organisation'
            AND relation.relnamespace = to_regnamespace(current_schema())
            AND pg_table_is_visible(relation.oid)
        )
        AND EXISTS (
            SELECT FROM pg_catalog.pg_attribute AS column_info
            WHERE column_info.attrelid = relation.oid
            AND column_info.attname = 'organisation_id'
            AND NOT column_info.attisdropped
        )
    )
    SELECT 'blocked' WHERE EXISTS (
        SELECT FROM reachable_roles WHERE rolsuper OR rolbypassrls
    ) OR ";

const OPERATOR_SCOPE: &str = "EXISTS (
    SELECT FROM tenant_tables AS relation CROSS JOIN reachable_roles AS role
    WHERE pg_has_role(role.oid, relation.relowner, 'MEMBER')
       OR has_any_column_privilege(role.oid, relation.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
       OR has_table_privilege(role.oid, relation.oid, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
)";

const TENANT_SCOPE: &str = "EXISTS (
    SELECT FROM tenant_tables AS relation CROSS JOIN reachable_roles AS role
    WHERE pg_has_role(role.oid, relation.relowner, 'MEMBER')
       OR has_table_privilege(role.oid, relation.oid, 'TRUNCATE')
       OR NOT relation.relrowsecurity
       OR NOT relation.relforcerowsecurity
       OR NOT pg_table_is_visible(relation.oid)
) OR EXISTS (
    SELECT FROM pg_catalog.pg_class AS dir CROSS JOIN reachable_roles AS role
    WHERE (dir.relnamespace = to_regnamespace(current_schema()) OR pg_table_is_visible(dir.oid))
      AND dir.relkind = 'r'
      AND dir.relname IN ('organisation', 'operator_kv')
      AND (
          has_any_column_privilege(role.oid, dir.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
          OR has_table_privilege(role.oid, dir.oid, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
      )
)";

/// Result of [`PostgresOrganisationDirectory::insert_idempotent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertIdempotentOutcome {
    Inserted,
    Existing(String),
}

/// Organisation metadata through the operator's separate database role.
pub struct PostgresOrganisationDirectory(PostgresRelationalStore);

impl PostgresOrganisationDirectory {
    pub fn connect(config: PostgresConfig) -> Result<Self, CodedError> {
        let store = Self(PostgresRelationalStore::connect(config)?);
        if store.0.role_scope_blocked(OPERATOR_SCOPE)? {
            return Err(CodedError::new(
                CODE_PG_RLS,
                "The operator database role has privileges on tenant tables.",
                "Grant the operator role access to the organisation directory only.",
            ));
        }
        Ok(store)
    }

    pub fn bootstrap(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        self.query(
            "INSERT INTO organisation (organisation_id, initial, record) VALUES ($1, 1, $2)
             ON CONFLICT (initial) DO NOTHING RETURNING record",
            vec![Some(org.as_str().into()), Some(record.into())],
        )?;
        Ok(())
    }

    pub fn initial(&self) -> Result<Option<String>, CodedError> {
        Ok(self
            .query("SELECT record FROM organisation WHERE initial = 1", vec![])?
            .pop())
    }

    pub fn insert(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        self.query(
            "INSERT INTO organisation (organisation_id, record) VALUES ($1, $2) RETURNING record",
            vec![Some(org.as_str().into()), Some(record.into())],
        )?;
        Ok(())
    }

    pub fn insert_idempotent(
        &self,
        org: &OrgId,
        created_by: &str,
        request_id: Option<&str>,
        record: &str,
    ) -> Result<InsertIdempotentOutcome, CodedError> {
        let trimmed = request_id.map(str::trim).filter(|id| !id.is_empty());
        let Some(req_id) = trimmed else {
            self.query(
                "INSERT INTO organisation (organisation_id, created_by, request_id, record)
                 VALUES ($1, $2, NULL, $3) RETURNING record",
                vec![
                    Some(org.as_str().into()),
                    Some(created_by.into()),
                    Some(record.into()),
                ],
            )?;
            return Ok(InsertIdempotentOutcome::Inserted);
        };
        let inserted = self.query(
            "INSERT INTO organisation (organisation_id, created_by, request_id, record)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (created_by, request_id)
             WHERE request_id IS NOT NULL AND request_id <> ''
             DO NOTHING
             RETURNING record",
            vec![
                Some(org.as_str().into()),
                Some(created_by.into()),
                Some(req_id.into()),
                Some(record.into()),
            ],
        )?;
        if !inserted.is_empty() {
            return Ok(InsertIdempotentOutcome::Inserted);
        }
        if let Some(existing) = self.find_by_request_id(created_by, req_id)? {
            return Ok(InsertIdempotentOutcome::Existing(existing));
        }
        Err(CodedError::new(
            CODE_PG_IO,
            "Organisation request idempotency lookup found no existing record after conflict.",
            "Retry CreateOrganisation with a fresh request_id.",
        ))
    }

    pub fn find_by_request_id(
        &self,
        created_by: &str,
        request_id: &str,
    ) -> Result<Option<String>, CodedError> {
        Ok(self
            .query(
                "SELECT record FROM organisation WHERE created_by = $1 AND request_id = $2",
                vec![Some(created_by.into()), Some(request_id.into())],
            )?
            .pop())
    }

    pub fn record(&self, org: &OrgId) -> Result<Option<String>, CodedError> {
        Ok(self
            .query(
                "SELECT record FROM organisation WHERE organisation_id = $1",
                vec![Some(org.as_str().into())],
            )?
            .pop())
    }

    pub fn list(&self) -> Result<Vec<String>, CodedError> {
        self.query(
            "SELECT record FROM organisation ORDER BY organisation_id",
            vec![],
        )
    }

    pub fn list_page(
        &self,
        after: Option<&OrgId>,
        limit: usize,
    ) -> Result<Vec<String>, CodedError> {
        let fetch = limit.saturating_add(1).to_string();
        match after {
            Some(last) => self.query(
                "SELECT record FROM organisation WHERE organisation_id > $1 ORDER BY organisation_id ASC LIMIT $2::bigint",
                vec![Some(last.as_str().into()), Some(fetch)],
            ),
            None => self.query(
                "SELECT record FROM organisation ORDER BY organisation_id ASC LIMIT $1::bigint",
                vec![Some(fetch)],
            ),
        }
    }

    /// The database clock in Unix milliseconds.
    pub fn now_ms(&self) -> Result<i64, CodedError> {
        self.query(
            "SELECT floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint::text",
            vec![],
        )?
        .pop()
        .and_then(|ms| ms.parse().ok())
        .ok_or_else(|| {
            CodedError::new(
                CODE_PG_IO,
                "The database did not report its clock.",
                "Check the PostgreSQL connection and retry.",
            )
        })
    }

    pub fn compare_and_set(
        &self,
        org: &OrgId,
        expected: &str,
        next: &str,
    ) -> Result<bool, CodedError> {
        Ok(!self.query(
            "UPDATE organisation SET record = $3 WHERE organisation_id = $1 AND record = $2 RETURNING record",
            vec![Some(org.as_str().into()), Some(expected.into()), Some(next.into())],
        )?.is_empty())
    }

    fn query(&self, sql: &str, params: Vec<Option<String>>) -> Result<Vec<String>, CodedError> {
        Ok(self
            .0
            .execute_wire_statements(&[], &[WireStatement { sql, params }])?
            .into_iter()
            .flatten()
            .filter_map(|row| row.into_iter().next().flatten())
            .collect())
    }
}

/// The operator realm's records, read and written only through the operator role.
impl OperatorKvRepo for PostgresOrganisationDirectory {
    fn put_operator_kv(
        &self,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        self.0.put_operator_kv(namespace, key, value_json)
    }

    fn put_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        self.0
            .put_operator_kv_if_unchanged(namespace, key, expected, value_json)
    }

    fn get_operator_kv(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        self.0.get_operator_kv(namespace, key)
    }

    fn list_operator_kv(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        self.0.list_operator_kv(namespace)
    }

    fn delete_operator_kv(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        self.0.delete_operator_kv(namespace, key)
    }

    fn delete_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        self.0
            .delete_operator_kv_if_unchanged(namespace, key, expected)
    }
}

impl PostgresRelationalStore {
    pub fn verify_tenant_role(&self) -> Result<(), CodedError> {
        if self.role_scope_blocked(TENANT_SCOPE)? {
            return Err(CodedError::new(
                CODE_PG_RLS,
                "PostgreSQL tenant row security or role isolation checks failed.",
                "Apply the database migrations and use a non-owner role with tenant DML privileges only.",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn role_scope_sql_for_test(operator: bool) -> String {
        if operator {
            format!("{ROLE_SCOPE}{OPERATOR_SCOPE}")
        } else {
            format!("{ROLE_SCOPE}{TENANT_SCOPE}")
        }
    }

    fn role_scope_blocked(&self, scope: &str) -> Result<bool, CodedError> {
        let sql = format!("{ROLE_SCOPE}{scope}");
        let statements = [WireStatement {
            sql: &sql,
            params: vec![],
        }];
        let rows = self.execute_wire_statements(&[], &statements)?;
        Ok(rows.iter().any(|rows| !rows.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ports::{SingleCtx, TenantCtx};

    const TENANT_ROWS: &[(&str, &str)] = &[
        (
            "device",
            "$1, 'd', 'host', 'os', 'arch', false, now(), '{}'",
        ),
        (
            "session_summary",
            "$1, 's', 'd', 'agent', null, now(), now(), '{}'",
        ),
        (
            "finding",
            "$1, 'f', 's', 'd', 'medium', 'open', now(), '{}'",
        ),
        ("policy_pack", "$1, 'p', 'pack', '1.0.0', 'stable', '{}'"),
        ("user_profile", "$1, 'u', 'user', '', '', 'pseudonym', '{}'"),
        ("tenant_kv", "$1, 'test', 'key', '{}', now()"),
        ("entity_search_index", "$1, 'device', 'd', 'd', 'host', ''"),
    ];

    #[test]
    #[ignore = "requires PostgreSQL 18 with migrations and separate directory and tenant roles"]
    fn rls_filters_unqualified_queries_and_checks_role_boundaries() {
        let tenant_dsn = std::env::var("GRDR_TEST_TENANT_POSTGRES_DSN").unwrap();
        let directory_dsn = std::env::var("GRDR_TEST_DIRECTORY_POSTGRES_DSN").unwrap();
        let config = |dsn: &str| PostgresConfig::parse_dsn(dsn).unwrap();
        let tenant = PostgresRelationalStore::connect(config(&tenant_dsn)).unwrap();
        tenant.verify_tenant_role().unwrap();
        assert!(PostgresOrganisationDirectory::connect(config(&tenant_dsn)).is_err());
        assert!(
            PostgresRelationalStore::connect(config(&directory_dsn))
                .unwrap()
                .verify_tenant_role()
                .is_err()
        );

        let a = SingleCtx::new(OrgId::new("org_rls_test_a").unwrap());
        let b = SingleCtx::new(OrgId::new("org_rls_test_b").unwrap());
        let a_binding = tenant.rls_guard_sql_for_write(&a).unwrap();
        let b_binding = tenant.rls_guard_sql_for_write(&b).unwrap();
        for (table, values) in TENANT_ROWS {
            let insert = format!("INSERT INTO {table} VALUES ({values}) ON CONFLICT DO NOTHING");
            let insert_for = |ctx: &SingleCtx| WireStatement {
                sql: &insert,
                params: vec![Some(ctx.organisation_id().to_string())],
            };
            tenant
                .execute_wire_statements(&a_binding, &[insert_for(&a)])
                .unwrap();
            tenant
                .execute_wire_statements(&b_binding, &[insert_for(&b)])
                .unwrap();
            assert!(
                tenant
                    .execute_wire_statements(&a_binding, &[insert_for(&b)])
                    .is_err(),
                "cross-organisation insert into {table}"
            );

            let query = format!("SELECT organisation_id FROM {table}");
            let read = |binding| {
                tenant
                    .execute_wire_statements(
                        binding,
                        &[WireStatement {
                            sql: &query,
                            params: vec![],
                        }],
                    )
                    .unwrap()
            };
            assert_eq!(
                read(&a_binding),
                vec![vec![vec![Some(a.organisation_id().to_string())]]],
                "{table}"
            );
            assert_eq!(
                read(&b_binding),
                vec![vec![vec![Some(b.organisation_id().to_string())]]],
                "{table}"
            );
            assert!(read(&[]).iter().all(Vec::is_empty), "{table}");
        }

        let directory_db = PostgresRelationalStore::connect(config(&directory_dsn)).unwrap();
        for table in ["device", "finding", "tenant_kv"] {
            assert!(
                directory_db
                    .execute_wire_statements(
                        &[],
                        &[WireStatement {
                            sql: &format!("SELECT * FROM {table} LIMIT 1"),
                            params: vec![],
                        }],
                    )
                    .is_err(),
                "operator directory role must not SELECT tenant table {table}"
            );
        }

        let set = TenantCtx::set("missing_snapshot", vec![a.organisation_id().clone()]).unwrap();
        let binding = tenant.rls_guard_sql_for_read(&set).unwrap();
        let set_query = WireStatement {
            sql: "SELECT organisation_id FROM tenant_kv",
            params: vec![],
        };
        assert!(
            tenant
                .execute_wire_statements(&binding, &[set_query])
                .unwrap()
                .iter()
                .all(Vec::is_empty)
        );
        let set_write = WireStatement {
            sql: "DELETE FROM tenant_kv",
            params: vec![],
        };
        assert!(
            tenant
                .execute_wire_statements(&binding, &[set_write])
                .is_err()
        );
    }

    #[test]
    fn role_scope_and_migrations_force_rls_on_every_tenant_table_and_delete() {
        let tenant_sql = PostgresRelationalStore::role_scope_sql_for_test(false);
        let operator_sql = PostgresRelationalStore::role_scope_sql_for_test(true);
        for sql in [&tenant_sql, &operator_sql] {
            assert!(sql.contains("pg_has_role(oid, 'MEMBER')"));
            assert!(sql.contains("pg_has_role(role.oid, relation.relowner, 'MEMBER')"));
            assert!(sql.contains("to_regnamespace(current_schema())"));
            assert!(sql.contains("pg_table_is_visible(relation.oid)"));
            assert!(!sql.contains("'SET'"));
            assert!(!sql.contains("'organisation'::regclass"));
        }
        assert!(operator_sql.contains("'SELECT,INSERT,UPDATE,REFERENCES'"));
        assert!(operator_sql.contains("'DELETE,TRUNCATE,TRIGGER,MAINTAIN'"));
        for sql in [&tenant_sql, &operator_sql] {
            assert!(!sql.contains("outbox_schedule"));
        }
        assert!(tenant_sql.contains("OR NOT relation.relforcerowsecurity"));

        let core_sql = crate::POSTGRES_MIGRATIONS[0].sql;
        assert!(
            core_sql.contains("delegation_snapshot_delete_scope ON delegation_snapshot FOR DELETE")
        );
        assert!(core_sql.contains("idx_organisation_create_request"));
        assert!(core_sql.contains("UNIQUE INDEX IF NOT EXISTS idx_organisation_create_request"));

        let outbox_sql = crate::POSTGRES_MIGRATIONS[3].sql;
        assert!(!outbox_sql.contains("outbox_schedule"));
        assert!(outbox_sql.contains("'grdr_job_step'"));
    }
}
