// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rusqlite::OptionalExtension;
use rusqlite::types::Value;

use grdr_model::{CodedError, Finding, PolicyPack};
use grdr_ports::{
    EntityKind, EntitySearchHit, MigrationRecord, PolicyRepo, ProfileKind, RelationalStorePort,
    SingleCtx, StoredPolicyPack, TenantCtx, TenantUserRecord, UserRepo,
};

use crate::dialect::{PostgresSqlRegistry, PostgresStatementId};
use crate::store::{
    PostgresRelationalStore, StoreBackend, append_org_params, decode_json, delete_search_parent,
    encode_json, in_placeholders, insert_search_row, pg_sql_err, query_json_rows,
};
use crate::wire::WireStatement;
use crate::wire_repos::{
    org_array_param, search_sync_statements, wire_applied_migrations, wire_get_json,
    wire_list_json, wire_search_entities, wire_trusted_clock_ms,
};

impl PostgresRelationalStore {
    pub fn write_policy_audit(
        &self,
        ctx: &SingleCtx,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        (audit_namespace, audit_key): (&str, &str),
        audit_json: &str,
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        let org = ctx.organisation_id().as_str();
        let rls = self.rls_guard_sql_for_write(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            let mut stmts = Vec::new();
            for pack in packs {
                stmts.extend(wire_pack_statements(org, pack, encode_json(pack)?));
            }
            for id in removed_pack_ids {
                stmts.push(WireStatement {
                    sql: PostgresSqlRegistry::sql_for(PostgresStatementId::DeletePolicyPackById),
                    params: vec![Some(org.into()), Some((*id).into())],
                });
                stmts.extend(search_sync_statements(org, &format!("pack:{id}"), &[]));
            }
            if let Some(finding) = finding {
                stmts.extend(crate::repos_core::wire_finding_statements(org, finding)?);
            }
            stmts.push(crate::repos_kv::wire_put_kv(
                org,
                audit_namespace,
                audit_key,
                audit_json,
            ));
            self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        for pack in packs {
            write_pack(&tx, org, pack, &encode_json(pack)?)?;
        }
        for id in removed_pack_ids {
            tx.execute(
                "DELETE FROM policy_pack WHERE organisation_id = ?1 AND pack_id = ?2",
                rusqlite::params![org, id],
            )
            .map_err(pg_sql_err)?;
            delete_search_parent(&tx, org, &format!("pack:{id}"))?;
        }
        if let Some(finding) = finding {
            crate::repos_core::write_finding(&tx, org, finding)?;
        }
        crate::repos_kv::write_kv(&tx, org, audit_namespace, audit_key, audit_json)?;
        tx.commit().map_err(pg_sql_err)
    }
}

fn wire_pack_statements(
    org: &str,
    pack: &PolicyPack,
    payload: String,
) -> Vec<WireStatement<'static>> {
    let parent_key = format!("pack:{}", pack.id);
    let subtitles: Vec<String> = pack
        .rules
        .iter()
        .map(|r| format!("{} {}", r.id, pack.name))
        .collect();
    let search_rows: Vec<_> = pack
        .rules
        .iter()
        .zip(subtitles.iter())
        .map(|(r, sub)| {
            (
                EntityKind::Rule,
                r.id.as_str(),
                r.title.as_str(),
                sub.as_str(),
            )
        })
        .collect();
    let mut stmts = vec![WireStatement {
        sql: PostgresSqlRegistry::sql_for(PostgresStatementId::UpsertPolicyPack),
        params: vec![
            Some(org.to_string()),
            Some(pack.id.clone()),
            Some(pack.name.clone()),
            Some(pack.version.clone()),
            Some(pack.channel.clone()),
            Some(payload),
        ],
    }];
    stmts.extend(search_sync_statements(org, &parent_key, &search_rows));
    stmts
}

fn write_pack(
    conn: &rusqlite::Transaction<'_>,
    org: &str,
    pack: &PolicyPack,
    payload: &str,
) -> Result<(), CodedError> {
    let parent_key = format!("pack:{}", pack.id);
    conn.execute(
        "INSERT INTO policy_pack (organisation_id, pack_id, name, version, channel, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(organisation_id, pack_id) DO UPDATE SET
           name = excluded.name,
           version = excluded.version,
           channel = excluded.channel,
           payload_json = excluded.payload_json",
        rusqlite::params![org, pack.id, pack.name, pack.version, pack.channel, payload],
    )
    .map_err(pg_sql_err)?;

    delete_search_parent(conn, org, &parent_key)?;
    for rule in &pack.rules {
        insert_search_row(
            conn,
            org,
            EntityKind::Rule,
            &rule.id,
            &parent_key,
            &rule.title,
            &format!("{} {}", rule.id, pack.name),
        )?;
    }
    Ok(())
}

impl PolicyRepo for PostgresRelationalStore {
    fn delete_pack_if_unchanged(
        &self,
        ctx: &SingleCtx,
        stored: &StoredPolicyPack,
    ) -> Result<bool, CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        let org = ctx.organisation_id().as_str();
        let parent_key = format!("pack:{}", stored.row_id);
        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = [WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::DeletePolicyPack),
                params: vec![
                    Some(org.into()),
                    Some(stored.row_id.clone()),
                    Some(stored.payload_json.clone()),
                    Some(parent_key),
                ],
            }];
            let result = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(result.first().is_some_and(|rows| !rows.is_empty()));
        }
        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        let removed = tx.execute(
            "DELETE FROM policy_pack WHERE organisation_id = ?1 AND pack_id = ?2 AND payload_json = ?3",
            rusqlite::params![org, stored.row_id, stored.payload_json],
        ).map_err(pg_sql_err)?;
        if removed == 0 {
            return Ok(false);
        }
        delete_search_parent(&tx, org, &parent_key)?;
        tx.commit().map_err(pg_sql_err)?;
        Ok(true)
    }

    fn upsert_pack(&self, ctx: &SingleCtx, pack: &PolicyPack) -> Result<(), CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        let payload = encode_json(pack)?;
        let org = ctx.organisation_id().as_str();

        if matches!(self.backend, StoreBackend::WireTcp) {
            let stmts = wire_pack_statements(org, pack, payload);
            let _ = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        write_pack(&tx, org, pack, &payload)?;
        tx.commit().map_err(pg_sql_err)?;
        Ok(())
    }

    fn get_pack(&self, ctx: &TenantCtx, pack_id: &str) -> Result<Option<PolicyPack>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_get_json(
                self,
                &rls,
                PostgresStatementId::GetPolicyPack,
                vec![Some(pack_id.to_string()), Some(org_array_param(ctx))],
            );
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 2);
        let sql = format!(
            "SELECT payload_json FROM policy_pack WHERE pack_id = ?1 AND organisation_id IN ({placeholders}) LIMIT 1"
        );
        let mut params = vec![Value::from(pack_id.to_string())];
        append_org_params(ctx, &mut params);
        let raw: Option<String> = conn
            .query_row(&sql, rusqlite::params_from_iter(params), |r| r.get(0))
            .optional()
            .map_err(pg_sql_err)?;
        raw.map(|s| decode_json(&s)).transpose()
    }

    fn list_pack_rows(&self, ctx: &TenantCtx) -> Result<Vec<StoredPolicyPack>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_list_json(
                self,
                &rls,
                PostgresStatementId::ListPolicyPacks,
                vec![Some(org_array_param(ctx))],
            );
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 1);
        let sql = format!(
            "SELECT json_object('row_id', pack_id, 'payload_json', payload_json)
             FROM policy_pack WHERE organisation_id IN ({placeholders}) ORDER BY pack_id ASC"
        );
        let mut params = Vec::new();
        append_org_params(ctx, &mut params);
        query_json_rows(&conn, &sql, params)
    }
}

impl UserRepo for PostgresRelationalStore {
    fn upsert_user(&self, ctx: &SingleCtx, user: &TenantUserRecord) -> Result<(), CodedError> {
        let rls = self.rls_guard_sql_for_write(ctx)?;
        let payload = encode_json(user)?;
        let org = ctx.organisation_id().as_str();
        let parent_key = format!("user:{}", user.id);

        if matches!(self.backend, StoreBackend::WireTcp) {
            let subtitle = format!("{} {}", user.email, user.department);
            let search_rows = vec![(
                EntityKind::User,
                user.id.as_str(),
                user.display_name.as_str(),
                subtitle.as_str(),
            )];
            let mut stmts = vec![WireStatement {
                sql: PostgresSqlRegistry::sql_for(PostgresStatementId::UpsertUser),
                params: vec![
                    Some(org.to_string()),
                    Some(user.id.clone()),
                    Some(user.display_name.clone()),
                    Some(user.email.clone()),
                    Some(user.department.clone()),
                    Some(user.pseudonym_id.clone()),
                    Some(payload),
                ],
            }];
            stmts.extend(search_sync_statements(org, &parent_key, &search_rows));
            let _ = self.execute_wire_statements(&rls, &stmts)?;
            return Ok(());
        }

        let mut conn = self.lock_offline()?;
        let tx = conn.transaction().map_err(pg_sql_err)?;
        tx.execute(
            "INSERT INTO user_profile (organisation_id, user_id, display_name, email, department, pseudonym_id, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(organisation_id, user_id) DO UPDATE SET
               display_name = excluded.display_name,
               email = excluded.email,
               department = excluded.department,
               pseudonym_id = excluded.pseudonym_id,
               payload_json = excluded.payload_json",
            rusqlite::params![
                org,
                user.id,
                user.display_name,
                user.email,
                user.department,
                user.pseudonym_id,
                payload
            ],
        )
        .map_err(pg_sql_err)?;

        delete_search_parent(&tx, org, &parent_key)?;
        insert_search_row(
            &tx,
            org,
            EntityKind::User,
            &user.id,
            &parent_key,
            &user.display_name,
            &format!("{} {}", user.email, user.department),
        )?;
        tx.commit().map_err(pg_sql_err)?;
        Ok(())
    }

    fn get_user(
        &self,
        ctx: &TenantCtx,
        user_id: &str,
    ) -> Result<Option<TenantUserRecord>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_get_json(
                self,
                &rls,
                PostgresStatementId::GetUser,
                vec![Some(user_id.to_string()), Some(org_array_param(ctx))],
            );
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 2);
        let sql = format!(
            "SELECT payload_json FROM user_profile WHERE user_id = ?1 AND organisation_id IN ({placeholders}) LIMIT 1"
        );
        let mut params = vec![Value::from(user_id.to_string())];
        append_org_params(ctx, &mut params);
        let raw: Option<String> = conn
            .query_row(&sql, rusqlite::params_from_iter(params), |r| r.get(0))
            .optional()
            .map_err(pg_sql_err)?;
        raw.map(|s| decode_json(&s)).transpose()
    }

    fn list_users(&self, ctx: &TenantCtx) -> Result<Vec<TenantUserRecord>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_list_json(
                self,
                &rls,
                PostgresStatementId::ListUsers,
                vec![Some(org_array_param(ctx))],
            );
        }

        let conn = self.lock_offline()?;
        let placeholders = in_placeholders(ctx.organisation_ids().len(), 1);
        let sql = format!(
            "SELECT payload_json FROM user_profile WHERE organisation_id IN ({placeholders}) ORDER BY user_id ASC"
        );
        let mut params = Vec::new();
        append_org_params(ctx, &mut params);
        query_json_rows(&conn, &sql, params)
    }
}

impl RelationalStorePort for PostgresRelationalStore {
    fn profile(&self) -> ProfileKind {
        ProfileKind::Ha
    }

    fn search_entities(
        &self,
        ctx: &TenantCtx,
        query: &str,
        limit: usize,
    ) -> Result<Vec<EntitySearchHit>, CodedError> {
        let rls = self.rls_guard_sql_for_read(ctx)?;
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_search_entities(self, &rls, ctx, &needle, limit);
        }

        let pattern = format!("%{needle}%");
        let conn = self.lock_offline()?;
        let org_count = ctx.organisation_ids().len();
        let placeholders = in_placeholders(org_count, 2);
        let limit_idx = org_count.saturating_add(2);
        let sql = format!(
            "SELECT entity_kind, entity_id, title, subtitle
             FROM entity_search_index
             WHERE organisation_id IN ({placeholders}) AND (LOWER(title) LIKE ?1 OR LOWER(subtitle) LIKE ?1)
             ORDER BY entity_id ASC
             LIMIT ?{limit_idx}"
        );
        let mut params = vec![Value::from(pattern)];
        append_org_params(ctx, &mut params);
        params.push(Value::from(i64::try_from(limit).unwrap_or(i64::MAX)));

        let mut stmt = conn.prepare(&sql).map_err(pg_sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(pg_sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            let (kind_str, entity_id, title, subtitle) = item.map_err(pg_sql_err)?;
            let Some(entity_kind) = EntityKind::parse(&kind_str) else {
                continue;
            };
            out.push(EntitySearchHit {
                entity_kind,
                entity_id,
                title,
                subtitle,
                rank_score: 100,
            });
        }
        Ok(out)
    }

    fn applied_migrations(&self) -> Result<Vec<MigrationRecord>, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_applied_migrations(self);
        }

        let conn = self.lock_offline()?;
        crate::schema_pg::read_offline_ledger(&conn)
    }

    fn trusted_clock_ms(&self) -> Result<Option<i64>, CodedError> {
        if matches!(self.backend, StoreBackend::WireTcp) {
            return wire_trusted_clock_ms(self).map(Some);
        }
        Ok(None)
    }
}
