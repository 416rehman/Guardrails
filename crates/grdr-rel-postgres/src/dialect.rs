// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::{SingleCtx, TenantCtx};

use crate::config::CODE_PG_RLS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostgresStatementId {
    UpsertDevice,
    DeleteDevice,
    GetDevice,
    ListDevices,
    UpsertSessionSummary,
    DeleteSessionSummary,
    GetSessionSummary,
    ListSessionSummaries,
    UpsertFinding,
    DeleteFinding,
    GetFinding,
    ListFindings,
    UpsertPolicyPack,
    DeletePolicyPack,
    DeletePolicyPackById,
    GetPolicyPack,
    ListPolicyPacks,
    UpsertUser,
    GetUser,
    ListUsers,
    PutKv,
    PutKvIfAbsent,
    PutKvIfUnchanged,
    GetKv,
    ListKv,
    DeleteKv,
    PutOperatorKv,
    PutOperatorKvIfAbsent,
    PutOperatorKvIfUnchanged,
    GetOperatorKv,
    ListOperatorKv,
    DeleteOperatorKv,
    DeleteOperatorKvIfUnchanged,
    ConsumeTokenUse,
    RecordTokenRevocation,
    CheckTokenUseActive,
    CheckTokenRevoked,
    ReleaseTokenUse,
    CleanupTokenUseSchedule,
    ListTokenUseOrgs,
    PruneTokenUseByOrg,
    GetJudgeVerdict,
    TouchJudgeVerdict,
    ClaimJudgeVerdict,
    StoreJudgeVerdict,
    EvictJudgeVerdicts,
    ReleasePendingJudgeVerdict,
    CountJudgeVerdicts,
    DeleteSearchParent,
    InsertSearchRow,
    SearchEntities,
    AppliedMigrations,
    ClockNowMs,
}

pub struct PostgresSqlRegistry;

impl PostgresSqlRegistry {
    pub const ALL_STATEMENTS: &'static [PostgresStatementId] = &[
        PostgresStatementId::UpsertDevice,
        PostgresStatementId::DeleteDevice,
        PostgresStatementId::GetDevice,
        PostgresStatementId::ListDevices,
        PostgresStatementId::UpsertSessionSummary,
        PostgresStatementId::DeleteSessionSummary,
        PostgresStatementId::GetSessionSummary,
        PostgresStatementId::ListSessionSummaries,
        PostgresStatementId::UpsertFinding,
        PostgresStatementId::DeleteFinding,
        PostgresStatementId::GetFinding,
        PostgresStatementId::ListFindings,
        PostgresStatementId::UpsertPolicyPack,
        PostgresStatementId::DeletePolicyPack,
        PostgresStatementId::DeletePolicyPackById,
        PostgresStatementId::GetPolicyPack,
        PostgresStatementId::ListPolicyPacks,
        PostgresStatementId::UpsertUser,
        PostgresStatementId::GetUser,
        PostgresStatementId::ListUsers,
        PostgresStatementId::PutKv,
        PostgresStatementId::PutKvIfAbsent,
        PostgresStatementId::PutKvIfUnchanged,
        PostgresStatementId::GetKv,
        PostgresStatementId::ListKv,
        PostgresStatementId::DeleteKv,
        PostgresStatementId::PutOperatorKv,
        PostgresStatementId::PutOperatorKvIfAbsent,
        PostgresStatementId::PutOperatorKvIfUnchanged,
        PostgresStatementId::GetOperatorKv,
        PostgresStatementId::ListOperatorKv,
        PostgresStatementId::DeleteOperatorKv,
        PostgresStatementId::DeleteOperatorKvIfUnchanged,
        PostgresStatementId::ConsumeTokenUse,
        PostgresStatementId::RecordTokenRevocation,
        PostgresStatementId::CheckTokenUseActive,
        PostgresStatementId::CheckTokenRevoked,
        PostgresStatementId::ReleaseTokenUse,
        PostgresStatementId::CleanupTokenUseSchedule,
        PostgresStatementId::ListTokenUseOrgs,
        PostgresStatementId::PruneTokenUseByOrg,
        PostgresStatementId::GetJudgeVerdict,
        PostgresStatementId::TouchJudgeVerdict,
        PostgresStatementId::ClaimJudgeVerdict,
        PostgresStatementId::StoreJudgeVerdict,
        PostgresStatementId::EvictJudgeVerdicts,
        PostgresStatementId::ReleasePendingJudgeVerdict,
        PostgresStatementId::CountJudgeVerdicts,
        PostgresStatementId::DeleteSearchParent,
        PostgresStatementId::InsertSearchRow,
        PostgresStatementId::SearchEntities,
        PostgresStatementId::AppliedMigrations,
        PostgresStatementId::ClockNowMs,
    ];

    pub fn sql_for(id: PostgresStatementId) -> &'static str {
        match id {
            PostgresStatementId::UpsertDevice => {
                "INSERT INTO device (organisation_id, device_id, hostname, os, arch, online, last_seen, payload_json)
                 VALUES ($1, $2, $3, $4, $5, $6::boolean, $7::timestamptz, $8::jsonb)
                 ON CONFLICT (organisation_id, device_id) DO UPDATE SET
                   hostname = EXCLUDED.hostname,
                   os = EXCLUDED.os,
                   arch = EXCLUDED.arch,
                   online = EXCLUDED.online,
                   last_seen = EXCLUDED.last_seen,
                   payload_json = EXCLUDED.payload_json"
            }
            PostgresStatementId::DeleteDevice => {
                "WITH removed AS (
                   DELETE FROM device WHERE organisation_id = $1 AND device_id = $2
                     RETURNING device_id
                 ), removed_index AS (
                   DELETE FROM entity_search_index WHERE organisation_id = $1 AND parent_key = $3
                 )
                 SELECT 1 FROM removed"
            }
            PostgresStatementId::GetDevice => {
                "SELECT payload_json::text FROM device WHERE device_id = $1 AND organisation_id = ANY($2::text[]) LIMIT 1"
            }
            PostgresStatementId::ListDevices => {
                "SELECT payload_json::text FROM device WHERE organisation_id = ANY($1::text[]) ORDER BY last_seen DESC, device_id ASC"
            }
            PostgresStatementId::UpsertSessionSummary => {
                "INSERT INTO session_summary (organisation_id, session_id, device_id, agent_name, user_id, started_at, last_activity, payload_json)
                 VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz, $8::jsonb)
                 ON CONFLICT (organisation_id, session_id) DO UPDATE SET
                   device_id = EXCLUDED.device_id,
                   agent_name = EXCLUDED.agent_name,
                   user_id = EXCLUDED.user_id,
                   started_at = EXCLUDED.started_at,
                   last_activity = EXCLUDED.last_activity,
                   payload_json = EXCLUDED.payload_json"
            }
            PostgresStatementId::DeleteSessionSummary => {
                "WITH removed AS (
                   DELETE FROM session_summary WHERE organisation_id = $1 AND session_id = $2
                     RETURNING session_id
                 ), removed_index AS (
                   DELETE FROM entity_search_index WHERE organisation_id = $1 AND parent_key = $3
                 )
                 SELECT 1 FROM removed"
            }
            PostgresStatementId::GetSessionSummary => {
                "SELECT payload_json::text FROM session_summary WHERE session_id = $1 AND organisation_id = ANY($2::text[]) LIMIT 1"
            }
            PostgresStatementId::ListSessionSummaries => {
                "SELECT payload_json::text FROM session_summary WHERE organisation_id = ANY($1::text[]) ORDER BY last_activity DESC, session_id ASC"
            }
            PostgresStatementId::UpsertFinding => {
                "INSERT INTO finding (organisation_id, finding_id, session_id, device_id, severity, lifecycle, detected_at, payload_json)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::jsonb)
                 ON CONFLICT (organisation_id, finding_id) DO UPDATE SET
                   session_id = EXCLUDED.session_id,
                   device_id = EXCLUDED.device_id,
                   severity = EXCLUDED.severity,
                   lifecycle = EXCLUDED.lifecycle,
                   detected_at = EXCLUDED.detected_at,
                   payload_json = EXCLUDED.payload_json"
            }
            PostgresStatementId::DeleteFinding => {
                "WITH removed AS (
                   DELETE FROM finding WHERE organisation_id = $1 AND finding_id = $2
                     RETURNING finding_id
                 ), removed_index AS (
                   DELETE FROM entity_search_index WHERE organisation_id = $1 AND parent_key = $3
                 )
                 SELECT 1 FROM removed"
            }
            PostgresStatementId::GetFinding => {
                "SELECT payload_json::text FROM finding WHERE finding_id = $1 AND organisation_id = ANY($2::text[]) LIMIT 1"
            }
            PostgresStatementId::ListFindings => {
                "SELECT payload_json::text FROM finding WHERE organisation_id = ANY($1::text[]) ORDER BY detected_at DESC, finding_id ASC"
            }
            PostgresStatementId::DeletePolicyPackById => {
                "DELETE FROM policy_pack WHERE organisation_id = $1 AND pack_id = $2"
            }
            PostgresStatementId::UpsertPolicyPack => {
                "INSERT INTO policy_pack (organisation_id, pack_id, name, version, channel, payload_json)
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb)
                 ON CONFLICT (organisation_id, pack_id) DO UPDATE SET
                   name = EXCLUDED.name,
                   version = EXCLUDED.version,
                   channel = EXCLUDED.channel,
                   payload_json = EXCLUDED.payload_json"
            }
            PostgresStatementId::DeletePolicyPack => {
                "WITH removed AS (
                   DELETE FROM policy_pack WHERE organisation_id = $1 AND pack_id = $2
                     AND payload_json = $3::jsonb RETURNING pack_id
                 ), removed_index AS (
                   DELETE FROM entity_search_index WHERE organisation_id = $1 AND parent_key = $4
                     AND EXISTS (SELECT 1 FROM removed)
                 )
                 SELECT 1 FROM removed"
            }
            PostgresStatementId::GetPolicyPack => {
                "SELECT payload_json::text FROM policy_pack WHERE pack_id = $1 AND organisation_id = ANY($2::text[]) LIMIT 1"
            }
            PostgresStatementId::ListPolicyPacks => {
                "SELECT jsonb_build_object('row_id', pack_id, 'payload_json', payload_json::text)::text
                 FROM policy_pack WHERE organisation_id = ANY($1::text[]) ORDER BY pack_id ASC"
            }
            PostgresStatementId::UpsertUser => {
                "INSERT INTO user_profile (organisation_id, user_id, display_name, email, department, pseudonym_id, payload_json)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
                 ON CONFLICT (organisation_id, user_id) DO UPDATE SET
                   display_name = EXCLUDED.display_name,
                   email = EXCLUDED.email,
                   department = EXCLUDED.department,
                   pseudonym_id = EXCLUDED.pseudonym_id,
                   payload_json = EXCLUDED.payload_json"
            }
            PostgresStatementId::GetUser => {
                "SELECT payload_json::text FROM user_profile WHERE user_id = $1 AND organisation_id = ANY($2::text[]) LIMIT 1"
            }
            PostgresStatementId::ListUsers => {
                "SELECT payload_json::text FROM user_profile WHERE organisation_id = ANY($1::text[]) ORDER BY user_id ASC"
            }
            PostgresStatementId::PutKv => {
                "INSERT INTO tenant_kv (organisation_id, namespace, entry_key, value_json, updated_at)
                 VALUES ($1, $2, $3, $4::jsonb, NOW())
                 ON CONFLICT (organisation_id, namespace, entry_key) DO UPDATE SET
                   value_json = EXCLUDED.value_json,
                   updated_at = EXCLUDED.updated_at"
            }
            PostgresStatementId::PutKvIfAbsent => {
                "INSERT INTO tenant_kv (organisation_id, namespace, entry_key, value_json, updated_at)
                 VALUES ($1, $2, $3, $4::jsonb, NOW())
                 ON CONFLICT (organisation_id, namespace, entry_key) DO NOTHING
                 RETURNING 1"
            }
            PostgresStatementId::PutKvIfUnchanged => {
                "UPDATE tenant_kv SET value_json = $4::jsonb, updated_at = NOW()
                 WHERE organisation_id = $1 AND namespace = $2 AND entry_key = $3
                   AND value_json = $5::jsonb
                 RETURNING 1"
            }
            PostgresStatementId::GetKv => {
                "SELECT value_json::text FROM tenant_kv WHERE namespace = $1 AND entry_key = $2 AND organisation_id = ANY($3::text[]) LIMIT 1"
            }
            PostgresStatementId::ListKv => {
                "SELECT entry_key, value_json::text FROM tenant_kv WHERE namespace = $1 AND organisation_id = ANY($2::text[]) ORDER BY entry_key ASC"
            }
            PostgresStatementId::DeleteKv => {
                "DELETE FROM tenant_kv WHERE organisation_id = $1 AND namespace = $2 AND entry_key = $3"
            }
            PostgresStatementId::PutOperatorKv => {
                "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
                 VALUES ($1, $2, $3::jsonb, NOW())
                 ON CONFLICT (namespace, entry_key) DO UPDATE SET
                   value_json = EXCLUDED.value_json,
                   updated_at = EXCLUDED.updated_at"
            }
            PostgresStatementId::PutOperatorKvIfAbsent => {
                "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
                 VALUES ($1, $2, $3::jsonb, NOW())
                 ON CONFLICT (namespace, entry_key) DO NOTHING
                 RETURNING 1"
            }
            PostgresStatementId::PutOperatorKvIfUnchanged => {
                "UPDATE operator_kv SET value_json = $3::jsonb, updated_at = NOW()
                 WHERE namespace = $1 AND entry_key = $2
                   AND value_json = $4::jsonb
                 RETURNING 1"
            }
            PostgresStatementId::GetOperatorKv => {
                "SELECT value_json::text FROM operator_kv WHERE namespace = $1 AND entry_key = $2 LIMIT 1"
            }
            PostgresStatementId::ListOperatorKv => {
                "SELECT entry_key, value_json::text FROM operator_kv WHERE namespace = $1 ORDER BY entry_key ASC"
            }
            PostgresStatementId::DeleteOperatorKv => {
                "DELETE FROM operator_kv WHERE namespace = $1 AND entry_key = $2"
            }
            PostgresStatementId::DeleteOperatorKvIfUnchanged => {
                "DELETE FROM operator_kv
                 WHERE namespace = $1 AND entry_key = $2 AND value_json = $3::jsonb
                 RETURNING 1"
            }
            // Expiry is judged against the earlier of the caller's clock and the database
            // clock, so a replica whose clock runs ahead cannot treat a live record as expired.
            // The schedule insert relies on ON CONFLICT alone: a NOT EXISTS probe would read
            // the statement snapshot taken before the advisory lock and could miss a prune.
            PostgresStatementId::ConsumeTokenUse => {
                "WITH lock_held AS (
                     SELECT pg_advisory_xact_lock_shared(hashtext('grdr.token_use.schedule'), hashtext($1)) AS locked
                 ), written AS (
                     INSERT INTO token_use_ledger (organisation_id, kind, jti, expires_at_secs)
                     SELECT $1, $2, $3, $4::bigint FROM lock_held
                     ON CONFLICT (organisation_id, kind, jti) DO UPDATE SET
                         expires_at_secs = EXCLUDED.expires_at_secs
                     WHERE token_use_ledger.expires_at_secs
                         <= LEAST($5::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint)
                     RETURNING 1
                 ), scheduled AS (
                     INSERT INTO token_use_schedule (organisation_id)
                     SELECT $1 FROM (SELECT 1 FROM written LIMIT 1) AS present
                     ON CONFLICT (organisation_id) DO NOTHING
                 )
                 SELECT 1 FROM written"
            }
            PostgresStatementId::RecordTokenRevocation => {
                "WITH lock_held AS (
                     SELECT pg_advisory_xact_lock_shared(hashtext('grdr.token_use.schedule'), hashtext($1)) AS locked
                 ), written AS (
                     INSERT INTO token_use_ledger (organisation_id, kind, jti, expires_at_secs)
                     SELECT $1, $2, $3, $4::bigint FROM lock_held
                     ON CONFLICT (organisation_id, kind, jti) DO UPDATE SET
                         expires_at_secs = GREATEST(token_use_ledger.expires_at_secs, EXCLUDED.expires_at_secs)
                     RETURNING 1
                 )
                 INSERT INTO token_use_schedule (organisation_id)
                 SELECT $1 FROM (SELECT 1 FROM written LIMIT 1) AS present
                 ON CONFLICT (organisation_id) DO NOTHING"
            }
            PostgresStatementId::CheckTokenUseActive => {
                "SELECT 1 FROM token_use_ledger
                 WHERE organisation_id = $1 AND kind = $2 AND jti = $3
                   AND expires_at_secs
                       > LEAST($4::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint)
                 LIMIT 1"
            }
            // Target keys arrive joined by chr(31), a control character no key may hold. A
            // target record is judged against the target floor, not a clock.
            PostgresStatementId::CheckTokenRevoked => {
                "SELECT 1 FROM token_use_ledger
                 WHERE organisation_id = $1
                   AND (($2::text IS NOT NULL AND kind = 'revoked_jti' AND jti = $2::text
                         AND expires_at_secs
                             > LEAST($3::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint))
                     OR (kind = 'revoked_target' AND jti = ANY(string_to_array($4, chr(31)))
                         AND expires_at_secs >= $5::bigint))
                 LIMIT 1"
            }
            PostgresStatementId::ReleaseTokenUse => {
                "DELETE FROM token_use_ledger
                 WHERE organisation_id = $1 AND kind = $2 AND jti = $3 AND expires_at_secs = $4::bigint
                 RETURNING 1"
            }
            PostgresStatementId::CleanupTokenUseSchedule => {
                "DELETE FROM token_use_schedule
                 WHERE organisation_id = $1
                   AND NOT EXISTS (SELECT 1 FROM token_use_ledger WHERE organisation_id = $1)"
            }
            PostgresStatementId::ListTokenUseOrgs => {
                "SELECT organisation_id FROM token_use_schedule ORDER BY organisation_id"
            }
            PostgresStatementId::PruneTokenUseByOrg => {
                "WITH lock_held AS (
                     SELECT pg_advisory_xact_lock(hashtext('grdr.token_use.schedule'), hashtext($1)) AS locked
                 ), deleted AS (
                     DELETE FROM token_use_ledger
                     WHERE EXISTS (SELECT 1 FROM lock_held)
                       AND organisation_id = $1
                       AND expires_at_secs
                           <= LEAST($2::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint)
                     RETURNING 1
                 )
                 SELECT count(*)::bigint FROM deleted"
            }
            PostgresStatementId::GetJudgeVerdict => {
                "SELECT status, verdict, could_not_look_cause, reason_code, started_at_ms::text, recorded_at_ms::text, last_used_at_ms::text
                 FROM judge_verdict_cache
                 WHERE organisation_id = $1 AND purpose = $2 AND content_digest = $3
                   AND prompt_pack_version = $4 AND model_id = $5
                 LIMIT 1"
            }
            PostgresStatementId::TouchJudgeVerdict => {
                "UPDATE judge_verdict_cache
                 SET last_used_at_ms = GREATEST(last_used_at_ms, $6::bigint)
                 WHERE organisation_id = $1 AND purpose = $2 AND content_digest = $3
                   AND prompt_pack_version = $4 AND model_id = $5
                   AND status = 'resolved'"
            }
            PostgresStatementId::ClaimJudgeVerdict => {
                "INSERT INTO judge_verdict_cache (
                     organisation_id, purpose, content_digest, prompt_pack_version, model_id,
                     status, verdict, could_not_look_cause, reason_code,
                     started_at_ms, recorded_at_ms, last_used_at_ms
                 )
                 SELECT $1, $2, $3, $4, $5, 'pending', NULL::text, NULL::text, 'pending', $6::bigint, NULL::bigint, $6::bigint
                 WHERE (SELECT count(*) FROM judge_verdict_cache WHERE organisation_id = $1) < $8::bigint
                    OR EXISTS (
                        SELECT 1 FROM judge_verdict_cache
                        WHERE organisation_id = $1 AND purpose = $2 AND content_digest = $3
                          AND prompt_pack_version = $4 AND model_id = $5
                    )
                 ON CONFLICT (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
                 DO UPDATE SET
                     started_at_ms = EXCLUDED.started_at_ms,
                     last_used_at_ms = GREATEST(judge_verdict_cache.last_used_at_ms, EXCLUDED.last_used_at_ms)
                 WHERE judge_verdict_cache.status = 'pending'
                   AND judge_verdict_cache.started_at_ms <= $7::bigint
                 RETURNING 1"
            }
            PostgresStatementId::StoreJudgeVerdict => {
                "INSERT INTO judge_verdict_cache (
                     organisation_id, purpose, content_digest, prompt_pack_version, model_id,
                     status, verdict, could_not_look_cause, reason_code,
                     started_at_ms, recorded_at_ms, last_used_at_ms
                 ) VALUES ($1, $2, $3, $4, $5, 'resolved', $6, $7, $8, $9::bigint, $9::bigint, $9::bigint)
                 ON CONFLICT (organisation_id, purpose, content_digest, prompt_pack_version, model_id)
                 DO UPDATE SET
                     status = 'resolved',
                     verdict = EXCLUDED.verdict,
                     could_not_look_cause = EXCLUDED.could_not_look_cause,
                     reason_code = EXCLUDED.reason_code,
                     recorded_at_ms = EXCLUDED.recorded_at_ms,
                     last_used_at_ms = GREATEST(judge_verdict_cache.last_used_at_ms, EXCLUDED.last_used_at_ms)
                 WHERE judge_verdict_cache.status = 'pending'
                    OR EXCLUDED.recorded_at_ms >= judge_verdict_cache.recorded_at_ms"
            }
            PostgresStatementId::EvictJudgeVerdicts => {
                "DELETE FROM judge_verdict_cache
                 WHERE organisation_id = $1
                   AND NOT (status = 'pending' AND started_at_ms > $2::bigint)
                   AND ($4::text IS NULL OR NOT EXISTS (
                       SELECT 1 FROM judge_verdict_cache
                       WHERE organisation_id = $1 AND purpose = $4 AND content_digest = $5
                         AND prompt_pack_version = $6 AND model_id = $7
                   ))
                   AND (purpose, content_digest, prompt_pack_version, model_id) IN (
                       SELECT purpose, content_digest, prompt_pack_version, model_id
                       FROM judge_verdict_cache
                       WHERE organisation_id = $1
                       ORDER BY CASE
                                  WHEN status = 'pending' AND started_at_ms > $2::bigint THEN 0
                                  WHEN status = 'resolved' THEN 1
                                  ELSE 2
                                END ASC,
                                last_used_at_ms DESC, purpose DESC, content_digest DESC,
                                prompt_pack_version DESC, model_id DESC
                       OFFSET $3::bigint
                   )"
            }
            PostgresStatementId::ReleasePendingJudgeVerdict => {
                "DELETE FROM judge_verdict_cache
                 WHERE organisation_id = $1 AND purpose = $2 AND content_digest = $3
                   AND prompt_pack_version = $4 AND model_id = $5 AND status = 'pending'
                   AND started_at_ms = $6::bigint
                 RETURNING 1"
            }
            PostgresStatementId::CountJudgeVerdicts => {
                "SELECT count(*)::bigint::text FROM judge_verdict_cache WHERE organisation_id = $1"
            }
            PostgresStatementId::DeleteSearchParent => {
                "DELETE FROM entity_search_index WHERE organisation_id = $1 AND parent_key = $2"
            }
            PostgresStatementId::InsertSearchRow => {
                "INSERT INTO entity_search_index (organisation_id, entity_kind, entity_id, parent_key, title, subtitle)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (organisation_id, entity_kind, entity_id) DO UPDATE SET
                   parent_key = EXCLUDED.parent_key,
                   title = EXCLUDED.title,
                   subtitle = EXCLUDED.subtitle"
            }
            PostgresStatementId::SearchEntities => {
                "SELECT entity_kind, entity_id, title, subtitle, 100::bigint AS rank_score
                 FROM entity_search_index
                 WHERE organisation_id = ANY($1::text[]) AND (title ILIKE $2 OR subtitle ILIKE $2)
                 ORDER BY entity_id ASC
                 LIMIT $3"
            }
            PostgresStatementId::AppliedMigrations => crate::schema_pg::PG_LEDGER_SELECT_SQL,
            PostgresStatementId::ClockNowMs => {
                "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint::text"
            }
        }
    }
}

/// Declares the operator realm for one transaction: the only way past the `operator_kv` row
/// policy. Tenant transactions never set it.
pub fn operator_realm_statements() -> Vec<String> {
    vec!["SET LOCAL grdr.realm = 'operator'".to_owned()]
}

pub fn rls_write_statements(ctx: &SingleCtx) -> Result<Vec<String>, CodedError> {
    let org = sanitize_rls_token(ctx.organisation_id().as_str())?;
    Ok(vec![
        format!("SET LOCAL grdr.org = '{org}'"),
        "SET LOCAL grdr.orgs = ''".into(),
        "SET LOCAL grdr.orgset = ''".into(),
    ])
}

pub fn rls_session_statements(ctx: &TenantCtx) -> Result<Vec<String>, CodedError> {
    match ctx {
        TenantCtx::Single(single) => {
            let mut statements = vec!["SET TRANSACTION READ ONLY".into()];
            statements.extend(rls_write_statements(single)?);
            Ok(statements)
        }
        TenantCtx::Set(set) => {
            let snap = sanitize_rls_token(set.snapshot_id())?;
            let mut orgs = Vec::with_capacity(set.organisation_ids().len());
            for org in set.organisation_ids() {
                orgs.push(sanitize_rls_token(org.as_str())?);
            }
            Ok(vec![
                "SET TRANSACTION READ ONLY".into(),
                "SET LOCAL grdr.org = ''".into(),
                format!("SET LOCAL grdr.orgset = '{snap}'"),
                format!("SET LOCAL grdr.orgs = '{}'", orgs.join(",")),
            ])
        }
    }
}

fn sanitize_rls_token(raw: &str) -> Result<String, CodedError> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(CodedError::new(
            CODE_PG_RLS,
            format!("Invalid tenant RLS context token `{trimmed}`."),
            "Mint TenantCtx from validated OrgId/SetCtx identifiers only.",
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_operator_transactions_declare_the_operator_realm() {
        use grdr_ports::OrgId;

        let org = OrgId::new("org-a").unwrap();
        let tenant = rls_session_statements(&TenantCtx::Single(SingleCtx::new(org))).unwrap();
        assert!(tenant.iter().all(|sql| !sql.contains("grdr.realm")));
        assert_eq!(
            operator_realm_statements(),
            vec!["SET LOCAL grdr.realm = 'operator'".to_owned()]
        );
        let policy = crate::POSTGRES_MIGRATIONS
            .iter()
            .map(|m| m.sql)
            .find(|sql| sql.contains("operator_kv_realm_rls"))
            .unwrap();
        assert!(policy.contains("FORCE ROW LEVEL SECURITY"));
        assert!(policy.contains("USING (current_setting('grdr.realm', true) = 'operator')"));
        assert!(policy.contains("WITH CHECK (current_setting('grdr.realm', true) = 'operator')"));
    }

    #[test]
    fn operator_kv_cas_sql_compares_canonical_jsonb() {
        let sql = PostgresSqlRegistry::sql_for(PostgresStatementId::PutOperatorKvIfUnchanged);
        assert!(sql.contains("AND value_json = $4::jsonb"));
        assert!(!sql.contains("value_json::text = $4"));
        let del_sql =
            PostgresSqlRegistry::sql_for(PostgresStatementId::DeleteOperatorKvIfUnchanged);
        assert!(del_sql.contains("AND value_json = $3::jsonb"));
        assert!(!del_sql.contains("value_json::text = $3"));
    }

    #[test]
    fn tenant_kv_cas_sql_compares_canonical_jsonb() {
        let sql = PostgresSqlRegistry::sql_for(PostgresStatementId::PutKvIfUnchanged);
        assert!(sql.contains("AND value_json = $5::jsonb"));
        assert!(!sql.contains("value_json::text = $5"));
    }
}
