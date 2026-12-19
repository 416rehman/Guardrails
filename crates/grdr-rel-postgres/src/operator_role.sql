-- The operator realm's records belong to its own login role (D-70). Every other grantee, the
-- application role and PUBLIC included, loses the table, whatever default privileges gave it.
DO $operator_role$
DECLARE
    acl record;
    grantee_sql text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grdr_operator') THEN
        RAISE EXCEPTION 'The PostgreSQL login role grdr_operator does not exist. Create it with CREATE ROLE grdr_operator LOGIN PASSWORD ..., grant it CONNECT on the database and USAGE on the schema, then migrate again.';
    END IF;
    FOR acl IN
        SELECT DISTINCT grants.grantee
        FROM pg_class AS tbl CROSS JOIN LATERAL aclexplode(tbl.relacl) AS grants
        WHERE tbl.relnamespace = to_regnamespace(current_schema())
          AND tbl.relname = 'operator_kv'
          AND tbl.relkind = 'r'
          AND grants.grantee <> tbl.relowner
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE ALL ON TABLE operator_kv FROM %s', grantee_sql);
    END LOOP;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE operator_kv TO grdr_operator;
END
$operator_role$;
