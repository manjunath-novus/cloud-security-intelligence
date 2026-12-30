-- Ordinary transactional index builds. Stop writers and rehearse on a copy first.
-- Reuse equivalent valid indexes, including legacy Prisma unique keys.
DO $migration$
DECLARE
    spec record;
    key_list text;
    duplicates bigint;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        ('OrganizationMembership', 'uq_membership_user_org', true, ARRAY['userId','organizationId']),
        ('CloudAccount', 'uq_account_org_provider_external', true, ARRAY['organizationId','provider','accountId']),
        ('CloudResource', 'uq_resource_account_external', true, ARRAY['cloudAccountId','providerResourceId']),
        ('CloudIdentity', 'uq_identity_account_principal', true, ARRAY['cloudAccountId','principalId']),
        ('SecurityFinding', 'uq_finding_resource_rule', true, ARRAY['cloudResourceId','ruleId']),
        ('SecurityFinding', 'uq_finding_identity_rule', true, ARRAY['cloudIdentityId','ruleId']),
        ('Session', 'ix_session_user_revoked_expiry', false, ARRAY['userId','revokedAt','expiresAt']),
        ('CloudRoleAssignment', 'ix_assignment_identity', false, ARRAY['cloudIdentityId']),
        ('SecurityFindingEvent', 'ix_event_finding_created', false, ARRAY['findingId','createdAt']),
        ('SecurityFindingEvent', 'ix_event_cursor', false, ARRAY['createdAt','id'])
    ) AS specs(tbl, idx, enforce_unique, cols)
    LOOP
        IF EXISTS (
            SELECT 1 FROM pg_index i
            JOIN pg_class t ON t.oid = i.indrelid
            JOIN pg_class x ON x.oid = i.indexrelid
            JOIN pg_am am ON am.oid = x.relam
            WHERE t.relnamespace = current_schema()::regnamespace AND t.relname = spec.tbl
              AND i.indisvalid AND i.indisready AND am.amname = 'btree'
              AND i.indpred IS NULL AND i.indexprs IS NULL
              AND (NOT spec.enforce_unique OR (i.indisunique AND NOT i.indnullsnotdistinct))
              AND ARRAY(
                  SELECT a.attname::text
                  FROM unnest(i.indkey) WITH ORDINALITY k(num, ord)
                  JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.num
                  WHERE k.ord <= i.indnkeyatts ORDER BY k.ord
              ) = spec.cols
        ) THEN
            CONTINUE;
        END IF;

        SELECT string_agg(quote_ident(col), ', ' ORDER BY ord) INTO key_list
        FROM unnest(spec.cols) WITH ORDINALITY AS keys(col, ord);

        IF spec.enforce_unique THEN
            -- The first column is nullable for findings on the other target type.
            EXECUTE format(
                'SELECT count(*) FROM (SELECT 1 FROM %I WHERE %I IS NOT NULL GROUP BY %s HAVING count(*) > 1) d',
                spec.tbl, spec.cols[1], key_list
            ) INTO duplicates;
            IF duplicates > 0 THEN
                RAISE EXCEPTION 'Cannot create %: % duplicate groups on % (%). Review before retrying.',
                    spec.idx, duplicates, spec.tbl, key_list;
            END IF;
        END IF;
        EXECUTE format('CREATE %s INDEX %I ON %I (%s)',
                       CASE WHEN spec.enforce_unique THEN 'UNIQUE' ELSE '' END,
                       spec.idx, spec.tbl, key_list);
    END LOOP;
END
$migration$;
