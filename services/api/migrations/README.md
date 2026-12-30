# PostgreSQL integrity rollout

Apply revision `0002_integrity_indexes.sql` through `python -m app.migrate` after the versioned baseline lands. For unversioned databases use the adoption procedure in the [root README](../../../README.md). The earlier `001_legacy_iam.sql` is a separate one-time conversion for the original IAM layout.

## What changes

| Table | Unique key | Reason |
| --- | --- | --- |
| OrganizationMembership | userId, organizationId | One role per member in each organization |
| CloudAccount | organizationId, provider, accountId | Concurrent registration has one winner, including inactive accounts |
| CloudResource | cloudAccountId, providerResourceId | Repeated discovery updates one resource |
| CloudIdentity | cloudAccountId, principalId | Repeated IAM snapshots update one identity |
| SecurityFinding | cloudResourceId, ruleId | Rescans can reopen the same resource finding |
| SecurityFinding | cloudIdentityId, ruleId | Identity findings have a separate key |

The two finding indexes use PostgreSQL's default distinct NULL handling. There is no rule requiring exactly one target in this revision. The API still enforces organization membership and account scope.

Additional B-tree indexes support user session filtering, identity assignment lookups, event history by finding, and the global activity cursor ordered by creation time and ID. The upgrade reuses valid, non-partial B-tree indexes with matching ordered keys and compatible uniqueness, regardless of name. It leaves other indexes intact. Review any pre-existing global uniqueness restrictions separately.

## Rehearse before rollout

1. Stop writers, take a backup and restore to a dedicated database. Confirm the configured target. Allow a maintenance window for ordinary transactional index builds and duplicate checks.
2. Run the migration with `--rehearse` on the restored copy. A duplicate failure identifies the table, key and number of duplicate groups without printing row data. For example, investigate account conflicts with the following read-only query.

   ```sql
   SELECT "organizationId", provider, "accountId", count(*)
   FROM "CloudAccount"
   GROUP BY "organizationId", provider, "accountId"
   HAVING count(*) > 1;
   ```

3. Review conflicting rows and references before any separate repair. The migration never deletes or merges rows. Repeat the rehearsal and apply on the copy. Compare IDs and counts, then test registration, discovery and rescans. Repeat on the intended target only after verification.
4. A failed transaction rolls back index creation and migration history together. For rollback after commit, restore the pre-upgrade backup into a separate database, verify it and switch back with the matching application version. Keep writers stopped until verification completes.
