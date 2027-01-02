# Cloud Security Intelligence

[![Backend CI](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/backend-ci.yml/badge.svg)](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/backend-ci.yml)
[![Frontend CI](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/frontend-ci.yml/badge.svg)](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/frontend-ci.yml)

A multi-tenant cloud security engineering project built with FastAPI, PostgreSQL and Next.js. It evaluates Azure resource metadata, identifies IAM risks and tracks findings and remediation decisions across organizations.

[Architecture](#architecture) · [Local setup](#local-development) · [Security demo](#try-the-security-workflow) · [Tests](#testing)

## What the project implements

| Area | Current implementation |
|---|---|
| Dashboard | Workspace totals, pending IAM approvals and the five highest-priority unresolved findings at `/dashboard` |
| Identity and access | Initial owner bootstrap, hashed session tokens, HttpOnly cookies and organization-scoped roles |
| Cloud accounts | Register, list, deactivate and reactivate Azure, AWS and GCP account records |
| Resource inventory | Simulated inventory and opt-in read-only Azure resource group discovery |
| CSPM | Four Azure configuration checks, weighted risk scoring and persisted findings |
| IAM | Missing MFA, stale service principals, broad privileged roles and wildcard permission checks |
| Remediation | Approval/rejection and verification status tracking |
| Audit | Finding acknowledgement, resolution and recorded lifecycle events |

**Project scope:** Registration alone grants no cloud access. Azure inventory is opt-in and read-only. AWS and GCP discovery is simulated. Configuration checks use demo or submitted evidence. Remediation verification records a workflow decision. It does not perform an independent live-cloud validation.

## Application screenshots

![Cloud account management](cloud-accounts.png)

![Resource inventory](resource-inventory.png)

## Architecture

```mermaid
flowchart TD
    UI["Next.js dashboard"] --> API["FastAPI routes"]
    API --> RBAC["Session authentication and tenant roles"]
    RBAC --> Accounts["Cloud accounts and inventory"]
    RBAC --> CSPM["Azure CSPM rules"]
    RBAC --> IAM["IAM risk and remediation"]
    Accounts --> DB[("PostgreSQL")]
    CSPM --> DB
    IAM --> DB
```

Requests carry an HttpOnly session cookie and an active organization ID. The backend checks membership and role before accessing tenant-scoped data. The dashboard uses a relative API path via a Next.js rewrite to the local FastAPI server.

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, SQLAlchemy, Pydantic |
| Frontend | TypeScript, Next.js, React |
| Persistence | PostgreSQL 16 |
| Development infrastructure | Docker Compose (PostgreSQL and Redis-backed request quotas) |
| Tests | Pytest and FastAPI TestClient with SQLite and PostgreSQL fixtures |

## Detection rules

Discovery writes require an active account. Both scan endpoints apply the Azure rules only to active Azure accounts. Inactive accounts and other providers remain available for historical review. An ineligible write returns HTTP 409 before inventory or findings change.

| Rule | Trigger | Severity | Weight |
|---|---|---|---:|
| AZ-STORAGE-001 | Storage account allows public blob access | Critical | 25 |
| AZ-NSG-001 | SSH/RDP exposed to all source IPs | Critical | 25 |
| AZ-DISK-001 | Managed disk encryption disabled | High | 15 |
| AZ-KV-001 | Key Vault purge protection disabled | Medium | 8 |

Risk scores sum applicable weights and are capped at 100. See [the scanner](services/api/app/routers/security_scanner.py) and [IAM rules](services/api/app/routers/iam_risk.py) for predicates and lifecycle details.

## Local development

Requirements: Python 3.12, Node.js 24, npm and Docker Compose v2. The following commands use Windows Command Prompt and run from the repository root.

### 1. Clone and configure

If you already have a working copy or extracted a source ZIP, open its root and skip the first two commands.

```cmd
git clone https://github.com/manjunath-novus/cloud-security-intelligence.git
cd cloud-security-intelligence
if not exist .env copy .env.example .env
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r services\api\requirements.lock
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Set `INITIAL_OWNER_SETUP_KEY` in the local `.env` to the generated private value. If the host port 5432 is occupied, update both `POSTGRES_PORT` and `DATABASE_URL` consistently. If the Redis host port changes, update both `REDIS_PORT` and `REDIS_URL`. Do not commit the local environment file.

### 2. Start PostgreSQL and Redis, and initialize a fresh development database

```cmd
docker compose up -d --wait
set PYTHONPATH=services\api
.venv\Scripts\python.exe -m app.migrate
.venv\Scripts\python.exe -m uvicorn app.main:app --port 5000
```

The PostgreSQL migration command uses `DATABASE_URL` and its current schema. It installs a frozen baseline on an empty schema and applies pending revisions on subsequent runs. The development-only `app.init_db` command delegates to the same runner. Keep the API running after setup.

- Health endpoint: http://localhost:5000/health
- Interactive API documentation: http://localhost:5000/docs

#### Adopting or upgrading an existing database

Stop writers and restore a backup to an isolated database. Check that `DATABASE_URL` points at the **restored copy**. For legacy IAM, finish the one-time conversion below before adoption. With the same Python environment and `PYTHONPATH` as above, run:

```cmd
.venv\Scripts\python.exe -m app.migrate --adopt --rehearse
.venv\Scripts\python.exe -m app.migrate --adopt
.venv\Scripts\python.exe -m app.migrate
```

The first command runs DDL and checks inside a transaction and rolls it back. Adoption skips baseline creation and validates the upgraded schema against the API models before commit. The last command should report no pending migrations. Compare row counts, IDs and role links and smoke-test the API on the copy before repeating on the intended database. An incompatible schema requires review. Do not edit the history table to bypass errors. Restore the backup into a separate database for rollback.

The runner applies [numbered SQL files](services/api/migrations/versions) in one PostgreSQL transaction under a schema-specific advisory lock. It checks revision names and SHA-256 digests in `cloudsec_migrations`. Append contiguous `NNNN_description.sql` files using transactional SQL without transaction control. Keep applied files immutable. Use a dedicated schema and allow a maintenance window for DDL locks. Schema checks cover mapped columns, primary keys, mapped foreign keys and single-column unique keys. Legacy Prisma tables, compatible extra columns and timestamp types are accepted. These checks do not verify every legacy default, trigger or data value.

#### One-time legacy IAM conversion

Fresh installs can skip this step. Stop API writers before upgrading. Restore a backup to a separate database and rehearse the upgrade there first. For the legacy schema with `providerIdentityId`, `identityType`, role definitions and an existing `PrincipalType` enum, run the following once from the repository root in PowerShell.

```powershell
Get-Content -Raw services/api/migrations/001_legacy_iam.sql |
    docker exec -i cloudsec-postgres psql -X -1 -v ON_ERROR_STOP=1 -U cloudsec -d cloudsec_migration_test -f -
```

The transaction stops on unsupported permission shapes, exclusions, conditions or inconsistent links. Inspect the source on failure. Preserve the original backup. Check row counts, role links, the IAM snapshot and a rescan on the restored database before repeating against the intended database. Older clients using renamed columns must remain stopped. Roll back by switching back to the original app and untouched database or restoring the backup into a separate database.

Migrated identities start with unknown MFA and last sign-in. The score excludes missing evidence. Legacy grants keep provider links. New inline grants derive account ownership through their identity. For an earlier SQLAlchemy installation that already has `principalId` and non-nullable `mfaEnabled`, use only `ALTER TABLE "CloudIdentity" ALTER COLUMN "mfaEnabled" DROP NOT NULL` after backup and rehearsal.

### 3. Start the dashboard

In a second terminal from the repository root:

```cmd
npm ci
npm run dev
```

Open http://localhost:3000. For a fresh database, choose **Set up the initial owner**, use the setup key from your local environment and enter a fictional organization and owner. For an existing database, sign in. Use the organization menu in the header to switch between active memberships.

## Try the security workflow

### Dashboard demo

Use a fresh local workspace with the owner account. These steps use fictional data and require no cloud credentials.

1. In **Cloud Accounts**, register an Azure account called `Azure Demo` with account ID `demo-123`. Leave the region empty.
2. In **Resource Inventory**, select **Azure Demo** and choose **Run discovery**. Four simulated resources should appear.
3. In **Security Findings**, select **Azure Demo** in the account filter and choose **Run security scan**. Expect four findings and a high risk score of 73/100. The rules contribute 25, 25, 15 and 8 points.
4. Choose **Investigate**, **Acknowledge**, then **Resolve finding**. Enter a note and confirm. The audit history records both actions. Scanning unchanged inventory again reopens the matching finding. Resolving a finding does not change the source configuration.
5. In **IAM Intelligence**, select the demo account and choose **Run sample scan**. An empty account gets one synthetic operator with three risks and a score of 70/100. Subsequent scans evaluate the saved identities. The view shows current state only.
6. Choose **Request remediation**, **Approve**, then **Record verification**. Refresh to check that the decision persisted. Verification is a manual record. It does not alter the operator's actual privileges.
7. Sign out and sign back in to confirm that the organization and accounts load without developer tools.

### API walkthrough

For an API-only walkthrough, use http://localhost:5000/docs. If you already created the owner, sign in with the same hostname and use `GET /api/auth/me` to find your organization ID. Continue at step 3.

1. Call `POST /api/bootstrap/initial-owner` on a fresh development database, using the private setup key and a fictional account.
2. Copy the `organization.id` from the response. The browser receives the session cookie.
3. Call `POST /api/cloud-accounts` with the `X-Organization-Id` header and the following example.

```json
{
  "name": "Demo Azure account",
  "provider": "AZURE",
  "accountId": "demo-subscription",
  "environment": "development",
  "region": "eastus"
}
```

4. Copy `account.id` and call `POST /api/resources/discover/{account_id}` with the same organization header. The resulting resources are simulated.
5. Call `POST /api/security/scan/evaluate`. Replace `REPLACE_WITH_ACCOUNT_ID` below.

```json
{
  "cloudAccountId": "REPLACE_WITH_ACCOUNT_ID",
  "resources": [
    {
      "providerResourceId": "demo-storage-001",
      "name": "demo-storage",
      "resourceType": "Microsoft.Storage/storageAccounts",
      "region": "eastus",
      "metadata": {
        "allowBlobPublicAccess": true
      }
    }
  ]
}
```

The example produces one critical finding with weight 25. List the findings with `GET /api/security/findings` and the same organization header.

## API reference

Organization-scoped endpoints require `X-Organization-Id` and a valid session; write operations generally require OWNER or ADMIN. The actual permission checks are in the route handlers.

| Method | Route |
|---|---|
| POST | /api/bootstrap/initial-owner |
| POST | /api/auth/login |
| GET | /api/auth/me |
| POST | /api/auth/logout |
| GET | /api/auth/sessions |
| DELETE | /api/auth/sessions/{session_id} |
| POST | /api/auth/sessions/revoke-others |
| GET/POST | /api/cloud-accounts |
| PATCH | /api/cloud-accounts/{id}/deactivate |
| PATCH | /api/cloud-accounts/{id}/reactivate |
| GET | /api/resources |
| POST | /api/resources/discover/{account_id} |
| POST | /api/security/scan/evaluate |
| POST | /api/security/scan/inventory/{account_id} |
| GET | /api/security/findings |
| PATCH | /api/security/findings/{id}/acknowledge |
| PATCH | /api/security/findings/{id}/resolve |
| GET | /api/security/findings/{id}/events |
| GET | /api/security/summary |
| GET | /api/security/activity (filter by `eventType` or `search`, pass `nextCursor` as `before` for older events) |
| POST | /api/iam/risk/scan |
| GET | /api/iam/snapshot/{account_id} |
| POST | /api/iam/remediations |
| PATCH | /api/iam/remediations/{id}/review |
| POST | /api/iam/remediations/{id}/verify |

The findings response includes a `summary` with severity, status, inventory source and resource types across every matching page. These counts include resolved findings unless filtered out. The posture summary's `openBySeverity` excludes resolved findings.

When submitting an IAM scan, supply the current state of each included principal. An explicit `assignments` list replaces that principal’s existing grants. An empty list clears them. Omitting the field preserves their current grants. Principals absent from a scan remain in the account snapshot.

The IAM API accepts one pending or approved request per workspace, identity and rule. Duplicate requests and competing decisions return HTTP 409. Rejection or verification allows a future request. PostgreSQL row locks coordinate competing API writes.

## Authentication and browser security

First-owner setup uses a schema-scoped PostgreSQL transaction lock and commits the user, workspace, membership and session together. Setup keys must be private, 32 to 512 characters, and should be removed after setup. New owner passwords must be at least 12 characters and at most 72 UTF-8 bytes (bcrypt limit); login uses the same byte cap and existing password hashes. A password longer than the bcrypt limit requires an explicit account recovery procedure, not silent truncation.

The API rejects unsafe browser requests with an explicit untrusted Origin (including null), or cross-site/same-site Fetch Metadata without an Origin. Configure exact dashboard origins in `CORS_ORIGINS`, e.g. `["http://localhost:3000"]` for local development, and HTTPS origins for production. Requests from the API's own origin (such as Swagger) are also accepted. Non-browser API clients without Origin/Fetch Metadata continue to use normal session and organization authorization. Set `ENVIRONMENT=production` for HTTPS deployments. Session cookies are HttpOnly, SameSite=Lax, Secure in production, and expire after the configured 1–720-hour TTL. Auth responses are non-cacheable and validation errors do not echo credentials.

The bootstrap concurrency guarantee is provided by PostgreSQL, which is required for deployments. SQLite is the lightweight test backend.

## Workspace invitations

Owners can invite administrators, security analysts and viewers; admins can invite analysts and viewers. Owners cannot be invited. Open **Settings → Workspace invitations**, enter the recipient email and choose a role and expiry (1–168 hours in the API). The server returns a random 256-bit token once, stores only its SHA-256 hash and never includes the token or hash in the list. Share it privately with the intended recipient; no email delivery is implemented. Never put a token into a URL, logs or source control.

In the sign-in screen choose **Have an invitation? Join a workspace**, then enter the invited email and token. Existing users must prove their current password; new accounts require at least 12 characters and at most 72 UTF-8 bytes. Acceptance atomically creates the membership, consumes the token and issues a session, rechecking the active workspace and the issuer's current permission. If already signed in, sign out first. Existing workspace memberships and password hashes are preserved. Expired, revoked, replayed, wrong-email and ineligible-issuer tokens cannot grant access. The normal public registration route remains disabled.

The tenant header scopes issue, list and revoke requests. Invitation acceptance derives its workspace from the token, not a caller-supplied workspace header. PostgreSQL workspace row locks serialize invitation/membership writes; an additional per-email transaction lock coordinates competing first-time registrations across workspaces. SQLite is the lightweight test backend and does not provide these production locking guarantees. Rejected invitations remain intact for administrative review.

`0003_workspace_invitations.sql` adds a new `WorkspaceInvitation` table. It does **not** modify or activate old Prisma `OrganizationInvitation` rows. Existing deployments must back up and rehearse the migration before upgrading. Old invitation tokens are not imported; issue new invitations.

| Method | Endpoint | Access |
|---|---|---|
| POST | /api/workspace/invitations | Owner/admin, restricted roles |
| GET | /api/workspace/invitations | Owner/admin, paginated |
| DELETE | /api/workspace/invitations/{invitation_id} | Owner/admin, restricted roles |
| POST | /api/auth/invitations/accept | Valid token + invited email + password |

## Workspace member management

Open **Settings → Workspace members** as an owner or administrator. Owners can change roles (including promoting an active member to owner), or remove members. Administrators can only change analysts/viewers between those two roles or remove them; they cannot manage owners or other administrators. Analysts and viewers cannot list members or mutate roles. All operations target an organization-scoped membership ID, not a global user ID.

The API rechecks the actor's current permission after locking the workspace row. Competing ownership changes serialize in PostgreSQL and cannot demote or remove the last active owner, even if another owner is disabled. An owner may leave or demote themselves only while another active owner remains. Removal deletes only the selected membership; the account, session and other workspace memberships stay intact. Subsequent requests recheck membership/role and fail with 403 when unauthorized; requests that already passed authorization may finish. Revoke global sessions separately in Active sessions.

When a member loses invitation privileges, their outstanding unexpired invitations that exceed the new role are revoked in the same transaction. Re-promoting them does not reactivate revoked credentials.

| Method | Endpoint | Access |
|---|---|---|
| GET | /api/workspace/members | Owner/admin, paginated |
| PATCH | /api/workspace/members/{membership_id} | Role hierarchy, body `{"role":"VIEWER"}` |
| DELETE | /api/workspace/members/{membership_id} | Role hierarchy, last-owner protection |

## Rate limits and request sizing

Login, invitation acceptance, first-owner setup, resource discovery, CSPM evaluation/inventory scans and IAM scan submissions use atomic Redis fixed-window quotas shared by API workers. Redis is required for these operations in both development and production.

| Setting | Default (per 60-second window) |
|---|---:|
| `RATE_LIMIT_LOGIN_IP` | 30 attempts per peer |
| `RATE_LIMIT_LOGIN_ACCOUNT` | 8 attempts per normalized email, across peers |
| `RATE_LIMIT_BOOTSTRAP_IP` | 5 attempts per peer |
| `RATE_LIMIT_SCAN_USER` | 12 submissions shared across scan routes per organization and user |

The window starts on the first admitted request; change its duration with `RATE_LIMIT_WINDOW_SECONDS`. Login and invitation acceptance share the login quotas and count both successful and failed attempts; all applicable quotas must have capacity before any is charged. Scan budgets are applied after organization-admin authorization, and can include requests that later fail validation or account eligibility. Limits are fixed windows, not sliding windows or a substitute for edge-level denial-of-service protection. Shared IPs and account-targeted traffic can temporarily restrict legitimate users. Redis quota keys hash subject identifiers instead of storing raw emails or IDs; hashes are not anonymization.

Set `REDIS_URL=redis://127.0.0.1:6379/0` (or the actual host port) and the same `RATE_LIMIT_NAMESPACE` across workers in a deployment. Use a separate namespace and protected Redis instance for each environment. For production, provide a private authenticated Redis endpoint, use TLS where appropriate (`rediss://`), and configure Uvicorn to trust forwarded client addresses only from known proxies. The application uses the ASGI client address, not a raw forwarding header. The atomic multi-key script targets standalone Redis, not Redis Cluster.

HTTP 429 includes `Retry-After` in seconds. Redis errors return HTTP 503 with `Retry-After: 5` for protected operations (no unthrottled fallback); existing sessions can still read the dashboard and sign out. Check Redis separately from the database-only readiness endpoint. Install updated Python dependencies from `services/api/requirements.lock` before starting the API.

Authentication, invitation issue and membership role-change bodies are limited to 16 KiB and scan/discovery bodies to 1 MiB (HTTP 413). CSPM submissions accept at most 250 resources; inventory scans larger than 250 return 409 instead of silently scanning a partial inventory. Submit smaller explicit evaluation batches. IAM requests accept at most 100 identities, 100 assignments per identity and 100 permissions per assignment, with each permission limited to 1,024 characters. Oversized lists are rejected with HTTP 422.

## Operational checks

Use `GET /health` on port 5000 for process liveness. Use `GET /ready` to check database connectivity. This runs `SELECT 1` and returns 503 on a database error. It does not validate the schema or cloud integrations.

The API generates an `X-Request-ID` per request. For a server error, match the dashboard's reference to `request_id` in the API's `http_request` log. Each record includes the HTTP method, route template, response status and elapsed milliseconds. This log omits raw URLs, headers, bodies and exception text. Uvicorn access logs are separate. Use `--no-access-log` to suppress its raw request lines when running locally.

## Testing

Run from the repository root:

```cmd
set PYTHONPATH=services\api
.venv\Scripts\python.exe -m pytest services\api\tests -q -W error::sqlalchemy.exc.SAWarning
```

GitHub Actions runs this suite on Python 3.12 with locked dependencies, both on in-memory SQLite and on a disposable PostgreSQL 16 service. The API suite exercises authentication, tenant scoping, resource discovery, CSPM scoring, finding events and IAM remediation.

To run the PostgreSQL suite locally, use a dedicated test database (never a production database), with a user that can create schemas. The fixture creates a uniquely named test schema and removes it after the suite. Set the connection URL in Command Prompt:

```cmd
set TEST_POSTGRES_URL=postgresql+psycopg://cloudsec_test:cloudsec_test@localhost:5432/cloudsec_test
.venv\Scripts\python.exe -m pytest services\api\tests -q -W error::sqlalchemy.exc.SAWarning
set TEST_POSTGRES_URL=
```

The frontend workflow installs from the root npm lockfile, lints the dashboard and performs a production build on Node.js 24. Run the same checks locally:

```cmd
npm ci
npm run lint --workspace=apps/web -- --max-warnings=0
npm run build --workspace=apps/web
```

The PostgreSQL suite also exercises installation, adoption, rollback and migration history checks. CI runs Redis integration tests alongside the PostgreSQL suite using an isolated Redis 7 service. To run those tests locally with a dedicated test Redis instance, set `TEST_REDIS_URL=redis://127.0.0.1:6379/15` (change the host/port to the test instance), execute the same pytest command, then unset the variable. Tests use unique key prefixes and remove only their own keys. Without this setting the Redis integration tests skip; the other API tests use isolated quota stubs.

## Limitations and roadmap

- Extract detection and persistence logic from route handlers.
- Add evidence collection for Azure configuration checks.
- Integrate advisory context into security findings where the resource or product can be reliably matched.

## Threat intelligence

The [CISA KEV report](docs/threat-intel/README.md) validates and sorts the official catalog mirror, then publishes a content-addressed Actions artifact only if an identical unexpired report is unavailable. It uses read-only repository permissions and creates no Git commits. After merging the replacement workflow, enable it manually if GitHub still shows the previous disabled state.

Stop the local API/dashboard with Ctrl+C and use `docker compose down` to stop dependencies. Named volumes retain development data.

### Inventory adapter contract

Discovery collects at most 10 pages and 250 validated observations per request before writing.
An incomplete response, invalid metadata or duplicate ID aborts the batch. Missing rows and their
findings remain available for review. Repeated observations update the same account/resource key.
Fixture data is SIMULATED. New explicit evaluation inputs are SUBMITTED. Existing LIVE and
FASTAPI_CSPM_SCANNER labels remain unchanged. Submitted inputs cannot overwrite a different
source. Scan saved resources through the inventory endpoint instead. Source labels describe the
inventory row and do not certify the freshness of historical findings.

### Optional Azure resource group inventory

Default requests remain simulated. Use a dedicated active Azure account with its subscription UUID
as the external account ID. Obtain the internal account and organization IDs from the authenticated
cloud accounts response. Configure the API with the following environment values, substituting
real IDs only in your private environment.

```dotenv
AZURE_INVENTORY_ENABLED=true
AZURE_INVENTORY_SCOPES=[{"organization_id":"internal-workspace-id","account_id":"internal-account-id","subscription_id":"11111111-1111-4111-8111-111111111111","resource_group":"rg-demo"}]
```

Inject a short-lived ARM bearer token as AZURE_INVENTORY_TOKEN in the API process. Use an
authorized identity with Reader access only to approved groups. One token serves these bindings
per process. Rotate it and restart the API on expiry. There is no automatic refresh. Never put
credentials in client settings, source control, URLs, screenshots or log output. Use separate
deployments where workspaces require separate credentials. Leave HTTP debug logging off.

Select the bound account in Resource Inventory and confirm **Read Azure inventory**.
The owner/admin API operation is POST /api/resources/discover/{account_id}?mode=azure.
The server checks workspace, internal account, subscription and provider before making any call.
A missing token, rejected permission, bad page or timeout aborts the import without a demo fallback.
The integration uses only the public Azure [resource group list API](https://learn.microsoft.com/en-us/rest/api/resources/resources/list-by-resource-group?view=rest-resources-2021-04-01).
Continuation URLs must match the same HTTPS host and path. Redirects are disabled.
The client checks a 30-second budget between reads, with 3-second connection and 5-second
I/O timeouts. Each uncompressed page is limited to 1 MiB. One group per account is supported.
Group names support the ASCII subset of Azure's naming rules.

AZURE_ARM rows store resource ID, name, type, location and resource group. Tags, identities
and provider properties are discarded. Historical rows remain when absent from a later response.
Use a fresh account for a different scope. Inventory scans of accounts containing ARM rows
return 409 because identity metadata cannot substantiate configuration checks. This also applies
to mixed inventory. The explicit evaluation API still accepts separate submitted resources.
The integration is tested with mocked ARM responses. Live subscription verification is pending.

### Azure rule coverage

Both scan endpoints return per-resource `outcomes`. Only FAIL contributes to the
scan score. UNKNOWN means required fields are absent or malformed. Unsupported
types produce no outcomes. A low score alone does not establish coverage.

The six controls in `services/api/app/cspm.py` cover blob access, disk encryption,
internet-wide SSH/RDP, vault purge protection, storage transport and shared keys.
The latter two use explicit boolean `supportsHttpsTrafficOnly` and
`allowSharedKeyAccess` observations. The network check evaluates one normalized
source and port list, without inferring effective connectivity. ARM inventory
still supplies identities only. The simulated scan retains four findings.

### Evidence and finding reconciliation

Back up PostgreSQL and rehearse on a restored copy before running
`python -m app.migrate` with the API stopped. Revision `0004_resource_evidence`
adds two nullable columns to CloudResource. Existing rows start with unknown
freshness. No historical observation dates are inferred.

Resource responses include `observedAt` (server collection or submission time)
and `lastEvaluation` (source, observation time, evaluation time and latest rule
results). Compare both observation times after rediscovery. Rescanning stored
inventory does not refresh its observation time. Finding evidence retains the
last failure, while resource results describe the latest evaluation.

Only a complete simulated inventory scan may automatically resolve a demo
finding. It requires an explicit PASS for that resource and rule, observed after
the last detection and within 15 minutes. Submitted data, legacy observations,
unobserved resources, missing evidence and identity-only ARM discovery cannot
clear a finding. No live configuration source currently qualifies. A later
failure reopens the same finding. Both transitions append audit events.
