# Cloud Security Intelligence

[![Backend CI](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/backend-ci.yml/badge.svg)](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/backend-ci.yml)
[![Frontend CI](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/frontend-ci.yml/badge.svg)](https://github.com/manjunath-novus/cloud-security-intelligence/actions/workflows/frontend-ci.yml)

A multi-tenant cloud security engineering project built with FastAPI, PostgreSQL and Next.js. It evaluates Azure resource metadata, identifies IAM risks and tracks findings and remediation decisions across organizations.

[Architecture](#architecture) · [Local setup](#local-development) · [Security demo](#try-the-security-workflow) · [Tests](#testing)

## What the project implements

| Area | Current implementation |
|---|---|
| Identity and access | Initial owner bootstrap, hashed session tokens, HttpOnly cookies and organization-scoped roles |
| Cloud accounts | Register, list and deactivate Azure, AWS and GCP account records |
| Resource inventory | Simulated discovery with resource upserts and tenant-scoped queries |
| CSPM | Four Azure configuration checks, weighted risk scoring and persisted findings |
| IAM | Missing MFA, stale service principals, broad privileged roles and wildcard permission checks |
| Remediation | Approval/rejection and verification status tracking |
| Audit | Finding acknowledgement, resolution and recorded lifecycle events |

**Project scope:** Account registration and resource discovery are demonstrations, with synthetic or user-submitted metadata. No live Azure, AWS or GCP discovery or infrastructure modification is currently implemented. Remediation verification records a workflow decision. It does not perform an independent live-cloud validation.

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
| Development infrastructure | Docker Compose (Redis is provisioned for future use) |
| Tests | Pytest and FastAPI TestClient with SQLite and PostgreSQL fixtures |

## Detection rules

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

```cmd
git clone https://github.com/manjunath-novus/cloud-security-intelligence.git
cd cloud-security-intelligence
if not exist .env copy .env.example .env
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r services\api\requirements.lock
.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Set `INITIAL_OWNER_SETUP_KEY` in the local `.env` to the generated private value. If the host port 5432 is occupied, update both `POSTGRES_PORT` and `DATABASE_URL` consistently. Do not commit the local environment file.

### 2. Start PostgreSQL and initialize a fresh development database

```cmd
docker compose up -d --wait
set PYTHONPATH=services\api
.venv\Scripts\python.exe -m app.init_db
.venv\Scripts\python.exe -m uvicorn app.main:app --port 5000
```

The initialization command creates missing tables only for the development environment. It is not a schema migration system. Keep the API running.

- Health endpoint: http://localhost:5000/health
- Interactive API documentation: http://localhost:5000/docs

### 3. Start the dashboard

In a second terminal from the repository root:

```cmd
npm ci
npm run dev
```

Open http://localhost:3000. The dashboard expects an authenticated local session and active organization. The frontend currently has no complete login/organization-selection UI; use the API setup below. Frontend dependency locking and build verification are future improvements.

## Try the security workflow

Use the API documentation at http://localhost:5000/docs.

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

To view the dashboard after bootstrap, open it using the same hostname (`localhost`) as Swagger. Set the active organization ID in the browser's developer tools for the dashboard origin using local storage:

```javascript
localStorage.setItem("csi_active_organization_id", "REPLACE_WITH_ORGANIZATION_ID")
```

Refresh the dashboard. For an existing local database, use `POST /api/auth/login` instead of attempting to bootstrap again.

## API reference

Organization-scoped endpoints require `X-Organization-Id` and a valid session; write operations generally require OWNER or ADMIN. The actual permission checks are in the route handlers.

| Method | Route |
|---|---|
| POST | /api/bootstrap/initial-owner |
| POST | /api/auth/login |
| GET | /api/auth/me |
| POST | /api/auth/logout |
| GET/POST | /api/cloud-accounts |
| PATCH | /api/cloud-accounts/{id}/deactivate |
| GET | /api/resources |
| POST | /api/resources/discover/{account_id} |
| POST | /api/security/scan/evaluate |
| GET | /api/security/findings |
| PATCH | /api/security/findings/{id}/acknowledge |
| PATCH | /api/security/findings/{id}/resolve |
| GET | /api/security/findings/{id}/events |
| GET | /api/security/summary |
| POST | /api/iam/risk/scan |
| POST | /api/iam/remediations |
| PATCH | /api/iam/remediations/{id}/review |
| POST | /api/iam/remediations/{id}/verify |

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

These checks validate application behavior and fresh schema creation; backwards-compatible database migrations are still planned.

## Limitations and roadmap

- Introduce explicit schema migrations.
- Complete dashboard authentication and tenant selection.
- Extract detection and persistence logic from route handlers.
- Add a read-only Azure discovery integration.
- Integrate advisory context into security findings where the resource or product can be reliably matched.

## Threat intelligence

The [CISA KEV report](docs/threat-intel/README.md) validates and sorts the official catalog mirror, then publishes a content-addressed Actions artifact only if an identical unexpired report is unavailable. It uses read-only repository permissions and creates no Git commits. After merging the replacement workflow, enable it manually if GitHub still shows the previous disabled state.

Stop the local API/dashboard with Ctrl+C and use `docker compose down` to stop dependencies. Named volumes retain development data.
