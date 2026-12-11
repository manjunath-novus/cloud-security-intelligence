# Cloud Security Intelligence (CSPM & IAM Risk Platform)

<p align="center">
  <strong>A multi-tenant Cloud Security Posture Management (CSPM) and IAM Risk Intelligence platform for discovering cloud resources, evaluating security posture rules, and managing remediation workflows.</strong>
</p>

<p align="center">
  <img src="[https://img.shields.io/badge/Status-Active%20Development-0f766e?style=for-the-badge](https://img.shields.io/badge/Status-Active%20Development-0f766e?style=for-the-badge)" />
  <img src="[https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)" />
  <img src="[https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)" />
  <img src="[https://img.shields.io/badge/Next.js-16-black?style=for-the-badge&logo=nextdotjs](https://img.shields.io/badge/Next.js-16-black?style=for-the-badge&logo=nextdotjs)" />
  <img src="[https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)" />
  <img src="[https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)" />
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#features">Features</a> •
  <a href="#application-screenshots">Screenshots</a> •
  <a href="#security-detection-engine">Detection Engine</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#getting-started">Getting Started</a> •
  <a href="#api-reference">API Reference</a> •
  <a href="#roadmap">Roadmap</a>
</p>

---

## Overview

**Cloud Security Intelligence** is a multi-tenant cloud security platform designed to manage cloud account records, enforce role-based tenant isolation, evaluate infrastructure configurations against Azure CSPM rules, and score organizational risk.

### Core Workflow

1. Bootstrap an initial organization owner and authenticate via `HttpOnly` session cookies.
2. Register multi-cloud provider accounts (`AZURE`, `AWS`, `GCP`) scoped to an active organization (`X-Organization-Id`).
3. Evaluate cloud resource configurations against predefined CSPM rules (`AZ-STORAGE-001`, `AZ-DISK-001`, `AZ-NSG-001`, `AZ-KV-001`).
4. Calculate weighted risk scores (`0–100`) and severity levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
5. Persist security findings and remediation guidance in PostgreSQL.

> **Implementation status:** The Azure CSPM rules engine evaluates structured resource metadata payloads and persists findings in PostgreSQL. Automated daily CISA Known Exploited Vulnerabilities (KEV) advisories are synced via GitHub Actions into `docs/threat-intel/`.

---

## Features

### 1. Authentication & Multi-Tenant RBAC
- Initial owner bootstrap (`POST /api/bootstrap/initial-owner`) with constant-time setup key verification.
- SHA-256 hashed `HttpOnly` session cookies and bcrypt password hashing.
- Strict tenant isolation via `X-Organization-Id` headers and role-based access control (`OWNER`, `ADMIN`, `SECURITY_ANALYST`, `VIEWER`).

### 2. Cloud Account Management
- Register, list, and deactivate Azure, AWS, and GCP accounts per organization.
- Enforces duplicate `(organizationId, provider, accountId)` protection and admin/owner write guards.

### 3. Azure CSPM Rules & Risk Scoring Engine
- Evaluates storage accounts, managed disks, network security groups, and key vaults.
- Computes weighted posture scores and stores evidence and actionable remediation steps in PostgreSQL.

### 4. Automated Threat Intelligence Pipeline
- Scheduled GitHub Actions workflow (`.github/workflows/daily-threat-intel.yml`) syncs daily CISA KEV vulnerability briefings into `docs/threat-intel/`.

---

## Application Screenshots

### Cloud Accounts, CSPM Scanner & Finding Lifecycle (`X-Organization-Id` Required)

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `GET` | `/api/cloud-accounts` | Any Member | Lists cloud accounts for active organization |
| `POST` | `/api/cloud-accounts` | `OWNER` / `ADMIN` | Registers a new Azure, AWS, or GCP account |
| `PATCH` | `/api/cloud-accounts/{id}/deactivate` | `OWNER` / `ADMIN` | Deactivates a registered cloud account |
| `POST` | `/api/security/scan/evaluate` | `OWNER` / `ADMIN` | Evaluates Azure resources against CSPM rules and scores risk |
| `GET` | `/api/security/findings` | Any Member | Lists persisted security findings for active organization |
| `PATCH` | `/api/security/findings/{id}/acknowledge` | `OWNER` / `ADMIN` | Transitions an `OPEN` finding to `ACKNOWLEDGED` and logs audit event |
| `PATCH` | `/api/security/findings/{id}/resolve` | `OWNER` / `ADMIN` | Transitions a finding to `RESOLVED` with timestamp and audit event |
| `GET` | `/api/security/findings/{id}/events` | Any Member | Retrieves chronological `SecurityFindingEvent` audit trail |
| `GET` | `/api/security/summary` | Any Member | Returns organization-wide finding counts by status and open severity |
| `POST` | `/api/iam/risk/scan` | `OWNER` / `ADMIN` | Scans cloud identities & role assignments for privilege escalation, wildcard actions, missing MFA, and stale service principals |
| `POST` | `/api/iam/remediations` | Any Member | Submits an IAM remediation request (`PENDING_APPROVAL`) |
| `PATCH` | `/api/iam/remediations/{id}/review` | `OWNER` / `ADMIN` | Approves or rejects a pending IAM remediation request |
| `POST` | `/api/iam/remediations/{id}/verify` | `OWNER` / `ADMIN` | Marks an approved remediation as `VERIFIED` |

### Cloud Account Management

Manage registered cloud environments and monitor account status through the application workspace.

![Cloud Account Management](./cloud-accounts.png)

### Resource Inventory

Explore discovered cloud resources and review their provider, type, region, account association, and discovery source.

![Resource Inventory](./resource-inventory.png)

---

## Security Detection Engine

| Rule ID | Security Check | Severity | Weight |
|---|---|---|---|
| `AZ-STORAGE-001` | Detects publicly accessible Azure Storage Accounts (`allowBlobPublicAccess: true`) | CRITICAL | 25 |
| `AZ-NSG-001` | Detects Network Security Groups exposing SSH (`22`) or RDP (`3389`) to `0.0.0.0/0` or `*` | CRITICAL | 25 |
| `AZ-DISK-001` | Detects unencrypted Managed Disks (`encryptionEnabled: false`) | HIGH | 15 |
| `AZ-KV-001` | Detects Azure Key Vaults without purge protection (`purgeProtectionEnabled: false`) | MEDIUM | 8 |

### Security Evaluation Endpoint

```http
POST /api/security/scan/evaluate