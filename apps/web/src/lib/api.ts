const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:5000";

const ACTIVE_ORG_STORAGE_KEY = "csi_active_organization_id";

export type AuthUser = {
  id: string;
  email: string;
};

export type OrganizationSummary = {
  id: string;
  name: string;
  slug: string;
};

export type CloudAccount = {
  id: string;
  name: string;
  provider: "AZURE" | "AWS" | "GCP";
  accountId: string;
  environment: string;
  status: string;
};

export type SecurityFinding = {
  id: string;
  ruleId: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL";
  status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED";
  remediation: string;
  cloudResourceId: string;
};

export type FindingAuditEvent = {
  id: string;
  actorUserId: string;
  previousStatus: string;
  newStatus: string;
  note: string | null;
};

export type PostureSummary = {
  organizationId: string;
  totalFindings: number;
  byStatus: {
    OPEN: number;
    ACKNOWLEDGED: number;
    RESOLVED: number;
  };
  openBySeverity: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    INFORMATIONAL: number;
  };
};

export type IamRiskItem = {
  cloudIdentityId: string;
  principalId: string;
  displayName: string;
  ruleId: string;
  severity: string;
  weight: number;
  title: string;
  detail: string;
};

export type IamRemediation = {
  id: string;
  cloudIdentityId: string;
  ruleId: string;
  proposedAction: string;
  status: "PENDING_APPROVAL" | "APPROVED" | "REJECTED" | "EXECUTED" | "VERIFIED";
  reviewedByUserId?: string | null;
  reviewNotes?: string | null;
  verifiedAt?: string | null;
};

export function getActiveOrganizationId(): string | null {
  if (typeof window === "undefined") {
    return null;
  }
  return window.localStorage.getItem(ACTIVE_ORG_STORAGE_KEY);
}

export function setActiveOrganizationId(organizationId: string): void {
  if (typeof window === "undefined") {
    return;
  }
  window.localStorage.setItem(ACTIVE_ORG_STORAGE_KEY, organizationId);
}

export function clearActiveOrganizationId(): void {
  if (typeof window === "undefined") {
    return;
  }
  window.localStorage.removeItem(ACTIVE_ORG_STORAGE_KEY);
}

type ApiOptions = RequestInit & {
  params?: Record<string, string>;
  organizationId?: string | null;
  skipOrganizationHeader?: boolean;
};

export async function apiRequest<T>(
  path: string,
  options: ApiOptions = {}
): Promise<T> {
  const {
    params,
    organizationId,
    skipOrganizationHeader = false,
    headers: customHeaders,
    ...requestOptions
  } = options;

  const url = new URL(`/api${path}`, API_URL);

  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      url.searchParams.set(key, value);
    });
  }

  const resolvedOrgId =
    organizationId !== undefined
      ? organizationId
      : getActiveOrganizationId();

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(customHeaders as Record<string, string>),
  };

  if (!skipOrganizationHeader && resolvedOrgId) {
    headers["X-Organization-Id"] = resolvedOrgId;
  }

  const response = await fetch(url.toString(), {
    ...requestOptions,
    credentials: "include",
    headers,
    cache: "no-store",
  });

  const data = await response.json().catch(() => null);

  if (!response.ok) {
    const detail =
      typeof data?.detail === "string"
        ? data.detail
        : data?.error || `API request failed with status ${response.status}`;
    throw new Error(detail);
  }

  return data as T;
}

// --- Auth & Organization ---

export async function getCurrentUser(): Promise<{ user: AuthUser }> {
  return apiRequest<{ user: AuthUser }>("/auth/me", {
    skipOrganizationHeader: true,
  });
}

export async function loginUser(payload: {
  email: string;
  password: string;
}): Promise<{ message: string; user: AuthUser }> {
  return apiRequest<{ message: string; user: AuthUser }>("/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
    skipOrganizationHeader: true,
  });
}

export async function logoutUser(): Promise<{ message: string }> {
  const result = await apiRequest<{ message: string }>("/auth/logout", {
    method: "POST",
    skipOrganizationHeader: true,
  });

  clearActiveOrganizationId();
  return result;
}

export async function bootstrapInitialOwner(payload: {
  setupKey: string;
  email: string;
  password: string;
  organizationName: string;
}): Promise<{
  message: string;
  user: AuthUser;
  organization: OrganizationSummary;
}> {
  const result = await apiRequest<{
    message: string;
    user: AuthUser;
    organization: OrganizationSummary;
  }>("/bootstrap/initial-owner", {
    method: "POST",
    body: JSON.stringify(payload),
    skipOrganizationHeader: true,
  });

  if (result.organization?.id) {
    setActiveOrganizationId(result.organization.id);
  }

  return result;
}

// --- Cloud Accounts ---

export async function listCloudAccounts(): Promise<{
  count: number;
  accounts: CloudAccount[];
}> {
  return apiRequest("/cloud-accounts");
}

export async function createCloudAccount(payload: {
  name: string;
  provider: "AZURE" | "AWS" | "GCP";
  accountId: string;
  environment?: string;
}): Promise<{ account: CloudAccount }> {
  return apiRequest("/cloud-accounts", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

// --- CSPM Scanner & Finding Lifecycle ---

export async function evaluateCspmScan(payload: {
  cloudAccountId: string;
  resources: Array<{
    providerResourceId: string;
    name: string;
    resourceType: string;
    region: string;
    metadata: Record<string, unknown>;
  }>;
}): Promise<{
  cloudAccountId: string;
  resourcesEvaluated: number;
  findingsDetected: number;
  riskScore: number;
  findings: SecurityFinding[];
}> {
  return apiRequest("/security/scan/evaluate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listSecurityFindings(): Promise<{
  count: number;
  findings: SecurityFinding[];
}> {
  return apiRequest("/security/findings");
}

export async function acknowledgeFinding(
  findingId: string,
  note?: string
): Promise<{ finding: SecurityFinding }> {
  return apiRequest(`/security/findings/${findingId}/acknowledge`, {
    method: "PATCH",
    body: JSON.stringify({ note }),
  });
}

export async function resolveFinding(
  findingId: string,
  note?: string
): Promise<{ finding: SecurityFinding }> {
  return apiRequest(`/security/findings/${findingId}/resolve`, {
    method: "PATCH",
    body: JSON.stringify({ note }),
  });
}

export async function getFindingAuditEvents(
  findingId: string
): Promise<{ findingId: string; count: number; events: FindingAuditEvent[] }> {
  return apiRequest(`/security/findings/${findingId}/events`);
}

export async function getPostureSummary(): Promise<PostureSummary> {
  return apiRequest("/security/summary");
}

// --- IAM Risk & Remediation Workflow ---

export async function scanIamRisks(payload: {
  cloudAccountId: string;
  identities: Array<{
    principalId: string;
    displayName: string;
    principalType?: "USER" | "SERVICE_PRINCIPAL" | "MANAGED_IDENTITY" | "GROUP";
    isEnabled?: boolean;
    mfaEnabled?: boolean;
    lastSignInAt?: string | null;
    assignments: Array<{
      roleName: string;
      scope: string;
      permissions: string[];
    }>;
  }>;
}): Promise<{
  cloudAccountId: string;
  identitiesEvaluated: number;
  risksDetected: number;
  iamRiskScore: number;
  risks: IamRiskItem[];
}> {
  return apiRequest("/iam/risk/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function createIamRemediation(payload: {
  cloudIdentityId: string;
  ruleId: string;
  proposedAction: string;
}): Promise<{ remediation: IamRemediation }> {
  return apiRequest("/iam/remediations", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function reviewIamRemediation(
  remediationId: string,
  payload: { decision: "APPROVED" | "REJECTED"; reviewNotes?: string }
): Promise<{ remediation: IamRemediation }> {
  return apiRequest(`/iam/remediations/${remediationId}/review`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function verifyIamRemediation(
  remediationId: string
): Promise<{ remediation: IamRemediation }> {
  return apiRequest(`/iam/remediations/${remediationId}/verify`, {
    method: "POST",
  });
}