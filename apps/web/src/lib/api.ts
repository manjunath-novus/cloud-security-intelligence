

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

  const url = new URL(
  `/api${path}`,
  typeof window !== "undefined"
    ? window.location.origin
    : "http://localhost:3000"
);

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
    throw new Error(
      data?.error ||
      data?.message ||
      `API request failed with status ${response.status}`
    );
  }

  return data as T;
}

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