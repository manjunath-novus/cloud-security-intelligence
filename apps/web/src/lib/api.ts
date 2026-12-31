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

export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(message: string, status: number, detail?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function getActiveOrganizationId(): string | null {
  if (typeof window === "undefined") {
    return null;
  }

  return window.sessionStorage.getItem(ACTIVE_ORG_STORAGE_KEY);
}

export function setActiveOrganizationId(organizationId: string): void {
  if (typeof window === "undefined") {
    return;
  }

  window.sessionStorage.setItem(ACTIVE_ORG_STORAGE_KEY, organizationId);
}

export function clearActiveOrganizationId(): void {
  if (typeof window === "undefined") {
    return;
  }

  window.sessionStorage.removeItem(ACTIVE_ORG_STORAGE_KEY);
}

type ApiOptions = RequestInit & {
  params?: Record<string, string | number | boolean | undefined | null>;
  organizationId?: string | null;
  skipOrganizationHeader?: boolean;
};

type FastApiValidationError = {
  msg?: string;
};

type ErrorPayload = {
  error?: string;
  message?: string;
  detail?: string | FastApiValidationError[] | unknown;
};

function extractErrorMessage(data: ErrorPayload | null, status: number): string {
  if (typeof data?.error === "string" && data.error.trim()) {
    return data.error;
  }

  if (typeof data?.detail === "string" && data.detail.trim()) {
    return data.detail;
  }

  if (Array.isArray(data?.detail)) {
    const joined = (data.detail as FastApiValidationError[])
      .map((item) => item?.msg)
      .filter((msg): msg is string => Boolean(msg))
      .join("; ");
    if (joined) {
      return joined;
    }
  }

  if (typeof data?.message === "string" && data.message.trim()) {
    return data.message;
  }

  return `API request failed with status ${status}`;
}

export async function apiRequest<T>(
  path: string,
  options: ApiOptions = {}
): Promise<T> {
  const {
    params,
    organizationId,
    skipOrganizationHeader = false,
    headers: customHeaders,
    body,
    ...requestOptions
  } = options;

  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const url = new URL(
    `/api${normalizedPath}`,
    typeof window !== "undefined"
      ? window.location.origin
      : "http://localhost:3000"
  );

  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null) {
        url.searchParams.set(key, String(value));
      }
    });
  }

  const resolvedOrgId =
    organizationId !== undefined
      ? organizationId
      : getActiveOrganizationId();

  const isFormData =
    typeof FormData !== "undefined" && body instanceof FormData;

  const headers: Record<string, string> = {
    ...(isFormData ? {} : { "Content-Type": "application/json" }),
    ...(customHeaders as Record<string, string>),
  };

  if (!skipOrganizationHeader && resolvedOrgId) {
    headers["X-Organization-Id"] = resolvedOrgId;
  }

  const response = await fetch(url.toString(), {
    ...requestOptions,
    body,
    credentials: "include",
    headers,
    cache: "no-store",
  });

  const data = (await response.json().catch(() => null)) as ErrorPayload | null;

  if (!response.ok) {
    if (response.status === 401 && !skipOrganizationHeader) {
      clearActiveOrganizationId();
      if (typeof window !== "undefined") window.dispatchEvent(new Event("csi:expired"));
    }

    const id = response.headers.get("X-Request-ID");
    const reference = response.status >= 500 && id && /^[a-f0-9]{32}$/.test(id)
      ? ` (request ${id})` : "";
    throw new ApiError(
      extractErrorMessage(data, response.status) + reference,
      response.status,
      data?.detail ?? data
    );
  }

  return data as T;
}

export async function getCurrentUser() {
  return apiRequest<{
    user: AuthUser;
    organizations: (OrganizationSummary & { role: string })[];
  }>("/auth/me", {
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

export async function acceptWorkspaceInvitation(payload: {
  token: string; email: string; password: string;
}) {
  const result = await apiRequest<{
    user: AuthUser; organization: OrganizationSummary & { role: string };
  }>("/auth/invitations/accept", {
    method: "POST", body: JSON.stringify(payload), skipOrganizationHeader: true,
  });
  setActiveOrganizationId(result.organization.id);
  return result;
}
