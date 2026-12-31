"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Boxes,
  Cloud,
  Database,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Eye,
  X,
  Zap,
} from "lucide-react";

import { useCanManageAccounts } from "@/components/providers/session";
import { AppShell } from "@/components/layout/app-shell";
import { ApiError, apiRequest } from "@/lib/api";

type Provider = "AZURE" | "AWS" | "GCP";
type DiscoverySource = "SIMULATED" | "LIVE" | "SUBMITTED" | "AZURE_ARM" | "FASTAPI_CSPM_SCANNER";

type CloudAccount = {
  id: string;
  name: string;
  provider: Provider;
  accountId: string;
  isActive: boolean;
  azureInventoryGroup?: string | null;
};

type AccountsResponse = {
  accounts?: CloudAccount[];
  items?: CloudAccount[];
};

type CloudResource = {
  id: string;
  cloudAccountId: string;
  providerResourceId: string;
  name: string;
  resourceType: string;
  provider: Provider;
  region: string | null;
  metadata: Record<string, unknown>;
  discoverySource: DiscoverySource;
  createdAt: string;
  updatedAt: string;
  accountName?: string;
  cloudAccount?: {
    id: string;
    name: string;
    provider: Provider;
    accountId: string;
  };
};

type ResourcesResponse = {
  items?: CloudResource[];
  resources?: CloudResource[];
  pagination?: Partial<Pagination>;
};

type DiscoverResponse = {
  created?: number;
  updated?: number;
  discoveredCount?: number;
};

type Pagination = {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
};

const providerLabels: Record<Provider, string> = {
  AZURE: "Microsoft Azure",
  AWS: "Amazon Web Services",
  GCP: "Google Cloud",
};

function formatDate(value: string) {
  return new Date(value).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function providerColor(provider: Provider) {
  switch (provider) {
    case "AZURE":
      return "text-sky-400 bg-sky-400/10";
    case "AWS":
      return "text-orange-400 bg-orange-400/10";
    case "GCP":
      return "text-blue-400 bg-blue-400/10";
  }
}

export default function ResourceInventoryPage() {
  const [resources, setResources] = useState<CloudResource[]>([]);
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [pagination, setPagination] = useState<Pagination>({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 0,
  });

  const [selectedAccount, setSelectedAccount] = useState("all");
  const [selectedProvider, setSelectedProvider] = useState("all");
  const [selectedSource, setSelectedSource] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedResource, setSelectedResource] =
    useState<CloudResource | null>(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [discovering, setDiscovering] = useState(false);
function formatResourcesApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    if (err.status === 401) return "Session expired. Please sign in again.";
    if (err.status === 403) return "You do not have access to this organization. Switch organizations or contact an admin.";
    return err.message || fallback;
  }
  return err instanceof Error && err.message ? err.message : fallback;
}

  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const loadAccounts = useCallback(async (signal?: AbortSignal) => {
    const data = await apiRequest<AccountsResponse | CloudAccount[]>(
      "/cloud-accounts", { signal }
    );
    if (signal?.aborted) return;

    if (Array.isArray(data)) {
      setAccounts(data);
    } else {
      setAccounts(data.accounts ?? data.items ?? []);
    }
  }, []);

  const loadResources = useCallback(async (signal?: AbortSignal) => {
    const params: Record<string, string> = {
      page: String(pagination.page),
      limit: String(pagination.limit),
    };

    if (selectedAccount !== "all") {
      params.cloudAccountId = selectedAccount;
    }

    if (selectedProvider !== "all") {
      params.provider = selectedProvider;
    }

    if (selectedSource !== "all") {
      params.discoverySource = selectedSource;
    }

    const data = await apiRequest<ResourcesResponse>("/resources", {
      params, signal,
    });
    if (signal?.aborted) return;

    setResources(data.items ?? data.resources ?? []);
    setPagination((current) => ({
      ...current,
      ...(data.pagination ?? {}),
    }));
  }, [
    pagination.page,
    pagination.limit,
    selectedAccount,
    selectedProvider,
    selectedSource,
  ]);

  const loadPage = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError("");

    try {
      await Promise.all([loadAccounts(signal), loadResources(signal)]);
    } catch (err) {
      if (!signal?.aborted) setError(formatResourcesApiError(err, "Something went wrong."));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [loadAccounts, loadResources]);

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => void loadPage(controller.signal), 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [loadPage]);

  async function refreshInventory() {
    setRefreshing(true);
    setError("");
    setSuccess("");

    try {
      await loadResources();
      setSuccess("Resource inventory refreshed.");
    } catch (err) {
      setError(formatResourcesApiError(err, "Refresh failed."));
    } finally {
      setRefreshing(false);
    }
  }

  const selected = accounts.find(a => a.id === selectedAccount);
  const canDiscover = useCanManageAccounts() && selected?.isActive;
  const azureGroup = selected?.azureInventoryGroup;

  async function discoverResources(mode: "azure" | "simulated") {
    if (!canDiscover) {
      setError("Select an active cloud account before starting discovery.");
      return;
    }

    if (mode === "azure" && (!azureGroup || !window.confirm(
      `Read inventory from ${azureGroup} and save it in this workspace? Azure resources will remain unchanged.`
    ))) return;
    setDiscovering(true);
    setError("");
    setSuccess("");

    try {
      const data = await apiRequest<DiscoverResponse>(
        `/resources/discover/${encodeURIComponent(selectedAccount)}?mode=${mode}`,
        { method: "POST" }
      );

      await loadResources();

      if (data.created !== undefined || data.updated !== undefined) {
        setSuccess(
          `Discovery completed: ${data.created ?? 0} created, ${
            data.updated ?? 0
          } updated.`
        );
      } else {
        setSuccess(
          `Discovery completed: ${data.discoveredCount ?? 0} resources synced.`
        );
      }
    } catch (err) {
      setError(formatResourcesApiError(err, "Discovery failed."));
    } finally {
      setDiscovering(false);
    }
  }

  const filteredResources = resources.filter((resource) => {
    const query = search.toLowerCase();

    return (
      resource.name.toLowerCase().includes(query) ||
      resource.providerResourceId.toLowerCase().includes(query) ||
      resource.resourceType.toLowerCase().includes(query) ||
      resource.region?.toLowerCase().includes(query)
    );
  });

  const simulatedCount = resources.filter(
    (resource) => resource.discoverySource === "SIMULATED"
  ).length;

  const liveCount = resources.filter(
    (resource) => resource.discoverySource === "AZURE_ARM"
  ).length;

  const activeAccounts = accounts.filter(
    (account) => account.isActive
  ).length;

  return (
    <AppShell
      title="Resource Inventory"
      description="Explore and manage resources discovered across your cloud environments."
    >
      <div className="space-y-7">
        {/* Page heading */}
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Boxes className="h-4 w-4" />
              Cloud Infrastructure
              <span>/</span>
              Resource Inventory
            </div>

            <h1 className="mt-3 text-2xl font-semibold tracking-tight">
              Resource Inventory
            </h1>

            <p className="mt-1 text-sm text-muted-foreground">
              A centralized view of your registered cloud resources.
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={refreshInventory}
              disabled={refreshing || loading}
              className="inline-flex h-10 items-center gap-2 rounded-lg border border-border bg-card px-4 text-sm font-medium transition hover:bg-accent disabled:opacity-50"
            >
              <RefreshCw
                className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
              />
              Refresh
            </button>

            <button
              onClick={() => discoverResources(azureGroup ? "azure" : "simulated")}
              disabled={discovering || !canDiscover}
              className="inline-flex h-10 items-center gap-2 rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Zap className="h-4 w-4" />
              {discovering ? "Discovering..." : azureGroup ? "Read Azure inventory" : "Run discovery"}
            </button>
          </div>
        </div>

        {/* Discovery notice */}
        <div className="flex items-start gap-3 rounded-xl border border-sky-500/20 bg-sky-500/5 p-4">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" />
          <div>
            <p className="text-sm font-medium">Discovery status</p>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              {azureGroup
                ? `Read-only Azure inventory · ${azureGroup}. Only resource identity and location are imported. Configuration checks are unavailable for this inventory.`
                : "Demo discovery saves simulated resources. Select an active account to see its discovery mode."}
            </p>
          </div>
        </div>

        {/* Feedback */}
        {error && (
          <div className="flex items-center gap-2 rounded-lg border border-red-500/20 bg-red-500/5 p-3 text-sm text-red-400">
            <AlertCircle className="h-4 w-4 shrink-0" />
            {error}
            <button
              onClick={() => setError("")}
              className="ml-auto"
              aria-label="Dismiss error"
            >
              <X className="h-4 w-4" />
            </button>
            <button type="button" onClick={() => void loadResources()} className="text-xs underline ml-2">Retry</button>
          </div>
        )}

        {success && (
          <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-sm text-emerald-400">
            {success}
          </div>
        )}

        {/* Summary cards */}
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <SummaryCard
            label="Total resources"
            value={pagination.total}
            icon={Boxes}
            description="Resources matching current filters"
          />
          <SummaryCard
            label="Active cloud accounts"
            value={activeAccounts}
            icon={Cloud}
            description="Registered active environments"
          />
          <SummaryCard
            label="Simulated resources"
            value={simulatedCount}
            icon={Server}
            description="Development discovery data"
          />
          <SummaryCard
            label="Azure ARM resources"
            value={liveCount}
            icon={Database}
            description="Imported on this page · may be stale"
          />
        </div>

        {/* Filters */}
        <section className="rounded-xl border border-border bg-card">
          <div className="flex flex-col gap-3 border-b border-border p-4 lg:flex-row lg:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search resources, types, IDs, or regions..."
                className="h-10 w-full rounded-lg border border-border bg-background pl-9 pr-3 text-sm outline-none transition focus:border-primary"
              />
            </div>

            <select
              aria-label="Cloud account"
              value={selectedAccount}
              onChange={(event) => {
                setSelectedAccount(event.target.value);
                setPagination((current) => ({ ...current, page: 1 }));
              }}
              className="h-10 rounded-lg border border-border bg-background px-3 text-sm outline-none focus:border-primary"
            >
              <option value="all">All cloud accounts</option>
              {accounts.map((account) => (
                <option key={account.id} value={account.id}>
                  {account.name}
                </option>
              ))}
            </select>

            <select
              value={selectedProvider}
              onChange={(event) => {
                setSelectedProvider(event.target.value);
                setPagination((current) => ({ ...current, page: 1 }));
              }}
              className="h-10 rounded-lg border border-border bg-background px-3 text-sm outline-none focus:border-primary"
            >
              <option value="all">All providers</option>
              <option value="AZURE">Azure</option>
              <option value="AWS">AWS</option>
              <option value="GCP">Google Cloud</option>
            </select>

            <select
              value={selectedSource}
              onChange={(event) => {
                setSelectedSource(event.target.value);
                setPagination((current) => ({ ...current, page: 1 }));
              }}
              className="h-10 rounded-lg border border-border bg-background px-3 text-sm outline-none focus:border-primary"
            >
              <option value="all">All sources</option>
              <option value="SIMULATED">Simulated</option>
              <option value="AZURE_ARM">Azure ARM</option>
              <option value="LIVE">Live (legacy)</option>
              <option value="SUBMITTED">Submitted</option>
              <option value="FASTAPI_CSPM_SCANNER">Legacy scanner</option>
            </select>
          </div>

          {/* Inventory table */}
          <div className="overflow-x-auto">
            <table className="w-full min-w-[850px] text-left text-sm">
              <thead className="bg-muted/30 text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  <th className="px-5 py-4 font-medium">Resource</th>
                  <th className="px-5 py-4 font-medium">Provider</th>
                  <th className="px-5 py-4 font-medium">Resource type</th>
                  <th className="px-5 py-4 font-medium">Region</th>
                  <th className="px-5 py-4 font-medium">Source</th>
                  <th className="px-5 py-4 text-right font-medium">Details</th>
                </tr>
              </thead>

              <tbody className="divide-y divide-border">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-14 text-center text-muted-foreground">
                      Loading resource inventory...
                    </td>
                  </tr>
                ) : filteredResources.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-14 text-center">
                      <Boxes className="mx-auto mb-3 h-8 w-8 text-muted-foreground" />
                      <p className="font-medium">No resources found</p>
                      <p className="mt-1 text-xs text-muted-foreground">
                        Select an account and run discovery to populate the inventory.
                      </p>
                    </td>
                  </tr>
                ) : (
                  filteredResources.map((resource) => (
                    <tr
                      key={resource.id}
                      className="transition hover:bg-muted/30"
                    >
                      <td className="px-5 py-4">
                        <p className="font-medium">{resource.name}</p>
                        <p className="mt-1 max-w-[260px] truncate text-xs text-muted-foreground">
                          {resource.providerResourceId}
                        </p>
                      </td>

                      <td className="px-5 py-4">
                        <span
                          className={`rounded-md px-2 py-1 text-xs font-medium ${providerColor(
                            resource.provider
                          )}`}
                        >
                          {resource.provider}
                        </span>
                      </td>

                      <td className="px-5 py-4 text-muted-foreground">
                        {resource.resourceType.replaceAll("_", " ")}
                      </td>

                      <td className="px-5 py-4 text-muted-foreground">
                        {resource.region || "—"}
                      </td>

                      <td className="px-5 py-4">
                        <span
                          className={
                            resource.discoverySource === "AZURE_ARM"
                              ? "text-emerald-400"
                              : "text-amber-400"
                          }
                        >
                          {resource.discoverySource}
                        </span>
                      </td>

                      <td className="px-5 py-4 text-right">
                        <button
                          onClick={() => setSelectedResource(resource)}
                          className="inline-flex items-center gap-1 rounded-md px-2 py-1.5 text-xs text-muted-foreground transition hover:bg-accent hover:text-foreground"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          View
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex flex-col gap-3 border-t border-border px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-muted-foreground">
              Showing {filteredResources.length} of {pagination.total} resources
            </p>

            <div className="flex items-center gap-2">
              <button
                disabled={pagination.page <= 1 || loading}
                onClick={() =>
                  setPagination((current) => ({
                    ...current,
                    page: current.page - 1,
                  }))
                }
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-3 text-xs disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </button>

              <span className="text-xs text-muted-foreground">
                Page {pagination.page} of {Math.max(pagination.totalPages, 1)}
              </span>

              <button
                disabled={
                  pagination.page >= pagination.totalPages || loading
                }
                onClick={() =>
                  setPagination((current) => ({
                    ...current,
                    page: current.page + 1,
                  }))
                }
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-3 text-xs disabled:opacity-40"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </section>

        {/* Resource details */}
        {selectedResource && (
          <section className="rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between border-b border-border p-5">
              <div>
                <p className="text-xs text-muted-foreground">RESOURCE DETAILS</p>
                <h2 className="mt-1 font-semibold">{selectedResource.name}</h2>
              </div>

              <button
                onClick={() => setSelectedResource(null)}
                className="rounded-md p-2 text-muted-foreground hover:bg-accent hover:text-foreground"
                aria-label="Close resource details"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid gap-5 p-5 md:grid-cols-2">
              <Detail label="Resource ID" value={selectedResource.providerResourceId} />
              <Detail label="Resource type" value={selectedResource.resourceType} />
              <Detail label="Provider" value={providerLabels[selectedResource.provider]} />
              <Detail label="Region" value={selectedResource.region || "Not specified"} />
              <Detail
                label="Cloud account"
                value={selectedResource.accountName || selectedResource.cloudAccount?.name || selectedResource.cloudAccountId}
              />
              <Detail label="Discovery source" value={selectedResource.discoverySource} />
              <Detail label="Created" value={formatDate(selectedResource.createdAt)} />
              <Detail label="Last updated" value={formatDate(selectedResource.updatedAt)} />
            </div>

            <div className="border-t border-border p-5">
              <p className="mb-3 text-sm font-medium">Resource metadata</p>
              <pre className="overflow-x-auto rounded-lg bg-muted/40 p-4 text-xs leading-6 text-muted-foreground">
                {JSON.stringify(selectedResource.metadata, null, 2)}
              </pre>
            </div>
          </section>
        )}
      </div>
    </AppShell>
  );
}

function SummaryCard({
  label,
  value,
  icon: Icon,
  description,
}: {
  label: string;
  value: number;
  icon: React.ElementType;
  description: string;
}) {
  return (
    <div className="rounded-xl border border-border bg-card p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">{label}</p>
        <div className="rounded-lg bg-muted p-2">
          <Icon className="h-4 w-4 text-muted-foreground" />
        </div>
      </div>
      <p className="mt-4 text-3xl font-semibold tracking-tight">{value}</p>
      <p className="mt-1 text-xs text-muted-foreground">{description}</p>
    </div>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 break-all text-sm font-medium">{value}</p>
    </div>
  );
}
