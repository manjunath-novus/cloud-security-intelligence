"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { AppShell } from "@/components/layout/app-shell";
import { Button } from "@/components/ui/button";
import { apiRequest } from "@/lib/api";

type Account = { id: string; name: string; isActive: boolean };
type Identity = {
  id: string;
  principalId: string;
  displayName: string;
  principalType: string;
  mfaEnabled: boolean | null;
  isEnabled: boolean;
  assignments: { roleName: string; scope: string; permissions: string[] }[];
};
type Risk = {
  cloudIdentityId: string;
  displayName: string;
  ruleId: string;
  title: string;
  severity: string;
  detail: string;
};
type Review = {
  id: string;
  cloudIdentityId: string;
  ruleId: string;
  proposedAction: string;
  status: string;
};
type Snapshot = {
  identities: Identity[];
  iamRiskScore: number;
  risks: Risk[];
  remediations: Review[];
};

const actions: Record<string, string> = {
  "IAM-MFA-001": "Require multi-factor authentication for this user.",
  "IAM-PRIV-001": "Limit the privileged role to the necessary resource group.",
  "IAM-WILDCARD-001": "Replace wildcard access with explicitly required permissions.",
  "IAM-STALE-001": "Review ownership and disable the unused service principal.",
};

function AccountRisks({ account }: { account: Account }) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const path = "/iam/snapshot/" + account.id;

  useEffect(() => {
    const controller = new AbortController();
    apiRequest<Snapshot>(path, { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setSnapshot(data); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [path]);

  async function update(route: string, body?: object, method = "POST") {
    setBusy(true);
    setError("");
    try {
      await apiRequest(route, { method, body: JSON.stringify(body) });
      setSnapshot(await apiRequest<Snapshot>(path));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update IAM data.");
    } finally {
      setBusy(false);
    }
  }

  if (!snapshot) return <p role="status">{error || "Loading identities…"}</p>;
  const { identities, risks, iamRiskScore, remediations } = snapshot;
  const hasData = identities.length > 0;

  function scan() {
    const inputs = hasData ? identities.map(identity => ({
      ...identity, assignments: undefined,
    })) : [{
      principalId: "example-operator", displayName: "Demo operator",
      principalType: "USER", mfaEnabled: false, isEnabled: true,
      assignments: [{ roleName: "Owner", scope: "/subscriptions/demo", permissions: ["*"] }],
    }];
    void update("/iam/risk/scan", { cloudAccountId: account.id, identities: inputs });
  }

  return <div className="space-y-5">
    <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border bg-card p-5">
      <div>
        <h2 className="text-lg font-semibold">{account.name}</h2>
        <p className="mt-1 max-w-xl text-sm text-muted-foreground">
          {hasData ? "Risk is calculated from saved identity data. Changes are recorded locally."
            : "Run a sample scan to save one fictional operator with a broad role and missing MFA."}
        </p>
      </div>
      <Button disabled={busy || !account.isActive} onClick={scan}>
        {hasData ? "Rescan saved identities" : "Run sample scan"}
      </Button>
    </section>
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
    <dl className="grid grid-cols-2 gap-3 md:grid-cols-4">
      {[
        ["Identities", identities.length], ["Role assignments", identities.reduce((n, i) => n + i.assignments.length, 0)],
        ["Detected risks", risks.length], ["Risk score", hasData ? iamRiskScore + "/100" : "—"],
      ].map(([label, value]) => <div key={label} className="rounded-xl border bg-card p-5">
        <dt className="text-xs text-muted-foreground">{label}</dt>
        <dd className="mt-2 text-2xl font-semibold tabular-nums">{value}</dd>
      </div>)}
    </dl>
    {hasData && <>
      <section className="divide-y rounded-xl border bg-card">
        <h2 className="p-5 font-semibold">Identity permissions</h2>
        {identities.map(identity => <div key={identity.id} className="space-y-2 p-5 text-sm">
          <strong>{identity.displayName}</strong>
          <p className="text-xs text-muted-foreground">{identity.principalType} · {identity.isEnabled ? "Enabled" : "Disabled"}
            {identity.principalType === "USER" && (identity.mfaEnabled === null ? " · MFA unknown" : identity.mfaEnabled ? " · MFA enabled" : " · MFA missing")}</p>
          {identity.assignments.map((grant, index) => <p key={index} className="break-all font-mono text-xs">
            {grant.roleName} · {grant.scope} · {grant.permissions.join(", ") || "No actions listed"}
          </p>)}
        </div>)}
      </section>
      <section className="divide-y rounded-xl border bg-card">
        <h2 className="p-5 font-semibold">Risk review</h2>
        {!risks.length && <p className="p-5 text-sm">No current rule matches.</p>}
        {risks.map((risk, index) => {
          const pending = remediations.some(r => r.cloudIdentityId === risk.cloudIdentityId &&
            r.ruleId === risk.ruleId && ["PENDING_APPROVAL", "APPROVED"].includes(r.status));
          const proposedAction = actions[risk.ruleId];
          return <article key={index} className="flex flex-wrap items-center justify-between gap-4 p-5 text-sm">
            <div className="max-w-2xl space-y-1">
              <p className="text-xs font-medium text-amber-500">{risk.severity} · {risk.ruleId}</p>
              <h3 className="font-semibold">{risk.title}</h3>
              <p className="text-muted-foreground">{risk.detail}</p>
              <p>{proposedAction}</p>
            </div>
            <Button variant="outline" disabled={busy || pending || !proposedAction}
              onClick={() => update("/iam/remediations", {
                cloudIdentityId: risk.cloudIdentityId, ruleId: risk.ruleId, proposedAction,
              })}>{pending ? "Requested" : "Request remediation"}</Button>
          </article>;
        })}
      </section>
      <section className="divide-y rounded-xl border bg-card">
        <div className="p-5">
          <h2 className="font-semibold">Remediation requests</h2>
          <p className="mt-1 text-xs text-muted-foreground">Verification records a manual decision. It does not change cloud permissions or clear the detected risk.</p>
        </div>
        {!remediations.length && <p className="p-5 text-sm">No requests for this account.</p>}
        {remediations.map(r => {
          const route = "/iam/remediations/" + r.id;
          return <article key={r.id} className="flex flex-wrap items-center justify-between gap-3 p-5 text-sm">
            <div>
              <p className="mb-1 text-xs text-primary">{r.status.replaceAll("_", " ")} · {r.ruleId} · {identities.find(i => i.id === r.cloudIdentityId)?.displayName}</p>
              {r.proposedAction}
            </div>
            {r.status === "PENDING_APPROVAL" && <div className="flex gap-2">
              <Button disabled={busy} onClick={() => update(route + "/review", { decision: "APPROVED" }, "PATCH")}>Approve</Button>
              <Button disabled={busy} variant="outline" onClick={() => update(route + "/review", { decision: "REJECTED" }, "PATCH")}>Reject</Button>
            </div>}
            {r.status === "APPROVED" && <Button disabled={busy} onClick={() => update(route + "/verify")}>Record verification</Button>}
          </article>;
        })}
      </section>
    </>}
  </div>;
}

export default function IamPage() {
  const [accounts, setAccounts] = useState<Account[]>();
  const [id, setId] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    apiRequest<{ accounts: Account[] }>("/cloud-accounts", { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setAccounts(data.accounts); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, []);
  const account = accounts?.find(a => a.id === id) ?? accounts?.find(a => a.isActive) ?? accounts?.[0];
  return <AppShell title="IAM Intelligence" description="Review identities, permissions and remediation decisions.">
    {error ? <p role="alert">{error}</p> : !accounts ? <p>Loading accounts…</p> : !account ?
      <Link href="/" className="text-primary underline">Register a cloud account to get started</Link> : <>
        <select aria-label="Cloud account" className="mb-5 max-w-full rounded-lg border bg-card p-3 text-sm"
          value={account.id} onChange={e => setId(e.target.value)}>
          {accounts.map(a => <option key={a.id} value={a.id}>{a.name}{!a.isActive && " (inactive)"}</option>)}
        </select>
        <AccountRisks key={account.id} account={account} />
      </>}
  </AppShell>;
}
