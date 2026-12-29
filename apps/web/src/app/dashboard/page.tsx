"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ArrowUpRight, Boxes, Cloud, ListChecks, RefreshCw, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/layout/app-shell";
import { Button } from "@/components/ui/button";
import { apiRequest } from "@/lib/api";

const levels = {
  CRITICAL: "bg-rose-500", HIGH: "bg-orange-500", MEDIUM: "bg-amber-400",
  LOW: "bg-sky-400", INFORMATIONAL: "bg-slate-400",
};
type Level = keyof typeof levels;
type Summary = {
  accounts: { active: number; total: number };
  resourceCount: number;
  pendingApprovals: number;
  byStatus: { OPEN: number; ACKNOWLEDGED: number; RESOLVED: number };
  openBySeverity: Record<Level, number>;
  priorities: {
    id: string; title: string; resource: string; account: string;
    severity: Level; status: string;
  }[];
};

function Overview({ data }: { data: Summary }) {
  const unresolved = data.byStatus.OPEN + data.byStatus.ACKNOWLEDGED;
  const metrics = [
    { label: "Active accounts", value: data.accounts.active, hint: data.accounts.total + " registered", href: "/", icon: Cloud },
    { label: "Resources", value: data.resourceCount, hint: "View inventory", href: "/resources", icon: Boxes },
    { label: "Unresolved findings", value: unresolved, hint: data.byStatus.ACKNOWLEDGED + " acknowledged", href: "/security/findings", icon: ShieldAlert },
    { label: "Pending approvals", value: data.pendingApprovals, hint: "Review IAM requests", href: "/iam", icon: ListChecks },
  ];
  const next = !data.accounts.total ? { href: "/", text: "Register a cloud account" }
    : !data.resourceCount ? { href: "/resources", text: "Discover resources" }
    : { href: "/security/findings", text: "Review scans and findings" };
  return (
    <div className="space-y-5">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {metrics.map(({ label, value, hint, href, icon: Icon }) => (
          <Link key={label} href={href} className="group rounded-2xl border bg-card p-5 hover:border-primary">
            <div className="flex items-center justify-between gap-2 text-sm text-muted-foreground">
              {label}<Icon size={18} className="text-primary" />
            </div>
            <p className="my-3 text-3xl font-semibold tabular-nums">{value}</p>
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              {hint}<ArrowUpRight size={15} className="group-hover:text-primary" />
            </div>
          </Link>
        ))}
      </div>
      <div className="grid items-start gap-5 xl:grid-cols-3">
        <section className="rounded-2xl border bg-card p-5">
          <h2 className="font-semibold">Unresolved by severity</h2>
          <p className="mt-1 text-xs text-muted-foreground">Open and acknowledged findings</p>
          {(Object.keys(levels) as Level[]).map(level => (
            <div key={level} className="mt-5">
              <div className="mb-2 flex justify-between text-sm">
                <span className="capitalize">{level.toLowerCase()}</span>
                <span className="tabular-nums">{data.openBySeverity[level]}</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                <div className={levels[level] + " h-full rounded-full"}
                  style={{ width: (100 * data.openBySeverity[level] / (unresolved || 1)) + "%" }} />
              </div>
            </div>
          ))}
          <p className="mt-6 border-t pt-4 text-sm text-muted-foreground">{data.byStatus.RESOLVED} resolved</p>
        </section>
        <section className="min-w-0 rounded-2xl border bg-card p-5 xl:col-span-2">
          <h2 className="font-semibold">Priority findings</h2>
          <p className="mt-1 text-xs text-muted-foreground">Up to five unresolved findings, highest severity first and oldest first within each level.</p>
          <ol className="mt-2 divide-y">
            {data.priorities.map(item => (
              <li key={item.id} className="flex flex-wrap items-center justify-between gap-3 py-4 text-sm">
                <div className="min-w-0 [overflow-wrap:anywhere]">
                  <p className="font-medium">{item.title}</p>
                  <p className="mt-1 text-xs text-muted-foreground">{item.account} · {item.resource} · {item.status.toLowerCase()}</p>
                </div>
                <span className="flex items-center gap-2 text-xs font-medium">
                  <span className={levels[item.severity] + " size-2 rounded-full"} />{item.severity}
                </span>
              </li>
            ))}
          </ol>
          {!unresolved && <p className="my-6 text-sm">No unresolved findings recorded.</p>}
          <Link className="mt-3 inline-flex items-center gap-1 text-sm font-medium text-primary hover:underline"
            href={next.href}>{next.text} <ArrowUpRight size={16} /></Link>
        </section>
      </div>
    </div>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<Summary>();
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    apiRequest<Summary>("/security/summary", { signal: controller.signal })
      .then(value => { if (!controller.signal.aborted) setData(value); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [version]);
  return (
    <AppShell title="Dashboard" description="Security posture for the selected workspace">
      <div className="mb-5 flex items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">Based on stored inventory, including inactive accounts.</p>
        <Button variant="outline" disabled={!data && !error}
          onClick={() => { setData(undefined); setError(""); setVersion(v => v + 1); }}>
          <RefreshCw size={15} />Refresh
        </Button>
      </div>
      {error ? <p role="alert">{error}</p> : data ? <Overview data={data} /> :
        <p role="status">Loading workspace…</p>}
    </AppShell>
  );
}
