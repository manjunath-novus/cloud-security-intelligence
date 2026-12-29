"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Eye, RotateCcw, Search } from "lucide-react";
import { AppShell } from "@/components/layout/app-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { apiRequest } from "@/lib/api";

type Entry = {
  id: string; title: string; ruleId: string; resource: string; account: string;
  eventType: string; actorType: string; note: string | null; createdAt: string;
};
type Feed = { events: Entry[]; nextCursor: string | null };

export default function ActivityPage() {
  const [query, setQuery] = useState({ search: "", eventType: "", before: "" });
  const [feed, setFeed] = useState<Feed>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    const { search, before, eventType } = query;
    apiRequest<Feed>("/security/activity", {
      params: { search, eventType: eventType || undefined, before: before || undefined },
      signal: controller.signal,
    }).then(page => {
      if (controller.signal.aborted) return;
      setFeed(prev => before && prev ? { ...page, events: [...prev.events, ...page.events] } : page);
    }).catch(err => {
      if (!controller.signal.aborted) setError(err.message);
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [query]);

  function load(next: typeof query) {
    setLoading(true);
    setError("");
    if (!next.before) setFeed(undefined);
    setQuery(next);
  }

  return (
    <AppShell title="Finding Activity" description="Acknowledgements, resolutions and findings reopened by scans">
      <form className="mb-5 flex flex-wrap items-center gap-3" onSubmit={event => {
        event.preventDefault();
        const values = new FormData(event.currentTarget);
        load({ search: String(values.get("search") || ""), eventType: String(values.get("eventType") || ""), before: "" });
      }}>
        <Input name="search" aria-label="Search activity" maxLength={120}
          placeholder="Account, resource, title or rule" className="max-w-sm" />
        <select name="eventType" aria-label="Activity type" className="h-9 rounded-lg border bg-card px-3 text-sm">
          <option value="">All events</option>
          <option value="ACKNOWLEDGED">Acknowledged</option>
          <option value="RESOLVED">Resolved</option>
          <option value="REOPENED">Reopened</option>
        </select>
        <Button type="submit"><Search /> Search</Button>
      </form>
      <section aria-label="Finding history" className="rounded-2xl border bg-card px-5">
        <ol className="divide-y">
          {feed?.events.map(item => {
            const resolved = item.eventType === "RESOLVED";
            const Icon = resolved ? CheckCircle2 : item.eventType === "REOPENED" ? RotateCcw : Eye;
            return (
              <li key={item.id} className="flex gap-4 py-5 text-sm">
                <Icon className={resolved ? "text-emerald-500" : "text-primary"} size={20} />
                <div className="min-w-0 flex-1 space-y-1.5 [overflow-wrap:anywhere]">
                  <div className="flex flex-wrap justify-between gap-2 text-xs text-muted-foreground">
                    <span>{item.eventType} · {item.actorType} · {item.ruleId}</span>
                    <time dateTime={item.createdAt}>{new Date(item.createdAt).toLocaleString()}</time>
                  </div>
                  <p className="font-medium">{item.title}</p>
                  <p className="text-muted-foreground">{item.account} / {item.resource}</p>
                  {item.note && <p className="mt-3 border-l-2 pl-3">{item.note}</p>}
                </div>
              </li>
            );
          })}
        </ol>
        {loading && <p role="status" className="py-5">Loading activity…</p>}
        {error && <p role="alert" className="py-5">{error}</p>}
        {feed?.events.length === 0 && <p className="py-5">No matching events in this workspace.</p>}
        {feed?.nextCursor && <Button variant="outline" className="my-4" disabled={loading}
          onClick={() => load({ ...query, before: feed.nextCursor! })}>Load older events</Button>}
      </section>
    </AppShell>
  );
}
