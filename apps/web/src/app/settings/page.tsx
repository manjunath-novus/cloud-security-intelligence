"use client";

import { useEffect, useState } from "react";
import { Monitor, RefreshCw } from "lucide-react";
import { AppShell } from "@/components/layout/app-shell";
import { Button } from "@/components/ui/button";
import { WorkspaceMembers } from "@/components/workspace/members";
import { WorkspaceInvitations } from "@/components/workspace/invitations";
import { apiRequest } from "@/lib/api";

type Session = {
  id: string; current: boolean; userAgent: string; createdAt: string; expiresAt: string;
};

export default function SettingsPage() {
  const [sessions, setSessions] = useState<Session[]>();
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const [invitationVersion, setInvitationVersion] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    apiRequest<{ sessions: Session[] }>("/auth/sessions", { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) setSessions(data.sessions); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [version]);

  function refresh() {
    setError("");
    setSessions(undefined);
    setVersion(v => v + 1);
  }

  async function revoke(id?: string) {
    if (!window.confirm(id ? "Sign out this session?" : "Sign out all other sessions across all workspaces?")) return;
    setBusy(true);
    setMessage("");
    setError("");
    try {
      const result = await apiRequest<{ revoked: number }>(
        id ? "/auth/sessions/" + encodeURIComponent(id) : "/auth/sessions/revoke-others",
        { method: id ? "DELETE" : "POST" }
      );
      setMessage(result.revoked === 1 ? "Signed out one session." : "Signed out " + result.revoked + " sessions.");
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign out. Refresh and try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell title="Settings" description="Workspace administration and personal account security">
      <WorkspaceInvitations refreshKey={invitationVersion} />
      <WorkspaceMembers onChanged={() => setInvitationVersion(v => v + 1)} />
      <section className="max-w-4xl rounded-2xl border bg-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-semibold">Active sessions</h2>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" disabled={busy || (!sessions && !error)}
              onClick={() => { setMessage(""); refresh(); }}><RefreshCw />Refresh</Button>
            <Button variant="destructive" disabled={busy || !sessions?.some(s => !s.current)}
              onClick={() => revoke()}>Sign out other sessions</Button>
          </div>
        </div>
        <p className="my-4 text-sm text-muted-foreground">
          These sessions cover all your workspaces. Browser details are reported by each device.
        </p>
        {error && <p role="alert">{error}</p>}
        {message && <p role="status">{message}</p>}
        {!sessions && !error && <p role="status">Loading sessions…</p>}
        <ul className="divide-y">
          {sessions?.map(item => (
            <li key={item.id} className="flex flex-wrap items-start gap-3 py-5">
              <Monitor className="text-primary" size={19} />
              <div className="min-w-40 flex-1 space-y-2 text-sm">
                <p className="font-medium">{item.current ? "This session" : "Other session"}</p>
                <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{item.userAgent || "Unknown browser"}</p>
                <p className="text-xs">Signed in {new Date(item.createdAt).toLocaleString()} · Expires {new Date(item.expiresAt).toLocaleString()}</p>
              </div>
              {!item.current && <Button variant="outline" disabled={busy}
                onClick={() => revoke(item.id)}>Sign out session</Button>}
            </li>
          ))}
        </ul>
      </section>
    </AppShell>
  );
}
