"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useWorkspaceRole } from "@/components/providers/session";
import { apiRequest } from "@/lib/api";

type Invitation = {
  id: string; email: string; role: string; status: string; createdAt: string; expiresAt: string;
};
type InvitationPage = { invitations: Invitation[]; total: number; page: number; limit: number };
const roleNames: Record<string, string> = {
  ADMIN: "Administrator", SECURITY_ANALYST: "Security analyst", VIEWER: "Viewer",
};

export function WorkspaceInvitations({ refreshKey = 0 }: { refreshKey?: number }) {
  const role = useWorkspaceRole();
  const [data, setData] = useState<InvitationPage>();
  const [page, setPage] = useState(1);
  const [version, setVersion] = useState(0);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const allowed = role === "OWNER" || role === "ADMIN";

  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    apiRequest<InvitationPage>("/workspace/invitations", { params: { page, limit: 25 }, signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setData(result); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [allowed, page, version, refreshKey]);

  if (!allowed) return null;

  function reload() {
    setVersion(v => v + 1);
    setData(undefined);
  }

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    setBusy(true);
    setError("");
    setMessage("");
    setToken("");
    try {
      const result = await apiRequest<{ invitation: Invitation; token: string }>("/workspace/invitations", {
        method: "POST", body: JSON.stringify({
          email: String(fields.get("email")).trim(),
          role: String(fields.get("role")), expiresInHours: Number(fields.get("hours")),
        }),
      });
      setToken(result.token);
      setMessage("Invitation created.");
      form.reset();
      setPage(1);
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not issue invitation.");
    } finally { setBusy(false); }
  }

  async function revoke(id: string) {
    if (!window.confirm("Revoke this unused invitation?")) return;
    setBusy(true); setError(""); setMessage("");
    try {
      await apiRequest("/workspace/invitations/" + encodeURIComponent(id), { method: "DELETE" });
      setToken("");
      setMessage("Invitation revoked.");
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not revoke invitation.");
    } finally { setBusy(false); }
  }

  return (
    <section className="mb-5 max-w-4xl rounded-2xl border bg-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Workspace invitations</h2>
        <Button variant="outline" disabled={busy} onClick={() => { setError(""); setMessage(""); reload(); }}>Refresh invitations</Button>
      </div>
      <form onSubmit={create} className="flex flex-wrap items-end gap-3 text-sm">
        <label className="grid min-w-40 flex-1 gap-2">Invited email
          <Input name="email" type="email" required autoComplete="off" />
        </label>
        <label className="grid gap-2">Role
          <select name="role" aria-label="Invitation role" className="h-9 rounded-md border bg-background px-2">
            <option value="VIEWER">Viewer</option>
            <option value="SECURITY_ANALYST">Security analyst</option>
            {role === "OWNER" && <option value="ADMIN">Administrator</option>}
          </select>
        </label>
        <label className="grid gap-2">Expires in
          <select name="hours" aria-label="Invitation expiry" defaultValue="48" className="h-9 rounded-md border bg-background px-2">
            <option value="24">24 hours</option><option value="48">48 hours</option><option value="168">7 days</option>
          </select>
        </label>
        <Button type="submit" disabled={busy}>Create invitation</Button>
      </form>
      {error && <p role="alert" className="text-destructive text-sm">{error}</p>}
      {message && <p role="status" className="text-sm">{message}</p>}
      {token && <div className="rounded-lg border border-primary/40 bg-background p-3 space-y-2 text-sm">
        <p className="font-medium">Private invitation token — shown once</p>
        <p className="text-muted-foreground">Share securely with the intended recipient. They can choose Join a workspace on the sign-in screen. Do not share publicly.</p>
        <Input aria-label="Invitation token" value={token} readOnly onFocus={event => event.target.select()} autoComplete="off" />
        <Button variant="outline" onClick={() => setToken("")}>Hide token</Button>
      </div>}
      {!data && !error && <p role="status" className="text-sm">Loading invitations…</p>}
      {data?.total === 0 && <p className="text-muted-foreground text-sm">No invitations issued yet.</p>}
      <ul className="divide-y">
        {data?.invitations.map(invite => <li key={invite.id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
          <div className="min-w-40 flex-1 break-all">
            <p className="font-medium">{invite.email}</p>
            <p className="text-muted-foreground">{roleNames[invite.role] ?? invite.role} · {invite.status} · Expires {new Date(invite.expiresAt).toLocaleString()}</p>
          </div>
          {invite.status === "PENDING" && (role === "OWNER" || invite.role !== "ADMIN") &&
            <Button variant="outline" disabled={busy} onClick={() => revoke(invite.id)}>Revoke</Button>}
        </li>)}
      </ul>
      {data && data.total > data.limit && <div className="flex items-center gap-2 text-sm">
        <Button variant="outline" disabled={busy || page === 1} onClick={() => { setData(undefined); setPage(p => p - 1); }}>Previous</Button>
        <span>Page {page}</span>
        <Button variant="outline" disabled={busy || page * data.limit >= data.total} onClick={() => { setData(undefined); setPage(p => p + 1); }}>Next</Button>
      </div>}
    </section>
  );
}
