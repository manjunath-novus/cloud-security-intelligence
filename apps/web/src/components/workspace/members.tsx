"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { useWorkspaceRole, useWorkspaceSession } from "@/components/providers/session";
import { apiRequest } from "@/lib/api";

type Member = {
  id: string; userId: string; email: string; role: string; userStatus: string; createdAt: string;
};
type MemberPage = { members: Member[]; total: number; page: number; limit: number };
const names: Record<string, string> = {
  OWNER: "Owner", ADMIN: "Administrator", SECURITY_ANALYST: "Security analyst", VIEWER: "Viewer",
};

function MemberRow({ member, self, actor, busy, change, remove }: {
  member: Member; self: boolean; actor: string; busy: boolean;
  change: (member: Member, role: string) => void; remove: (member: Member) => void;
}) {
  const [role, setRole] = useState(member.role);
  const editable = actor === "OWNER" || (actor === "ADMIN" && ["SECURITY_ANALYST", "VIEWER"].includes(member.role));
  const options = actor === "OWNER" ? ["OWNER", "ADMIN", "SECURITY_ANALYST", "VIEWER"] : ["SECURITY_ANALYST", "VIEWER"];
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (role !== member.role) change(member, role);
  }
  return (
    <li className="flex flex-wrap items-center gap-3 py-4 text-sm">
      <div className="min-w-40 flex-1 break-all">
        <p className="font-medium">{member.email}{self && " (you)"}</p>
        <p className="text-muted-foreground">{names[member.role] ?? member.role} · {member.userStatus.toLowerCase()}</p>
      </div>
      {editable && <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
        <select aria-label={"Role for " + member.email} className="h-9 rounded-md border bg-background px-2"
          disabled={busy} value={role} onChange={e => setRole(e.target.value)}>
          {options.map(option => <option key={option} value={option}
            disabled={option === "OWNER" && member.userStatus !== "ACTIVE" && member.role !== "OWNER"}>{names[option]}</option>)}
        </select>
        <Button type="submit" variant="outline" disabled={busy || role === member.role}>Save role</Button>
        <Button type="button" variant="destructive" disabled={busy} onClick={() => remove(member)}>Remove</Button>
      </form>}
    </li>
  );
}

export function WorkspaceMembers({ onChanged }: { onChanged: () => void }) {
  const role = useWorkspaceRole();
  const session = useWorkspaceSession();
  const [data, setData] = useState<MemberPage>();
  const [page, setPage] = useState(1);
  const [version, setVersion] = useState(0);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const allowed = role === "OWNER" || role === "ADMIN";

  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    apiRequest<MemberPage>("/workspace/members", { params: { page, limit: 25 }, signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) setData(result); })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [allowed, page, version]);

  if (!allowed) return null;

  async function mutate(member: Member, newRole?: string) {
    const self = member.userId === session?.user.id;
    const question = newRole
      ? `Change ${self ? "your" : member.email + "'s"} role to ${names[newRole]}?`
      : `Remove ${self ? "yourself" : member.email} from this workspace? Other workspaces are unaffected.`;
    if (!window.confirm(question)) return;
    setBusy(true); setError(""); setMessage("");
    try {
      await apiRequest("/workspace/members/" + encodeURIComponent(member.id), {
        method: newRole ? "PATCH" : "DELETE",
        ...(newRole ? { body: JSON.stringify({ role: newRole }) } : {}),
      });
      if (self) {
        window.location.reload();
        return;
      }
      setMessage(newRole ? "Member role updated." : "Member removed.");
      onChanged();
      if (!newRole && data?.members.length === 1 && page > 1) setPage(p => p - 1);
      setData(undefined);
      setVersion(v => v + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update member.");
    } finally { setBusy(false); }
  }

  return (
    <section className="mb-5 max-w-4xl rounded-2xl border bg-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Workspace members</h2>
        <Button variant="outline" disabled={busy} onClick={() => { setError(""); setMessage(""); setData(undefined); setVersion(v => v + 1); }}>Refresh</Button>
      </div>
      <p className="text-muted-foreground text-sm">Manage access to this workspace. At least one active owner must remain.</p>
      {error && <p role="alert" className="text-destructive text-sm">{error}</p>}
      {message && <p role="status" className="text-sm">{message}</p>}
      {!data && !error && <p role="status" className="text-sm">Loading members…</p>}
      <ul className="divide-y">
        {data?.members.map(member => <MemberRow key={member.id + ":" + member.role}
          member={member} self={member.userId === session?.user.id} actor={role} busy={busy}
          change={(item, nextRole) => mutate(item, nextRole)} remove={item => mutate(item)} />)}
      </ul>
      {data && data.total > data.limit && <div className="flex items-center gap-2 text-sm">
        <Button variant="outline" disabled={busy || page === 1} onClick={() => { setData(undefined); setPage(p => p - 1); }}>Previous</Button>
        <span>Page {page} · {data.total} members</span>
        <Button variant="outline" disabled={busy || page * data.limit >= data.total} onClick={() => { setData(undefined); setPage(p => p + 1); }}>Next</Button>
      </div>}
    </section>
  );
}
