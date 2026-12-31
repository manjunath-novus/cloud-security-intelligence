"use client";

import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { LogOut, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  ApiError, acceptWorkspaceInvitation, bootstrapInitialOwner, clearActiveOrganizationId, getActiveOrganizationId,
  getCurrentUser, loginUser, logoutUser, setActiveOrganizationId,
} from "@/lib/api";

type Session = Awaited<ReturnType<typeof getCurrentUser>>;
const Workspace = createContext<Session | null>(null);

export function useWorkspaceSession() {
  return useContext(Workspace);
}

export function useWorkspaceRole() {
  const session = useWorkspaceSession();
  return session?.organizations.find(org => org.id === getActiveOrganizationId())?.role;
}

export function useCanManageAccounts() {
  const role = useWorkspaceRole();
  return role === "OWNER" || role === "ADMIN";
}

function message(err: unknown) {
  return err instanceof ApiError ? err.message : "Cannot reach the API. Check the server and try again.";
}

function SignIn({ onSuccess }: { onSuccess: () => void }) {
  const [mode, setMode] = useState<"login" | "setup" | "invite">("login");
  const setup = mode === "setup";
  const invite = mode === "invite";
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const field = (name: string) => String(data.get(name) ?? "");
    const credentials = { email: field("email").trim(), password: field("password") };
    setBusy(true);
    setError("");
    try {
      if (setup) {
        await bootstrapInitialOwner({
          ...credentials, organizationName: field("organization").trim(), setupKey: field("key"),
        });
      } else if (invite) {
        await acceptWorkspaceInvitation({ ...credentials, token: field("token").trim() });
      } else {
        await loginUser(credentials);
      }
      onSuccess();
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  }

  return (
    <main className="grid min-h-dvh place-items-center bg-background px-5 py-10">
      <section className="w-full max-w-md rounded-2xl border bg-card p-7 shadow-xl sm:p-9">
        <div className="flex items-center gap-2 text-sm font-semibold text-primary">
          <ShieldCheck size={23} /> Cloud Security Intelligence
        </div>
        <h1 className="mt-7 text-2xl font-semibold tracking-tight">
          {setup ? "Set up the first workspace" : invite ? "Accept a workspace invitation" : "Sign in to your workspace"}
        </h1>
        <p className="mt-2 text-sm text-muted-foreground">
          {setup ? "Use the setup key from your API configuration. This step runs once per installation."
            : invite ? "Enter the private invitation token and invited email. Existing users use their current password; new users choose at least 12 characters."
            : "Manage cloud inventory, review findings and track remediation."}
        </p>
        <form onSubmit={submit} className="mt-6 space-y-4 text-sm" key={mode}>
          {setup && <>
            <label className="grid gap-2">Organization
              <Input name="organization" minLength={2} maxLength={100} required autoComplete="organization" />
            </label>
            <label className="grid gap-2">Setup key
              <Input type="password" name="key" required minLength={32} autoComplete="off" />
            </label>
          </>}
          {invite && <label className="grid gap-2">Invitation token
            <Input name="token" type="password" required minLength={64} maxLength={64} autoComplete="off" />
          </label>}
          <label className="grid gap-2">Email
            <Input name="email" type="email" required autoComplete="username" />
          </label>
          <label className="grid gap-2">Password {setup && "(12 or more characters)"}
            <Input name="password" type="password" required minLength={setup ? 12 : 1}
              maxLength={72} autoComplete={setup ? "new-password" : "current-password"} />
          </label>
          {error && <p role="alert" className="text-destructive">{error}</p>}
          <Button type="submit" disabled={busy} className="mt-2 h-10 w-full">
            {busy ? "Please wait…" : setup ? "Create workspace" : invite ? "Join workspace" : "Sign in"}
          </Button>
        </form>
        <button type="button" className="mt-5 w-full text-sm text-primary hover:underline"
          disabled={busy} onClick={() => { setMode(mode === "login" ? "setup" : "login"); setError(""); }}>
          {mode === "login" ? "First time here? Set up the initial owner" : "Back to sign in"}
        </button>
        {mode === "login" && <button type="button" className="mt-3 w-full text-sm text-primary hover:underline"
          disabled={busy} onClick={() => { setMode("invite"); setError(""); }}>
          Have an invitation? Join a workspace
        </button>}
      </section>
    </main>
  );
}

async function signOut() {
  try {
    await logoutUser();
    window.location.replace("/");
  } catch (err) {
    window.alert(message(err));
  }
}

export function WorkspaceControls() {
  const session = useContext(Workspace);
  if (!session) return null;
  return <>
    <select className="h-9 max-w-24 rounded-lg border bg-card px-2 text-xs sm:max-w-52"
      aria-label="Active organization" title={session.user.email}
      value={getActiveOrganizationId() ?? ""}
      onChange={(event) => {
        setActiveOrganizationId(event.target.value);
        window.location.reload();
      }}>
      {session.organizations.map(org => (
        <option value={org.id} key={org.id}>{org.name} · {org.role}</option>
      ))}
    </select>
    <Button variant="outline" size="icon" onClick={signOut} aria-label="Sign out" title="Sign out">
      <LogOut size={17} />
    </Button>
  </>;
}

export function SessionGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>();
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);

  function retry() {
    setError("");
    setSession(undefined);
    setRevision(value => value + 1);
  }

  useEffect(() => {
    let active = true;
    function expire() {
      clearActiveOrganizationId();
      setSession(null);
    }
    window.addEventListener("csi:expired", expire);
    getCurrentUser().then(result => {
      if (!active) return;
      const stored = getActiveOrganizationId();
      const org = result.organizations.find(item => item.id === stored) ?? result.organizations[0];
      if (org) setActiveOrganizationId(org.id);
      else clearActiveOrganizationId();
      setSession(result);
    }).catch(err => {
      if (!active) return;
      if (err instanceof ApiError && err.status === 401) expire();
      else setError(message(err));
    });
    return () => {
      active = false;
      window.removeEventListener("csi:expired", expire);
    };
  }, [revision]);

  if (session === null) return <SignIn onSuccess={retry} />;
  if (!session || !session.organizations.length) {
    return <main className="m-auto grid justify-items-center gap-4 p-8 text-center">
      <p role="status">{error || (session ? "No active organization is available." : "Checking session…")}</p>
      {(error || session) && <Button onClick={retry}>Try again</Button>}
      {session && <Button variant="outline" onClick={signOut}>Sign out</Button>}
    </main>;
  }
  return <Workspace.Provider value={session}>{children}</Workspace.Provider>;
}
