"use client";
/**
 * app/login/page.tsx - sign in as one of the local test users.
 *
 * Purpose : with AUTH_MODE=dev (local development) the backend mints tokens for the users in
 *           backend/data/users.json. This page lists them (GET /auth/dev-users) and signs in with one click.
 *           Admins (frank, hemant) can run detection and approve containment; erin is read-only - so the
 *           role rules can be tried from the browser.
 * Outcome : a list of test users; choosing one stores a token and opens the incident list.
 * Used by : Next.js route /login (components/AppShell.tsx redirects here when signed out).
 * Uses    : lib/api.ts, lib/session.tsx, lib/types.ts.
 */
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api"; // backend calls
import { useSession } from "@/lib/session"; // signIn
import type { DevUser } from "@/lib/types"; // user shape

export default function LoginPage() {
  const { user, signIn } = useSession(); // session
  const router = useRouter(); // navigation
  const [users, setUsers] = useState<DevUser[] | null>(null); // test users
  const [error, setError] = useState<string | null>(null); // problem to show
  const [busy, setBusy] = useState<string | null>(null); // user being signed in

  useEffect(() => {
    if (user) router.replace("/"); // already signed in
  }, [user, router]);

  useEffect(() => {
    api<{ users: DevUser[] }>("/auth/dev-users", { auth: false }) // list (local dev only)
      .then((r) => setUsers(r.users))
      .catch((e: unknown) =>
        setError(
          e instanceof ApiError && e.status === 403
            ? "Test users are turned off. Set ENV=local and AUTH_MODE=dev in .env, or sign in with Microsoft Entra ID."
            : e instanceof ApiError
              ? `${e.message} (request ${e.requestId})`
              : String(e),
        ),
      );
  }, []);

  async function choose(id: string) {
    setBusy(id); // show progress on that row
    setError(null); // clear old errors
    try {
      await signIn(id); // token + /auth/me
      router.replace("/"); // incident list
    } catch (e) {
      setError(e instanceof ApiError ? `${e.message} (request ${e.requestId})` : String(e)); // show why
      setBusy(null); // allow another try
    }
  }

  return (
    <div className="signin">
      <h1 className="page-title">Sign in</h1>
      <p className="page-lede">
        Choose a test user. Admins can run detection and approve containment; read-only users can look at incidents.
      </p>
      {error && <p className="notice notice-error">{error}</p>}
      {users && (
        <ul className="people">
          {users.map((u) => {
            const admin = u.roles.includes("Admin"); // may approve
            return (
              <li key={u.id}>
                <button type="button" className="person" onClick={() => choose(u.id)} disabled={busy !== null}>
                  <span>
                    <span className="person-name">{u.id}</span>
                    <br />
                    <span className="muted">{u.title}</span>
                  </span>
                  <span className={admin ? "person-role" : "person-role person-role-read"}>
                    {busy === u.id ? "Signing in…" : admin ? "Can approve" : "Read-only"}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {!users && !error && <p className="muted">Loading test users…</p>}
      <p className="muted">Test users come from backend/data/users.json and only work on a local setup.</p>
    </div>
  );
}
