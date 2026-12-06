"use client";
/**
 * components/Protected.tsx - the sign-in gate for a page.
 *
 * Purpose : pages with incident data need a signed-in user. While the session is being checked this shows a
 *           short line; with no valid token it sends the visitor to /login. The backend enforces the same rule
 *           on every call - this only avoids showing empty pages and error messages to signed-out visitors.
 * Outcome : <div class="page">{children}</div> once signed in.
 * Used by : app/page.tsx, app/incidents/[id]/page.tsx, app/knowledge/page.tsx, app/system/page.tsx.
 * Uses    : lib/session.tsx (useSession), next/navigation (useRouter).
 */
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { useSession } from "@/lib/session"; // who is signed in

export default function Protected({ children }: { children: React.ReactNode }) {
  const { user, loading } = useSession(); // session state
  const router = useRouter(); // navigation

  useEffect(() => {
    if (!loading && !user) router.replace("/login"); // signed out: go and sign in
  }, [loading, user, router]);

  return <div className="page">{user ? children : <p className="muted">Checking your sign-in…</p>}</div>;
}
