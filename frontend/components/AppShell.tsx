"use client";
/**
 * components/AppShell.tsx - the session provider and the top bar around every page.
 *
 * Purpose : provide the session (who is signed in) to every page and show the top bar: the A6 mark, the
 *           navigation (Incidents, Knowledge, System) and the current user with a sign-out button.
 *           The layout ALWAYS renders the page ({children}): Next.js 16 validates every route segment for
 *           instant navigation and a layout that leaves its children out breaks that check. The sign-in gate
 *           therefore lives inside the pages (components/Protected.tsx), not here.
 *           The navigation reads the URL (usePathname) to mark the current page; Next.js treats the URL as
 *           request-time data, so that part sits in <Suspense> (nothing is shown until it is known).
 * Outcome : <header> top bar + <main>{page}</main>
 * Used by : app/layout.tsx.
 * Uses    : lib/session.tsx (SessionProvider, useSession), next/navigation (usePathname, useRouter).
 */
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Suspense } from "react";
import { SessionProvider, useSession } from "@/lib/session"; // who is signed in

const NAV = [
  { href: "/", label: "Incidents" }, // list and detection
  { href: "/knowledge", label: "Knowledge" }, // runbook search
  { href: "/system", label: "System" }, // service status
];

/** The small A6 mark: linked nodes ending in a square - the shape of the evidence chain. */
function Mark() {
  return (
    <svg className="brand-mark" viewBox="0 0 22 22" aria-hidden="true">
      <path d="M5 4v14" stroke="currentColor" strokeWidth="2" />
      <circle cx="5" cy="4" r="3" fill="var(--sheet)" stroke="currentColor" strokeWidth="2" />
      <circle cx="5" cy="11" r="3" fill="var(--sheet)" stroke="currentColor" strokeWidth="2" />
      <rect x="2" y="15" width="6" height="6" rx="1" fill="currentColor" />
      <path d="M10 11h10" stroke="var(--critical)" strokeWidth="2" />
    </svg>
  );
}

/** Navigation links and the signed-in user (only when someone is signed in). */
function Nav() {
  const { user, signOut } = useSession(); // current user
  const pathname = usePathname(); // current route (request-time data)
  const router = useRouter(); // navigation
  if (!user) return null; // sign-in page: brand only

  return (
    <>
      <nav className="nav" aria-label="Main">
        {NAV.map((n) => {
          const active = n.href === "/" ? pathname === "/" || pathname.startsWith("/incidents") : pathname.startsWith(n.href); // current section
          return (
            <Link key={n.href} href={n.href} className="nav-link" aria-current={active ? "page" : undefined}>
              {n.label}
            </Link>
          );
        })}
      </nav>
      <div className="whoami">
        <span>
          <span className="whoami-name">{user.id}</span> {user.is_admin ? "can approve" : "read-only"}
        </span>
        <button
          type="button"
          className="button-quiet"
          onClick={() => {
            signOut(); // forget the token
            router.replace("/login"); // back to the sign-in page
          }}
        >
          Sign out
        </button>
      </div>
    </>
  );
}

export default function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <SessionProvider>
      <header className="topbar">
        <div className="topbar-inner">
          <Link className="brand" href="/">
            <Mark />
            A6 identity response
          </Link>
          <Suspense fallback={null}>
            <Nav />
          </Suspense>
        </div>
      </header>
      <main>{children}</main>
    </SessionProvider>
  );
}
