"use client";
/**
 * components/IncidentList.tsx - the incident list and the "Run detection" control.
 *
 * Purpose : the first thing an on-call engineer needs: which identities are under attack, how badly, and
 *           which incidents are waiting for their decision. Rows are ordered newest first and carry a risk
 *           colour rule on the left. While any response graph is still running ("Agents working"), the list
 *           refreshes every 2 seconds; it stops polling once every incident is contained or waiting.
 *           Admins see the detection control; read-only users see a note instead (the backend enforces it too).
 * Outcome : the list, an empty state that says what to do, and errors with the request id.
 * Used by : app/page.tsx.
 * Uses    : lib/useApi.ts (GET /a6/incidents with polling), lib/api.ts (POST /a6/detect), lib/session.tsx,
 *           lib/format.ts, components/RiskTag.tsx.
 */
import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api"; // backend calls
import { arrows, statusText, when } from "@/lib/format"; // text helpers
import { useSession } from "@/lib/session"; // is_admin
import type { DetectResult, IncidentList as List } from "@/lib/types"; // shapes
import { errorText, useApi } from "@/lib/useApi"; // data loading
import RiskTag from "./RiskTag"; // risk label

const POLL_MS = 2000; // refresh interval while agents are working

/** Admin-only control that starts a detection run. */
function DetectControl({ onDone }: { onDone: (r: DetectResult) => void }) {
  const [days, setDays] = useState(14); // telemetry window
  const [attacks, setAttacks] = useState("true"); // which synthetic attacks to include
  const [busy, setBusy] = useState(false); // request in flight
  const [error, setError] = useState<string | null>(null); // last error

  async function run(e: React.FormEvent) {
    e.preventDefault(); // stay on the page
    setBusy(true); // disable the button
    setError(null); // clear old error
    try {
      const value = attacks === "true" ? true : attacks === "false" ? false : attacks; // select value -> API value
      onDone(await api<DetectResult>("/a6/detect", { method: "POST", body: { days, attacks: value } })); // run it
    } catch (err) {
      setError(errorText(err)); // show why
    } finally {
      setBusy(false); // enable again
    }
  }

  return (
    <form className="detect" onSubmit={run}>
      <label className="field">
        Days of logs
        <input className="input" type="number" min={1} max={90} value={days} onChange={(e) => setDays(Number(e.target.value))} />
      </label>
      <label className="field">
        Test data
        <select className="select" value={attacks} onChange={(e) => setAttacks(e.target.value)}>
          <option value="true">Standard attack chains</option>
          <option value="evasive">Evasive variants</option>
          <option value="both">Standard and evasive</option>
          <option value="false">No attacks (false-positive check)</option>
        </select>
      </label>
      <button className="button" type="submit" disabled={busy}>
        {busy ? "Scanning…" : "Run detection"}
      </button>
      {error && <p className="notice notice-error">{error}</p>}
    </form>
  );
}

export default function IncidentList() {
  const { user } = useSession(); // signed-in user
  const [last, setLast] = useState<DetectResult | null>(null); // last detection run (this session)
  // the list; refreshed every POLL_MS while response graphs are still running
  const { data, error, reload } = useApi<List>("/a6/incidents", { pollMs: POLL_MS, pollWhile: (d) => d.responding > 0 });
  const working = (data?.responding ?? 0) > 0; // any response graph still running?

  const rows = data?.incidents ?? []; // rows to show
  const waiting = rows.filter((r) => r.status === "awaiting_approval").length; // need a decision

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Incidents</h1>
          <p className="page-lede">
            {rows.length === 0
              ? "Correlated identity attacks from Entra ID and Okta sign-in and audit logs."
              : `${rows.length} incident${rows.length === 1 ? "" : "s"}` +
                (waiting ? `, ${waiting} waiting for an admin decision` : "") +
                (working ? ". Agents are still working on some of them." : ".")}
          </p>
        </div>
        {user?.is_admin ? (
          <DetectControl
            onDone={(r) => {
              setLast(r); // remember the run summary
              reload(); // show the new rows (polling starts because they are "responding")
            }}
          />
        ) : (
          <p className="muted">Only admins can run detection.</p>
        )}
      </div>

      {last && (
        <p className="batch-line">
          Last run scanned {last.stats.events.toLocaleString()} events from {last.stats.sources.join(", ")} in{" "}
          {Math.round(last.detection_ms)} ms and found {last.incidents.length} incident{last.incidents.length === 1 ? "" : "s"}.
        </p>
      )}
      {error && <p className="notice notice-error">{errorText(error)}</p>}

      {data && rows.length === 0 && (
        <div className="empty">
          <p>
            <strong>No incidents yet.</strong>{" "}
            {user?.is_admin
              ? "Run detection to scan the synthetic tenant's sign-in and audit logs."
              : "An admin has to run detection first."}
          </p>
        </div>
      )}

      {rows.length > 0 && (
        <ol className="rows">
          {rows.map((r) => (
            <li key={r.incident_id}>
              <Link className="row" href={`/incidents/${r.incident_id}`}>
                <span className={`row-rule-${r.risk}`} aria-hidden="true" />
                <span className="row-main">
                  <span className="row-title">{arrows(r.hypothesis)}</span>
                  <span className="row-meta">
                    <RiskTag risk={r.risk} />
                    <span>{r.identity}</span>
                    <span className="id">{r.incident_id}</span>
                    <span>{r.mitre.join(", ")}</span>
                  </span>
                </span>
                <span className="row-when">
                  <span className="muted">First seen</span>
                  <span>{when(r.first_seen)}</span>
                </span>
                <span className="row-status">
                  <span className={`status status-${r.status}`}>
                    {r.status === "responding" && <span className="pulse" aria-hidden="true" />}
                    {statusText(r.status, r.pending_approvals)}
                  </span>
                  {r.error && <span className="muted">{r.error}</span>}
                </span>
              </Link>
            </li>
          ))}
        </ol>
      )}
    </>
  );
}
