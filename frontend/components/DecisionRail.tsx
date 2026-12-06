"use client";
/**
 * components/DecisionRail.tsx - the containment plan and the approval controls, beside the evidence.
 *
 * Purpose : low- and medium-risk steps ran automatically (dry run by default: ITDR_DRY_RUN=true). High-risk
 *           steps - disabling an account, removing a role, revoking an app's consent - wait for an admin.
 *           Each waiting step has an Approve / Reject choice; nothing is preselected, and a step left without
 *           a choice is rejected (the backend applies the same "silence = reject" rule). Sending the decision
 *           resumes the paused agent graph; the approver recorded is the signed-in admin (from the token).
 *           Read-only users see the plan and a note that an admin has to decide.
 * Outcome : the rail; calls onDecided() after a successful decision so the page reloads the incident.
 * Used by : components/IncidentView.tsx.
 * Uses    : lib/api.ts (POST /a6/incidents/{id}/decision), lib/session.tsx, lib/format.ts, components/RiskTag.tsx.
 */
import { useState } from "react";
import { api, ApiError } from "@/lib/api"; // backend calls
import { actionName } from "@/lib/format"; // "revoke_sessions" -> "Revoke sessions"
import { useSession } from "@/lib/session"; // is_admin
import type { Action, DecisionResult, IncidentStatus } from "@/lib/types"; // shapes
import RiskTag from "./RiskTag"; // risk label

type Verdict = "approve" | "reject"; // the two choices

/** What happened to an action, in words. */
function outcome(a: Action): { text: string; ok: boolean } {
  const who = a.approver === "policy:auto" ? "automatically" : `after approval by ${a.approver}`; // how it was allowed
  if (a.status === "dry_run") return { text: `Done ${who} (dry run, nothing changed in the tenant)`, ok: true };
  if (a.status === "executed") return { text: `Done ${who}`, ok: true };
  if (a.status === "rejected") return { text: `Rejected by ${a.approver ?? "an admin"}`, ok: false };
  if (a.status === "failed") return { text: "Failed - see logs/agent.log", ok: false };
  return { text: a.status, ok: true }; // planned / approved (transient)
}

export default function DecisionRail(props: {
  incidentId: string; // incident to decide on
  status: IncidentStatus; // response progress
  actions: Action[]; // full plan (all statuses)
  pending: Action[]; // actions waiting for a human
  onDecided: () => void; // reload after a decision
}) {
  const { user } = useSession(); // signed-in user
  const [choice, setChoice] = useState<Record<string, Verdict>>({}); // action_id -> verdict
  const [busy, setBusy] = useState(false); // request in flight
  const [error, setError] = useState<string | null>(null); // last error
  const [sent, setSent] = useState<string | null>(null); // confirmation

  const waiting = new Set(props.pending.map((a) => a.action_id)); // ids waiting for a decision
  const done = props.actions.filter((a) => !waiting.has(a.action_id)); // everything else
  const undecided = props.pending.filter((a) => !choice[a.action_id]).length; // not yet chosen

  async function send() {
    setBusy(true); // disable controls
    setError(null); // clear old error
    try {
      const res = await api<DecisionResult>(`/a6/incidents/${props.incidentId}/decision`, {
        method: "POST", // resume the paused graph
        body: { decisions: choice }, // only what the admin chose; the rest is rejected
      });
      const approved = res.actions.filter((a) => waiting.has(a.action_id) && a.status !== "rejected").length; // ran
      setSent(`Decision sent. ${approved} approved, ${props.pending.length - approved} rejected.`); // confirmation
      setChoice({}); // reset
      props.onDecided(); // reload the incident
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 409
          ? "Someone already decided on this incident. The page now shows their decision."
          : e instanceof ApiError
            ? `${e.message} (request ${e.requestId})`
            : String(e),
      );
      if (e instanceof ApiError && e.status === 409) props.onDecided(); // show the other decision
    } finally {
      setBusy(false); // enable again
    }
  }

  return (
    <aside className="rail" aria-label="Containment">
      <div className="rail-head">
        <h2 className="rail-title">Containment</h2>
        <p className="muted">
          {props.status === "responding"
            ? "The agents are still planning."
            : props.pending.length
              ? `${props.pending.length} high-risk step${props.pending.length === 1 ? "" : "s"} need${props.pending.length === 1 ? "s" : ""} an admin.`
              : "Nothing is waiting for a decision."}
        </p>
      </div>

      {props.pending.length > 0 && (
        <div className="rail-section">
          <p className="rail-label">Waiting for approval</p>
          <ul className="act">
            {props.pending.map((a) => (
              <li key={a.action_id} className="act-item">
                <p className="act-name">
                  {actionName(a.action)} <RiskTag risk={a.risk} />
                </p>
                <p className="act-target">{a.target}</p>
                <p className="act-reason">{a.reason}</p>
                {user?.is_admin && (
                  <div className="verdict" role="group" aria-label={`Decision for ${actionName(a.action)}`}>
                    {(["approve", "reject"] as const).map((v) => (
                      <button
                        key={v}
                        type="button"
                        className={`verdict-option verdict-${v}`}
                        aria-pressed={choice[a.action_id] === v}
                        disabled={busy}
                        onClick={() => setChoice((c) => ({ ...c, [a.action_id]: v }))}
                      >
                        {v === "approve" ? "Approve" : "Reject"}
                      </button>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      {props.pending.length > 0 && (
        <div className="rail-foot">
          {user?.is_admin ? (
            <>
              <button type="button" className="button" disabled={busy} onClick={send}>
                {busy ? "Sending…" : "Send decision"}
              </button>
              <p className="muted">
                {undecided
                  ? `${undecided} step${undecided === 1 ? "" : "s"} without a choice will be rejected.`
                  : "Approved steps run as soon as you send."}{" "}
                Recorded as {user.id}.
              </p>
            </>
          ) : (
            <p className="muted">You have read-only access. An admin has to approve or reject these steps.</p>
          )}
        </div>
      )}

      {sent && <p className="notice notice-ok">{sent}</p>}
      {error && <p className="notice notice-error">{error}</p>}

      {done.length > 0 && (
        <div className="rail-section">
          <p className="rail-label">Steps taken</p>
          <ul className="act">
            {done.map((a) => {
              const o = outcome(a); // what happened
              return (
                <li key={a.action_id} className="act-item">
                  <p className="act-name">{actionName(a.action)}</p>
                  <p className="act-target">{a.target}</p>
                  <p className={o.ok ? "act-done" : "act-rejected"}>{o.text}</p>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </aside>
  );
}
