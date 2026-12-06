"use client";
/**
 * components/IncidentView.tsx - one incident: what happened, the evidence, and the decision.
 *
 * Purpose : everything an approver needs on one screen, in the order they read it:
 *             header      risk, hypothesis, identity, confidence, MITRE techniques, time span
 *             left column the agent's narrative (with runbook citations), the evidence chain, attack paths
 *                         to valuable roles/resources, other accounts sharing the attacker's indicators,
 *                         similar past incidents, and the runbook chunks the playbook agent retrieved
 *             right rail  containment: automatic steps taken and high-risk steps waiting for approval
 *           While the response graph is still running the page refreshes every 2 seconds.
 * Outcome : the incident page, or a clear message for unknown incidents and errors.
 * Used by : app/incidents/[id]/page.tsx.
 * Uses    : lib/useApi.ts (GET /a6/incidents/{id} with polling), lib/format.ts, components/EvidenceChain.tsx,
 *           components/Narrative.tsx, components/DecisionRail.tsx, components/RiskTag.tsx.
 */
import Link from "next/link";
import { ApiError } from "@/lib/api"; // error type
import { arrows, percent, statusText, when } from "@/lib/format"; // text helpers
import type { IncidentDetail } from "@/lib/types"; // shape
import { errorText, useApi } from "@/lib/useApi"; // data loading
import DecisionRail from "./DecisionRail"; // containment + approvals
import EvidenceChain from "./EvidenceChain"; // signals timeline
import Narrative from "./Narrative"; // LLM summary
import RiskTag from "./RiskTag"; // risk label

const POLL_MS = 2000; // refresh interval while the agents work

/** "role:Global Administrator" -> "Global Administrator (role)"; plain identities stay as they are. */
function hop(node: string): string {
  const m = node.match(/^(role|res|app|group):(.+)$/); // typed graph node
  if (!m) return node; // user or service principal
  const kind = { role: "role", res: "resource", app: "app", group: "group" }[m[1]]; // readable kind
  return `${m[2]} (${kind})`; // name first
}

export default function IncidentView({ id }: { id: string }) {
  // the incident; refreshed every POLL_MS while the agents are still working on it
  const { data: d, error, reload } = useApi<IncidentDetail>(`/a6/incidents/${encodeURIComponent(id)}`, {
    pollMs: POLL_MS,
    pollWhile: (x) => x.status === "responding" || x.status === "detected",
  });

  if (error instanceof ApiError && error.status === 404)
    return (
      <div className="empty">
        <p>
          <strong>This incident is not known to the agent service.</strong> Incidents are kept in memory, so they
          disappear when the agent service restarts. <Link href="/">Back to incidents</Link>
        </p>
      </div>
    );
  if (error && !d) return <p className="notice notice-error">{errorText(error)}</p>;
  if (!d) return <p className="muted">Loading incident…</p>;

  const inc = d.incident; // the incident
  const r = d.response; // response state (null while starting)
  const pending = d.pending[0]?.pending ?? []; // actions waiting for approval
  const auto = r?.actions.filter((a) => a.auto).length ?? 0; // automatic steps
  const ending = !r
    ? "The agents are planning the response."
    : pending.length
      ? `${auto} automatic step${auto === 1 ? "" : "s"} taken; ${pending.length} high-risk step${pending.length === 1 ? "" : "s"} waiting for an admin.`
      : `${r.actions.length} step${r.actions.length === 1 ? "" : "s"} planned and handled.`;

  return (
    <>
      <div className="incident-head">
        <p className="muted">
          <Link href="/">Incidents</Link> / <span className="id">{inc.incident_id}</span>
        </p>
        <h1 className="incident-title">{arrows(inc.hypothesis)}</h1>
        <dl className="facts">
          <div className="fact">
            <dt>Risk</dt>
            <dd>
              <RiskTag risk={inc.risk_level} />
            </dd>
          </div>
          <div className="fact">
            <dt>Identity</dt>
            <dd>{inc.primary_identity}</dd>
          </div>
          <div className="fact">
            <dt>Confidence</dt>
            <dd>{percent(inc.confidence)}</dd>
          </div>
          <div className="fact">
            <dt>Seen</dt>
            <dd>
              {when(inc.first_seen)} to {when(inc.last_seen)}
            </dd>
          </div>
          <div className="fact">
            <dt>MITRE ATT&CK</dt>
            <dd>{inc.mitre.join(", ")}</dd>
          </div>
          <div className="fact">
            <dt>Status</dt>
            <dd className={`status status-${d.status}`}>
              {d.status === "responding" && <span className="pulse" aria-hidden="true" />}
              {statusText(d.status, pending.length)}
            </dd>
          </div>
        </dl>
        {d.error && <p className="notice notice-error">The response failed: {d.error}. Details are in logs/agent.log.</p>}
      </div>

      <div className="incident-grid">
        <div>
          <section className="block">
            <h2 className="section-title">What happened</h2>
            {r?.narrative ? <Narrative text={r.narrative} /> : <p className="muted">The narrative agent is writing a summary…</p>}
          </section>

          <section className="block">
            <h2 className="section-title">Evidence</h2>
            <EvidenceChain signals={inc.signals} ending={ending} />
          </section>

          {r && r.attack_paths.length > 0 && (
            <section className="block">
              <h2 className="section-title">Where the attacker could go next</h2>
              <ol className="paths">
                {r.attack_paths.slice(0, 5).map((p, i) => (
                  <li key={i} className="path">
                    {p.path.flatMap((n, j) => [
                      j > 0 && (
                        <span key={`arrow-${j}`} aria-hidden="true">
                          →
                        </span>
                      ),
                      <span key={`hop-${j}`} className={j === p.path.length - 1 ? "path-hop path-target" : "path-hop"}>
                        {hop(n)}
                      </span>,
                    ])}
                    <span className="muted">
                      {p.hops} hop{p.hops === 1 ? "" : "s"}, value {p.value}/10
                    </span>
                  </li>
                ))}
              </ol>
            </section>
          )}

          {r && r.forensics.also_suspicious.length > 0 && (
            <section className="block">
              <h2 className="section-title">Other accounts sharing the attacker&apos;s indicators</h2>
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Account</th>
                    <th scope="col">Shared indicators</th>
                    <th scope="col">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {r.forensics.also_suspicious.map((s) => (
                    <tr key={s.identity}>
                      <td>{s.identity}</td>
                      <td>{s.shared.join(", ")}</td>
                      <td>{s.score.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {r && r.similar_incidents.length > 0 && (
            <section className="block">
              <h2 className="section-title">Similar past incidents</h2>
              <ul className="paths">
                {r.similar_incidents.map((s) => (
                  <li key={s.incident_id} className="path">
                    <span className="id">{s.incident_id}</span>
                    {s.hypothesis && <span>{arrows(String(s.hypothesis))}</span>}
                    <span className="muted">similarity {s.score.toFixed(2)}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {r && r.playbooks.length > 0 && (
            <section className="block">
              <h2 className="section-title">Runbooks used</h2>
              {r.playbooks.map((p) => (
                <div key={p.id} className="runbook">
                  <p className="runbook-title">
                    {p.title}
                    {p.section ? `: ${p.section}` : ""} <span className="cite">{p.id}</span>
                  </p>
                  <p className="runbook-text">{p.text.split("\n").slice(1).join("\n") || p.text}</p>
                </div>
              ))}
            </section>
          )}
        </div>

        <DecisionRail incidentId={inc.incident_id} status={d.status} actions={r?.actions ?? []} pending={pending} onDecided={reload} />
      </div>
    </>
  );
}
