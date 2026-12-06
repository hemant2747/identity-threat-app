/**
 * lib/types.ts - TypeScript shapes of the backend's JSON (which passes the agent service's JSON through).
 *
 * Purpose : one place that documents what the UI reads, so components get type checking and
 *           autocompletion instead of `any`.
 * Outcome : exported types only (no runtime code).
 * Used by : lib/api.ts, lib/session.tsx and every component under components/.
 * Source  : backend/app/routes.py -> ai/agent_api/routes.py, registry.py; ai/itdr/correlation.py (Incident,
 *           Signal), ai/itdr/response.py (Action), ai/itdr/graph.py (ResponseState).
 */

/** Risk levels from ai/itdr/correlation.py, most severe first. */
export type Risk = "critical" | "high" | "medium" | "low";

/** Where an incident's response stands (ai/agent_api/registry.py). */
export type IncidentStatus = "detected" | "responding" | "awaiting_approval" | "closed" | "error";

/** One row of GET /a6/incidents. */
export interface IncidentRow {
  incident_id: string; // "INC-" + 8 hex characters
  risk: Risk; // how bad
  identity: string; // the account to contain
  hypothesis: string; // what we think happened, e.g. "AiTM phishing -> session token theft"
  mitre: string[]; // MITRE ATT&CK technique ids
  confidence: number; // 0..1
  first_seen: string; // ISO timestamp of the earliest signal
  status: IncidentStatus; // response progress
  batch_id: string; // detection run that found it
  pending_approvals: number; // actions waiting for an admin
  error: string | null; // set when status is "error"
  updated: number; // epoch seconds of the last change
}

/** GET /a6/incidents. */
export interface IncidentList {
  incidents: IncidentRow[]; // newest first
  responding: number; // how many response graphs are still running (the UI polls while > 0)
}

/** POST /a6/detect. */
export interface DetectResult {
  batch_id: string; // detection run id
  stats: { events: number; sources: string[] }; // how much telemetry was scanned
  detection_ms: number; // detection graph duration
  incidents: IncidentRow[]; // one row per incident
}

/** One detector hit (ai/itdr/detectors.py -> Signal). */
export interface Signal {
  type: string; // detector name, e.g. "token_reuse"
  actor: string; // identity the signal is about
  confidence: number; // 0..1
  ts: string; // ISO timestamp
  evidence: string[]; // event ids
  indicators: Record<string, string | number>; // ip, asn, country, app...
  summary: string; // one human-readable line
}

/** A correlated incident (ai/itdr/correlation.py -> Incident). */
export interface Incident {
  incident_id: string; // id
  primary_identity: string; // account to contain
  risk_level: Risk; // severity
  confidence: number; // combined confidence
  signals: Signal[]; // time-ordered evidence
  hypothesis: string; // pattern name
  mitre: string[]; // technique ids
  evidence_events: string[]; // all event ids
  first_seen: string; // earliest signal
  last_seen: string; // latest signal
}

/** One containment step (ai/itdr/response.py -> Action). */
export interface Action {
  action_id: string; // short id, also the idempotency key
  action: string; // e.g. "revoke_sessions"
  target: string; // user, IP, app or role assignment
  risk: "low" | "medium" | "high"; // high = needs a human
  auto: boolean; // may run without approval
  reason: string; // why it was proposed
  status: string; // planned | approved | rejected | executed | dry_run | failed
  approver: string | null; // "policy:auto" or the admin who decided
}

/** A path from the compromised identity to something valuable (ai/itdr/identity_graph.py). */
export interface AttackPath {
  target: string; // crown jewel
  value: number; // its importance (1-10)
  hops: number; // edges on the path
  score: number; // value / hops-weighted ranking
  path: string[]; // node names, e.g. ["user002@...", "role:Global Administrator"]
}

/** A runbook chunk returned by the playbook agent or knowledge search. */
export interface KnowledgeHit {
  id: string; // chunk id, e.g. "rb-aitm-session-theft#2"
  doc_id?: string; // document id
  title: string; // document title
  type: string; // runbook | technique | policy
  section?: string; // heading the chunk comes from
  score: number; // similarity (higher is closer)
  text: string; // chunk text (starts with the breadcrumb)
}

/** A similar past incident (incident memory). */
export interface SimilarIncident {
  incident_id: string; // the earlier incident
  score: number; // similarity
  hypothesis?: string; // what it was
  [key: string]: unknown; // other stored metadata
}

/** The response graph's state (ai/itdr/graph.py -> ResponseState). */
export interface ResponseState {
  narrative: string; // LLM summary with [kb:...] citations
  attack_paths: AttackPath[]; // best first
  forensics: {
    iocs: Record<string, string[]>; // indicator type -> values
    also_suspicious: { identity: string; shared: string[]; score: number }[]; // other accounts sharing indicators
  };
  playbooks: KnowledgeHit[]; // runbooks from the vector store
  similar_incidents: SimilarIncident[]; // from incident memory
  actions: Action[]; // containment plan and results
  timings: Record<string, number>; // durations in ms
}

/** The interrupt payload while waiting for a human (ai/itdr/graph.py -> approval_gate). */
export interface PendingApproval {
  incident_id: string; // incident
  pending: Action[]; // actions to approve or reject
}

/** GET /a6/incidents/{id}. */
export interface IncidentDetail {
  incident: Incident; // the incident
  status: IncidentStatus; // response progress
  response: ResponseState | null; // null until the response graph has run
  error: string | null; // set when status is "error"
  summary: IncidentRow; // list row (pending count etc.)
  pending: PendingApproval[]; // [] when nothing waits
}

/** POST /a6/incidents/{id}/decision. */
export interface DecisionResult {
  actions: Action[]; // final actions after the decision
}

/** GET /auth/me. */
export interface Me {
  id: string; // user id
  tenant: string; // tenant
  groups: string[]; // groups
  roles: string[]; // app roles
  is_admin: boolean; // may run detection and approve
}

/** One entry of GET /auth/dev-users. */
export interface DevUser {
  id: string; // user id
  title: string; // job title shown on the sign-in page
  roles: string[]; // ["Admin"] or []
}
