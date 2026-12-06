/**
 * lib/format.ts - small formatting helpers so every screen writes times, gaps and names the same way.
 *
 * Purpose : turn raw API values into text people read quickly during an incident.
 * Outcome : arrows(), when(), gap(), percent(), actionName(), statusText(), riskText(), signalName().
 * Used by : components/*.tsx.
 */
import type { IncidentStatus, Risk } from "./types"; // value types

/** "A -> B -> C" (how the agents write chains) becomes "A → B → C". */
export function arrows(text: string): string {
  return text.replace(/\s*->\s*/g, " → "); // readable arrow
}

/** ISO timestamp -> "7 Nov, 10:23 UTC" (incidents are reported in UTC, as in the source logs). */
export function when(iso: string): string {
  const d = new Date(iso); // parse
  if (Number.isNaN(d.getTime())) return iso; // not a date: show as is
  const date = d.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }); // "7 Nov"
  const time = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" }); // "10:23"
  return `${date}, ${time} UTC`; // combined
}

/** Time between two ISO timestamps as "+18 min", "+2 h 5 min", "+1 day", or "same minute". */
export function gap(fromIso: string, toIso: string): string {
  const mins = Math.round((new Date(toIso).getTime() - new Date(fromIso).getTime()) / 60000); // whole minutes
  if (!Number.isFinite(mins) || mins <= 0) return "same minute"; // simultaneous (or unparsable)
  if (mins < 60) return `+${mins} min`; // under an hour
  if (mins < 1440) return `+${Math.floor(mins / 60)} h${mins % 60 ? ` ${mins % 60} min` : ""}`; // under a day
  const days = Math.round(mins / 1440); // whole days
  return `+${days} day${days > 1 ? "s" : ""}`; // a day or more
}

/** 0.9953 -> "99.5%". */
export function percent(x: number): string {
  return `${(x * 100).toFixed(x >= 0.995 || x < 0.1 ? 1 : 0)}%`; // one decimal near the ends
}

const ACRONYMS: Record<string, string> = { mfa: "MFA", ip: "IP", oauth: "OAuth", sp: "SP", ua: "UA", asn: "ASN" }; // keep these as written

/** "revoke_sessions" -> "Revoke sessions"; "require_mfa_reregistration" -> "Require MFA reregistration". */
export function actionName(a: string): string {
  const words = a.split(/[_.]/).map((w) => ACRONYMS[w] ?? w); // words, acronyms restored
  const s = words.join(" "); // sentence
  return s.charAt(0).toUpperCase() + s.slice(1); // sentence case
}

/** Same as actionName for detector names: "impossible_travel" -> "Impossible travel". */
export const signalName = actionName; // same rule

/** Status as people say it. */
export function statusText(s: IncidentStatus, pending = 0): string {
  switch (s) {
    case "detected":
      return "Detected"; // not yet responding
    case "responding":
      return "Agents working"; // response graph running
    case "awaiting_approval":
      return pending === 1 ? "1 action needs approval" : `${pending} actions need approval`; // waiting for a human
    case "closed":
      return "Contained"; // response finished
    case "error":
      return "Response failed"; // see the error text
  }
}

/** "critical" -> "Critical". */
export function riskText(r: Risk | string): string {
  return r.charAt(0).toUpperCase() + r.slice(1); // sentence case
}
