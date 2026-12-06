/**
 * components/Narrative.tsx - the agent's written summary, with knowledge-base citations marked.
 *
 * Purpose : the narrative agent cites runbook chunks as [kb:rb-aitm-session-theft#3]. Those citations are
 *           shown as small marked references, so a reader can tell the model's words from the source it
 *           relied on (and find the chunk in "Runbooks used" below). Text is rendered as text - never as HTML -
 *           because parts of it come from attacker-controlled log fields.
 * Outcome : a paragraph with <span class="cite"> for each citation.
 * Used by : components/IncidentView.tsx.
 * Uses    : lib/format.ts (arrows).
 */
import { arrows } from "@/lib/format"; // "->" to "→"

const CITE = /\[kb:([^\]]+)\]/g; // [kb:<chunk id>]

export default function Narrative({ text }: { text: string }) {
  const parts: React.ReactNode[] = []; // text and citation pieces
  let last = 0; // end of the previous match
  for (const m of text.matchAll(CITE)) {
    const at = m.index ?? 0; // where the citation starts
    parts.push(arrows(text.slice(last, at))); // text before it
    parts.push(
      <span key={at} className="cite" title="Knowledge base chunk the agent cited">
        {m[1]}
      </span>,
    ); // the citation
    last = at + m[0].length; // continue after it
  }
  parts.push(arrows(text.slice(last))); // the rest
  return <p className="narrative">{parts}</p>; // React escapes all text
}
