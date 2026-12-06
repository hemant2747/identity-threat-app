/**
 * components/EvidenceChain.tsx - the incident's signals as a chain, with the time between each link.
 *
 * Purpose : identity attacks are judged by sequence and speed - a token replayed 18 minutes after it was
 *           issued, a role granted 13 minutes later. The chain shows each signal at its time (UTC, as in the
 *           logs), the gap to the next one ("+18 min") on the connector, the detector's one-line summary and
 *           the indicators (IP, ASN, country, app...). The chain ends in the containment step.
 * Outcome : an ordered list; nothing interactive.
 * Used by : components/IncidentView.tsx.
 * Uses    : lib/format.ts (when, gap, signalName, arrows), lib/types.ts (Signal).
 */
import { arrows, gap, signalName, when } from "@/lib/format"; // text helpers
import type { Signal } from "@/lib/types"; // signal shape

/** Indicators worth showing as chips (others are internal ids). */
const SHOWN = ["ip", "asn", "country", "app", "role", "user", "ua", "token", "permissions", "count", "accounts"];

/** Machine identifiers are set in the mono face. */
const MONO = new Set(["ip", "asn", "token"]);

export default function EvidenceChain({ signals, ending }: { signals: Signal[]; ending: string }) {
  return (
    <ol className="chain">
      {signals.map((s, i) => (
        <li key={`${s.type}-${s.ts}-${i}`}>
          {i > 0 && (
            <div className="gap" aria-hidden="true">
              <span className="gap-label">{gap(signals[i - 1].ts, s.ts)}</span>
              <span className="gap-line" />
            </div>
          )}
          <div className={i === 0 ? "link link-first" : "link"}>
            <span className="link-time">{when(s.ts)}</span>
            <span className="link-node">
              <span className="link-dot" />
            </span>
            <div className="link-body">
              <p className="link-name">
                {signalName(s.type)} <span className="muted">({Math.round(s.confidence * 100)}% confident)</span>
              </p>
              <p className="link-summary">{arrows(s.summary)}</p>
              <ul className="chips">
                {Object.entries(s.indicators)
                  .filter(([k]) => SHOWN.includes(k))
                  .map(([k, v]) => (
                    <li key={k} className="chip">
                      <span className="chip-key">{k}</span>
                      <span className={MONO.has(k) ? "id" : undefined}>{String(v)}</span>
                    </li>
                  ))}
              </ul>
            </div>
          </div>
        </li>
      ))}
      <li>
        <div className="gap" aria-hidden="true">
          <span className="gap-label">then</span>
          <span className="gap-line" />
        </div>
        <div className="link">
          <span className="link-time">Response</span>
          <span className="link-node">
            <span className="link-dot link-dot-end" />
          </span>
          <div className="link-body">
            <p className="link-name">Containment</p>
            <p className="link-summary">{ending}</p>
          </div>
        </div>
      </li>
    </ol>
  );
}
