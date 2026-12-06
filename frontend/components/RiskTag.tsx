/**
 * components/RiskTag.tsx - the risk label ("Critical", "High", ...) in its risk colour.
 *
 * Purpose : one consistent risk marker for list rows, the incident header and actions. Colour is never the
 *           only signal - the word is always written out.
 * Outcome : <span class="risk risk-critical">Critical</span>
 * Used by : components/IncidentList.tsx, components/IncidentView.tsx, components/DecisionRail.tsx.
 * Uses    : lib/format.ts (riskText), app/globals.css (.risk-*).
 */
import { riskText } from "@/lib/format"; // sentence case

export default function RiskTag({ risk }: { risk: string }) {
  return <span className={`risk risk-${risk}`}>{riskText(risk)}</span>; // word + colour
}
