/**
 * app/incidents/[id]/page.tsx - route "/incidents/<incident id>": one incident.
 *
 * Purpose : read the incident id from the URL and render the client view. With Cache Components (Next.js 16)
 *           route params are request-time data, so they are awaited inside a <Suspense> boundary; the static
 *           shell (top bar) is served at once and the view streams in.
 * Outcome : <IncidentView id="INC-..." />
 * Used by : Next.js route /incidents/[id] (links from the incident list).
 * Uses    : components/Protected.tsx (sign-in gate), components/IncidentView.tsx.
 */
import { Suspense } from "react";
import IncidentView from "@/components/IncidentView"; // the incident page
import Protected from "@/components/Protected"; // sign-in gate

/** Awaits the params (request-time data) and renders the view. */
async function Incident({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params; // incident id from the URL
  return <IncidentView id={id} />; // client component loads the data
}

export default function IncidentPage(props: PageProps<"/incidents/[id]">) {
  return (
    <Protected>
      <Suspense fallback={<p className="muted">Loading incident…</p>}>
        <Incident params={props.params} />
      </Suspense>
    </Protected>
  );
}
