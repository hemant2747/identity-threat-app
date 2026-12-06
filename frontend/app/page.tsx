/**
 * app/page.tsx - route "/": the incident list.
 *
 * Purpose : the console's home page. The page itself is a static shell; the list (client component) loads
 *           data in the browser with the user's token.
 * Outcome : <IncidentList />
 * Used by : Next.js route /.
 * Uses    : components/Protected.tsx (sign-in gate), components/IncidentList.tsx.
 */
import IncidentList from "@/components/IncidentList"; // list + detection
import Protected from "@/components/Protected"; // sign-in gate

export default function Home() {
  return (
    <Protected>
      <IncidentList />
    </Protected>
  );
}
