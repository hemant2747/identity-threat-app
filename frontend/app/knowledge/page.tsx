/**
 * app/knowledge/page.tsx - route "/knowledge": search the knowledge base.
 *
 * Purpose : static shell; the search runs in the browser with the user's token.
 * Outcome : <KnowledgeSearch />
 * Used by : Next.js route /knowledge (top navigation).
 * Uses    : components/Protected.tsx (sign-in gate), components/KnowledgeSearch.tsx.
 */
import type { Metadata } from "next";
import Protected from "@/components/Protected"; // sign-in gate
import KnowledgeSearch from "@/components/KnowledgeSearch"; // search form + results

export const metadata: Metadata = { title: "Knowledge" }; // tab title

export default function KnowledgePage() {
  return (
    <Protected>
      <KnowledgeSearch />
    </Protected>
  );
}
