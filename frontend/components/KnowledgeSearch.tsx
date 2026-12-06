"use client";
/**
 * components/KnowledgeSearch.tsx - semantic search over the runbooks, technique notes and policy.
 *
 * Purpose : the same vector search the playbook agent uses, open to people: type a question ("how do I stop
 *           MFA push bombing?"), optionally narrow to runbooks, MITRE technique notes or the containment
 *           policy, and read the best matching sections. Works with whichever vector store is configured
 *           (JSON files or MongoDB) - the agent service hides the difference.
 * Outcome : a search form and the results with their similarity score.
 * Used by : app/knowledge/page.tsx.
 * Uses    : lib/api.ts (GET /a6/knowledge/search), lib/types.ts (KnowledgeHit).
 */
import { useState } from "react";
import { api, ApiError } from "@/lib/api"; // backend calls
import type { KnowledgeHit } from "@/lib/types"; // result shape

const EXAMPLES = ["MFA push bombing and number matching", "stolen session cookie replay", "malicious OAuth app consent"]; // starting points

export default function KnowledgeSearch() {
  const [q, setQ] = useState(""); // query text
  const [type, setType] = useState(""); // "" = all types
  const [k, setK] = useState(4); // how many results
  const [hits, setHits] = useState<KnowledgeHit[] | null>(null); // results
  const [busy, setBusy] = useState(false); // request in flight
  const [error, setError] = useState<string | null>(null); // last error

  async function search(text: string) {
    if (text.trim().length < 3) {
      setError("Type at least 3 characters."); // same rule as the backend
      return;
    }
    setBusy(true); // disable the button
    setError(null); // clear old error
    try {
      const params = new URLSearchParams({ q: text.trim(), k: String(k) }); // query string
      if (type) params.set("type", type); // optional filter
      setHits((await api<{ results: KnowledgeHit[] }>(`/a6/knowledge/search?${params}`)).results); // results
    } catch (e) {
      setError(e instanceof ApiError ? `${e.message} (request ${e.requestId})` : String(e)); // show why
    } finally {
      setBusy(false); // enable again
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Knowledge</h1>
          <p className="page-lede">Search the runbooks, MITRE technique notes and containment policy the agents use.</p>
        </div>
      </div>
      <form
        className="search"
        onSubmit={(e) => {
          e.preventDefault(); // stay on the page
          void search(q); // run the search
        }}
      >
        <label className="field">
          Question or keywords
          <input className="input" value={q} onChange={(e) => setQ(e.target.value)} placeholder="How do I contain a stolen session?" />
        </label>
        <label className="field">
          Look in
          <select className="select" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Everything</option>
            <option value="runbook">Runbooks</option>
            <option value="technique">Technique notes</option>
            <option value="policy">Policy</option>
          </select>
        </label>
        <label className="field">
          Results
          <input className="input" type="number" min={1} max={20} value={k} onChange={(e) => setK(Number(e.target.value))} />
        </label>
        <button className="button" type="submit" disabled={busy}>
          {busy ? "Searching…" : "Search"}
        </button>
      </form>

      {error && <p className="notice notice-error">{error}</p>}

      {hits === null && (
        <p className="muted">
          Try:{" "}
          {EXAMPLES.map((ex, i) => (
            <span key={ex}>
              {i > 0 && ", "}
              <button
                type="button"
                className="button-quiet"
                onClick={() => {
                  setQ(ex); // fill the box
                  void search(ex); // and search
                }}
              >
                {ex}
              </button>
            </span>
          ))}
        </p>
      )}

      {hits && hits.length === 0 && <p className="muted">Nothing matched. Try other words or look in everything.</p>}

      {hits?.map((h) => (
        <article key={h.id} className="runbook">
          <p className="runbook-title">
            {h.title} <span className="cite">{h.id}</span>
          </p>
          <p className="score">
            {h.type}, similarity {h.score.toFixed(2)}
          </p>
          <p className="runbook-text">{h.text}</p>
        </article>
      ))}
    </>
  );
}
