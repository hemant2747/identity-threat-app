"use client";
/**
 * components/SystemStatus.tsx - are the three services up, and which LLM / vector store is in use?
 *
 * Purpose : the first place to look when something does not work. It shows:
 *             frontend  - reachable (this page loaded) and which request id to look for in the logs
 *             backend   - GET /ready: auth mode, agent URL, whether the shared service token is set
 *             agent     - the agent's own /ready (knowledge chunks, embedding match) and its configuration
 *                         (LLM provider and model, embeddings, vector backend, checkpointer, dry run)
 *             latency   - per-agent-node percentiles from /metrics (after some detections have run)
 *           Secrets are never shown - the services only report whether a key is set.
 * Outcome : three service panels and a latency table; a Refresh button.
 * Used by : app/system/page.tsx.
 * Uses    : lib/useApi.ts (GET /ready, GET /metrics).
 */
import { actionName } from "@/lib/format"; // step names: "attack_path" -> "Attack path"
import { errorText, useApi } from "@/lib/useApi"; // data loading

interface Ready {
  ready: boolean; // backend's overall verdict
  backend: Record<string, string | boolean>; // backend settings summary
  agent: { ready?: boolean; checks?: Record<string, unknown>; config?: Record<string, unknown>; error?: string }; // agent view
  agent_status: number; // agent HTTP status (0 = unreachable)
}

interface Metrics {
  backend: { counters: Record<string, number> }; // per-status counts
  agent: { latency: Record<string, { count: number; p50_ms: number; p95_ms: number; max_ms: number }>; counters: Record<string, number> };
}

/** key/value list for a settings object. */
function KV({ data }: { data: Record<string, unknown> | undefined }) {
  if (!data) return null; // nothing to show
  return (
    <dl className="kv">
      {Object.entries(data).map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k.replace(/_/g, " ")}</dt>
          <dd>{typeof v === "boolean" ? (v ? "yes" : "no") : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function SystemStatus() {
  // 503 = the agent is not ready yet; the body still explains why, so accept it
  const status = useApi<Ready>("/ready", { auth: false, acceptStatus: [503] }); // readiness of both services
  const metricsQ = useApi<Metrics>("/metrics"); // needs a token; fails while the agent is down
  const ready = status.data; // last readiness answer
  const metrics = metricsQ.error ? null : metricsQ.data; // hide stale latency when the agent is down
  const error = status.error ? errorText(status.error) : null; // backend not reachable

  const agentReady = ready?.agent?.ready === true; // knowledge present and embeddings match
  const latency = Object.entries(metrics?.agent.latency ?? {}); // per-node latency rows

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">System</h1>
          <p className="page-lede">Status of the frontend, backend and agent service, and the models they use.</p>
        </div>
        <button
          type="button"
          className="button-quiet"
          onClick={() => {
            status.reload(); // readiness again
            metricsQ.reload(); // latency again
          }}
        >
          Refresh
        </button>
      </div>

      {error && (
        <p className="notice notice-error">
          {error}. If a service is down, check its log in the logs folder (frontend.log, backend.log, agent.log).
        </p>
      )}

      <div className="status-grid">
        <section className="service">
          <p className="service-name">Frontend</p>
          <p className="status status-closed">Running</p>
          <p className="muted">Next.js, serving this page. Log: logs/frontend.log</p>
        </section>
        <section className="service">
          <p className="service-name">Backend</p>
          <p className={ready ? "status status-closed" : "status status-error"}>{ready ? "Running" : "Not reachable"}</p>
          <KV data={ready?.backend} />
          <p className="muted">Log: logs/backend.log</p>
        </section>
        <section className="service">
          <p className="service-name">Agent service</p>
          <p className={agentReady ? "status status-closed" : "status status-error"}>
            {agentReady ? "Ready" : ready?.agent_status === 0 ? "Not reachable" : "Not ready"}
          </p>
          <KV data={ready?.agent ? { ...(ready.agent.config ?? {}), ...(ready.agent.checks ?? {}) } : undefined} />
          <p className="muted">Log: logs/agent.log</p>
        </section>
      </div>

      <section className="block">
        <h2 className="section-title">Agent latency</h2>
        {latency.length === 0 ? (
          <p className="muted">No timings yet. Run detection once to fill this table.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Agent step</th>
                <th scope="col">Runs</th>
                <th scope="col">Median</th>
                <th scope="col">95th percentile</th>
              </tr>
            </thead>
            <tbody>
              {latency.map(([name, v]) => (
                <tr key={name}>
                  <td>{actionName(name.replace(/^a6\./, ""))}</td>
                  <td>{v.count}</td>
                  <td>{v.p50_ms.toFixed(1)} ms</td>
                  <td>{v.p95_ms.toFixed(1)} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
