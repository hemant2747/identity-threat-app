# frontend/ - the A6 console (Next.js)

Yes, the frontend is **Next.js**: version 16 with the App Router, React 19 and TypeScript (strict). It is the console an on-call engineer uses to triage identity incidents and approve containment. It listens on **127.0.0.1:3000** and is the only address a browser needs.

## Pages

| Route | What it shows |
|---|---|
| `/login` | the local test users (from the backend); one click signs in |
| `/` | incidents, newest run first and most severe first, with a risk rule per row; admins get **Run detection**; refreshes every 2 s while agents are still working |
| `/incidents/[id]` | the agent's narrative with runbook citations, the **evidence chain** (signals with the time between them), attack paths, accounts sharing the attacker's indicators, similar past incidents, runbooks used, and the **containment** panel: automatic steps taken, and Approve / Reject for each high-risk step (admins) |
| `/knowledge` | semantic search over runbooks, MITRE technique notes and policy |
| `/system` | status and configuration of frontend, backend and agent service, and latency per agent step |

## How it talks to the backend

The browser never calls the backend directly. Every data call goes to `/api/...` on this server; `app/api/[...path]/route.ts` forwards it to `BACKEND_URL` (default `http://127.0.0.1:8000`), passing only `Authorization`, `Content-Type` and `x-request-id`, and writes one log line per call. So the backend can stay on 127.0.0.1, no CORS is needed, and one request id links `logs/frontend.log`, `logs/backend.log` and `logs/agent.log`. Only `/a6`, `/auth`, `/ready`, `/health` and `/metrics` are forwarded.

The access token from sign-in is kept in `sessionStorage` (per tab, gone when the tab closes). With `AUTH_MODE=entra` the token would come from Microsoft sign-in (MSAL) instead; nothing else changes.

## Design

A daylight console: cool paper background, navy ink, one colour per risk level (used only for risk). **Atkinson Hyperlegible Next** for all text, because misreading an account name or an IP during an incident is costly; its Mono sibling only for machine identifiers. Fonts are self-hosted from npm packages - no request to Google or any CDN. The one strong visual element is the evidence chain on the incident page. Responsive down to phone width, visible keyboard focus, colour never the only signal, and the only motion (the "agents working" pulse) stops for `prefers-reduced-motion`.

## Run

`./start-all.sh` at the repository root does this (it passes `BACKEND_URL` from `.env`). By hand:

```bash
npm ci
npm run dev -- --port 3000          # development server (hot reload)
npm run build && npm run start      # production
npm run lint && npm run typecheck   # checks used by CI
```

## Layout

```text
app/layout.tsx                 fonts, styles, AppShell around every page
app/globals.css                the whole visual system (tokens + component styles)
app/page.tsx                   /            -> components/IncidentList
app/incidents/[id]/page.tsx    /incidents/x -> components/IncidentView
app/knowledge/page.tsx         /knowledge   -> components/KnowledgeSearch
app/system/page.tsx            /system      -> components/SystemStatus
app/login/page.tsx             /login
app/api/[...path]/route.ts     proxy to the backend (logs each call)
instrumentation.ts             start-up line and server errors in logs/frontend.log
components/                    AppShell, Protected, IncidentList, IncidentView, EvidenceChain, Narrative,
                               DecisionRail, KnowledgeSearch, SystemStatus, RiskTag
lib/                           api.ts (fetch wrapper), useApi.ts (loading + polling), session.tsx / session-store.ts,
                               types.ts (API shapes), format.ts, log.ts (server log format)
AGENTS.md                      note for coding agents: read the Next.js 16 docs in node_modules/next/dist/docs first
```
