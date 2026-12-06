# logs/

One log file per service, written by `start-all.sh` / `start-all.ps1`. The folder is generated and not in git:
delete it whenever the stack is stopped and the next start (or stop) recreates it. Files are **appended**: each start adds a
line like `===== 2026-12-06 11:02:10 agent starting (start-all.sh) =====` and `stop-all.*` adds a `stopped` line, so
earlier runs stay readable. When a file grows past `LOG_MAX_MB` (default 20) it is moved to `<name>.log.1` at the
next start.

| File | Service | What is in it |
|---|---|---|
| `agent.log` | AI agent service (`ai/`, port 8100) | knowledge ingestion, one access line per request, agent/LLM errors with stack traces, `pip install` output on first run |
| `backend.log` | backend (`backend/`, port 8000) | one access line per request **with the signed-in user**, agent-call failures (unreachable, timeout, token mismatch), `pip install` output |
| `frontend.log` | Next.js frontend (`frontend/`, port 3000) | server start, page requests (dev mode), one line per `/api` call proxied to the backend, server errors, browser console warnings/errors (dev mode), `npm ci` / `next build` output |
| `.pids/` | - | process ids used by `stop-all.*` (not logs) |

All three use the same line format, and the same **request id** (`rid=...`) travels frontend -> backend -> agent:

```
2026-12-06 11:02:13,095 INFO  [frontend] proxy: rid=7f3a9c01d2e4 POST /a6/detect 200 470.2ms
2026-12-06 11:02:13,102 INFO  [backend] api: rid=7f3a9c01d2e4 user=frank POST /a6/detect 200 455.1ms
2026-12-06 11:02:13,481 INFO  [agent] api: rid=7f3a9c01d2e4 POST /v1/detect 200 412.8ms
```

Follow everything while you work:

```bash
tail -f logs/agent.log logs/backend.log logs/frontend.log       # Git Bash / Linux / macOS
Get-Content logs\agent.log, logs\backend.log -Wait -Tail 20     # PowerShell
grep rid=7f3a9c01d2e4 logs/*.log                                # one request across all services
```

The whole `logs/` folder is git-ignored; this description lives in `docs/LOGS.md`.
