"""e2e/smoke.py - end-to-end check of the running stack: browser path -> frontend -> backend -> agent service.

Purpose
    The per-service tests (ai/tests, backend/tests) check each service alone. This script checks that the three
    running services work TOGETHER, exactly the way a browser uses them - every call goes to the frontend's
    /api proxy:
        1. sign-in list and dev tokens (frank and hemant are admins, erin is read-only)
        2. readiness of backend + agent (/ready)
        3. detection by an admin; read-only detection refused (403)
        4. response graphs finish in the background (polls until nothing is "responding")
        5. an approval by hemant: the recorded approver comes from his token, not from the body; a replay -> 409
        6. a read-only approval refused (403); knowledge search answers
        7. one request id appears in logs/frontend.log, logs/backend.log and logs/agent.log
    Uses only the Python standard library, so it runs with any Python 3.10+ (no venv needed).

Outcome
    Prints one line per check; exit code 0 when all pass, 1 otherwise.

Usage
    ./start-all.sh && python e2e/smoke.py                       (default http://127.0.0.1:3000)
    python e2e/smoke.py --url http://127.0.0.1:3000 --timeout 600   (a local LLM writes narratives slowly)

Used by
    CI (.github/workflows/ci.yml job "e2e"), Makefile / tasks.ps1 "smoke", developers after start-all.
"""
from __future__ import annotations  # postponed annotations

import argparse  # --url, --timeout
import json  # request/response bodies
import sys  # exit code
import time  # polling
import urllib.error  # HTTP errors
import urllib.request  # HTTP client
import uuid  # request ids
from pathlib import Path  # log files

ROOT = Path(__file__).resolve().parent.parent  # repository root
FAILED: list[str] = []  # names of failed checks


def call(base: str, method: str, path: str, token: str | None = None, body: dict | None = None,
         rid: str | None = None) -> tuple[int, dict]:
    """One call through the frontend proxy; returns (status, JSON body)."""
    headers = {"x-request-id": rid or uuid.uuid4().hex[:12]}  # traceable id
    if token:  # authenticated call
        headers["Authorization"] = f"Bearer {token}"  # the caller's dev token
    data = None  # no body
    if body is not None:  # JSON body
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"  # serialised body and its type
    req = urllib.request.Request(base + "/api" + path, data=data, headers=headers, method=method)  # the request
    try:  # HTTP errors raise
        with urllib.request.urlopen(req, timeout=120) as r:  # 2xx
            return r.status, json.loads(r.read() or b"null")  # status + parsed body
    except urllib.error.HTTPError as e:  # 4xx / 5xx still carry a JSON body
        raw = e.read()  # error body
        try:  # may not be JSON
            return e.code, json.loads(raw or b"null")  # status + parsed body
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")[:300]}  # keep a short raw excerpt


def check(name: str, ok: bool, detail: str = "") -> bool:
    """Print and record one check."""
    print(f"  {'ok' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))  # one line
    if not ok:  # failed check
        FAILED.append(name)  # remember
    return ok  # so callers can branch


def main() -> int:  # entry point; returns the exit code
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])  # command-line parser
    ap.add_argument("--url", default="http://127.0.0.1:3000", help="frontend base URL")  # where the frontend listens
    # a local LLM writes narratives slowly
    ap.add_argument("--timeout", type=int, default=180, help="seconds to wait for the response graphs")
    a = ap.parse_args()  # parse options
    base = a.url.rstrip("/")  # no trailing slash
    print(f"A6 smoke test against {base}")  # header line

    st, users = call(base, "GET", "/auth/dev-users")  # 1. sign-in list
    # test users present
    check("sign-in list has frank, hemant, erin", st == 200 and {u["id"] for u in users["users"]} >= {"frank", "hemant", "erin"})
    tokens = {}  # user -> token
    for u in ("frank", "hemant", "erin"):  # dev tokens
        st, t = call(base, "POST", f"/auth/dev-token?user={u}")  # mint a dev token
        tokens[u] = t.get("access_token") if st == 200 else None  # None on failure
    check("dev tokens issued", all(tokens.values()))  # all three issued
    if FAILED:  # nothing else can work without tokens
        return 1  # nothing else can work

    st, ready = call(base, "GET", "/ready")  # 2. readiness
    check("backend and agent ready", st == 200 and ready.get("ready") is True,  # agent built its knowledge base
          f"llm={ready.get('agent', {}).get('config', {}).get('llm')}")

    st, _ = call(base, "POST", "/a6/detect", tokens["erin"], {"days": 14})  # 3. read-only detection
    check("read-only user cannot run detection (403)", st == 403, f"got {st}")  # role check in the backend
    rid = "smoke" + uuid.uuid4().hex[:7]  # id to find in the logs
    st, det = call(base, "POST", "/a6/detect", tokens["frank"], {"days": 14}, rid=rid)  # admin, traceable id
    check("admin runs detection", st == 200 and len(det.get("incidents", [])) >= 1,  # at least one incident
          f"{len(det.get('incidents', []))} incidents from {det.get('stats', {}).get('events')} events")

    deadline, lst = time.time() + a.timeout, {}  # 4. background response graphs
    while time.time() < deadline:  # poll like the console does
        st, lst = call(base, "GET", "/a6/incidents", tokens["erin"])  # current rows
        if st == 200 and lst.get("responding") == 0:  # every graph finished or paused
            break  # done
        time.sleep(1)  # wait a little
    rows = lst.get("incidents", [])  # final rows
    check("response graphs finished", lst.get("responding") == 0 and not any(r["status"] == "error" for r in rows),  # no failures
          ", ".join(sorted({r["status"] for r in rows})))
    waiting = [r for r in rows if r["status"] == "awaiting_approval"]  # paused at the gate
    check("high-risk actions wait for approval", bool(waiting))  # something to decide
    if not waiting:  # nothing to approve
        return 1  # cannot continue

    iid = waiting[0]["incident_id"]  # 5. approval
    st, det = call(base, "GET", f"/a6/incidents/{iid}", tokens["erin"])  # incident detail
    pend = det["pending"][0]["pending"] if st == 200 and det.get("pending") else []  # actions waiting for a human
    # tries to set the approver: must be ignored
    body = {"decisions": {pend[0]["action_id"]: "approve"}, "approver": "mallory"} if pend else {"decisions": {}}
    st, _ = call(base, "POST", f"/a6/incidents/{iid}/decision", tokens["erin"], body)  # 6. read-only approval
    check("read-only user cannot approve (403)", st == 403, f"got {st}")  # role check
    st, done = call(base, "POST", f"/a6/incidents/{iid}/decision", tokens["hemant"], body)  # a different admin decides
    acts = {x["action_id"]: x for x in done.get("actions", [])} if st == 200 else {}  # action id -> action
    # approver from the token
    check("admin approval recorded with the token's user", bool(pend) and acts.get(pend[0]["action_id"], {}).get("approver") == "hemant",
          f"approver={acts.get(pend[0]['action_id'], {}).get('approver') if pend else None}")
    st, _ = call(base, "POST", f"/a6/incidents/{iid}/decision", tokens["hemant"], body)  # same decision again
    check("replayed approval refused (409)", st == 409, f"got {st}")  # no second run

    st, kb = call(base, "GET", "/a6/knowledge/search?q=MFA%20push%20bombing&k=2", tokens["erin"])  # semantic search
    check("knowledge search answers", st == 200 and len(kb.get("results", [])) >= 1,  # at least one result
          kb.get("results", [{}])[0].get("id", "") if st == 200 and kb.get("results") else f"status {st}")

    logs = ROOT / "logs"  # 7. one request id in all three logs (only when start-all wrote them)
    if (logs / "backend.log").exists():  # start-all wrote the logs
        time.sleep(0.5)  # let the last lines reach the files
        found = [n for n in ("frontend", "backend", "agent")  # services whose log has the id
                 if rid in (logs / f"{n}.log").read_text(encoding="utf-8", errors="replace")]
        # same id everywhere
        check("request id traced through frontend, backend and agent logs", len(found) == 3, f"rid={rid} in {found}")

    print("all checks passed" if not FAILED else f"{len(FAILED)} check(s) failed: {', '.join(FAILED)}")  # summary line
    return 0 if not FAILED else 1  # exit code for CI


if __name__ == "__main__":  # python e2e/smoke.py
    sys.exit(main())  # exit with the result
