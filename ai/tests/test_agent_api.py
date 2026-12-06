"""tests/test_agent_api.py - the agent service's HTTP API (agent_api/), called the way the backend calls it.

What each test proves
    test_probes_need_no_token                     /health and /ready answer without the service token
    test_v1_routes_require_the_service_token      missing or wrong X-Service-Token -> 401 on /v1 and /metrics
    test_detect_inline_decide_and_replay          wait=true: incidents paused at the gate; the approver sent by the
                                                  backend is recorded; silence rejects; a replayed decision -> 409
    test_background_response_finishes             wait=false: rows start "responding" and end "awaiting_approval"
    test_decision_body_is_validated               unknown verdicts and empty approvers are refused (422)
    test_knowledge_search                         /v1/knowledge/search ranks the MFA fatigue runbook first
    test_deleted_data_dir_comes_back_while_running  ai/data deleted under a running service: the next request
                                                  recreates it (files + vectors) before the route runs
    test_background_check_recreates_without_requests  the FOLDER_CHECK_SECONDS thread does it with no request at all
    test_lost_checkpoints_mark_paused_incidents   a deleted checkpoint database turns "awaiting_approval" into a
                                                  clear error instead of an approval that can never run

Covers
    agent_api/main.py, agent_api/routes.py, agent_api/registry.py, agent_api/security.py, agent_api/datawatch.py
    (through FastAPI's TestClient - no server needed).
"""
import shutil  # delete a data dir like the user would
import time  # polling deadline

from fastapi.testclient import TestClient  # calls the app in-process

from agent_api import datawatch, registry  # data check, incident index
from agent_api.main import app  # the agent service

client = TestClient(app)  # one in-process client for all tests
H = {"X-Service-Token": "test-service-token"}  # the token tests/conftest.py configures


def test_probes_need_no_token():  # liveness and readiness are open (start scripts and orchestrators poll them)
    assert client.get("/health").json() == {"status": "ok", "service": "agent"}  # process is up
    r = client.get("/ready")  # readiness
    assert r.status_code == 200 and r.json()["checks"]["knowledge_chunks"] > 0  # knowledge base present
    assert r.json()["config"]["service_token_set"] is True and "test-service-token" not in r.text  # never the secret


def test_v1_routes_require_the_service_token():  # only the backend may call /v1
    assert client.get("/v1/incidents").status_code == 401  # no header
    assert client.get("/v1/incidents", headers={"X-Service-Token": "guess"}).status_code == 401  # wrong token
    assert client.get("/metrics").status_code == 401  # metrics too
    assert client.get("/v1/incidents", headers=H).status_code == 200  # right token


def test_detect_inline_decide_and_replay():  # full approval flow, inline
    registry.reset()  # start from an empty index
    r = client.post("/v1/detect", json={"days": 14, "wait": True}, headers=H)  # respond inline
    assert r.status_code == 200 and len(r.json()["incidents"]) == 4  # the four standard chains
    rows = {i["incident_id"]: i for i in r.json()["incidents"]}  # id -> summary row
    aitm = next(i for i in rows.values() if "AiTM" in i["hypothesis"])  # the AiTM incident
    assert aitm["status"] == "awaiting_approval" and aitm["pending_approvals"] > 0  # paused at the gate
    detail = client.get(f"/v1/incidents/{aitm['incident_id']}", headers=H).json()  # full detail
    assert detail["response"]["narrative"] and detail["incident"]["signals"]  # narrative and evidence present
    pend = detail["pending"][0]["pending"]  # actions waiting for a human
    body = {"approver": "hemant", "decisions": {pend[0]["action_id"]: "approve"}}  # approve the first only
    done = client.post(f"/v1/incidents/{aitm['incident_id']}/decision", json=body, headers=H)  # resume
    assert done.status_code == 200  # accepted
    by_id = {a["action_id"]: a for a in done.json()["actions"]}  # action id -> action
    assert by_id[pend[0]["action_id"]]["approver"] == "hemant"  # recorded as sent by the backend
    assert all(by_id[p["action_id"]]["status"] == "rejected" for p in pend[1:])  # silence = reject
    again = client.post(f"/v1/incidents/{aitm['incident_id']}/decision", json=body, headers=H)  # replay
    assert again.status_code == 409  # nothing pending any more
    listed = {i["incident_id"]: i for i in client.get("/v1/incidents", headers=H).json()["incidents"]}  # list
    assert listed[aitm["incident_id"]]["status"] == "closed"  # the list reflects the decision


def test_background_response_finishes():  # default mode used by the frontend
    registry.reset()  # start from an empty index
    r = client.post("/v1/detect", json={"days": 14}, headers=H)  # wait defaults to false
    assert {i["status"] for i in r.json()["incidents"]} <= {"responding", "awaiting_approval", "closed"}  # started
    deadline = time.time() + 60  # generous: the offline model is fast
    while time.time() < deadline:  # poll like the frontend does
        body = client.get("/v1/incidents", headers=H).json()  # current rows
        if body["responding"] == 0:  # every response graph finished or paused
            break  # done
        time.sleep(0.2)  # wait a little
    statuses = {i["status"] for i in body["incidents"]}  # final statuses
    assert "responding" not in statuses and "error" not in statuses  # all finished cleanly
    assert "awaiting_approval" in statuses  # high-risk actions wait for a human


def test_decision_body_is_validated():  # malformed decisions never reach the graph
    url = "/v1/incidents/INC-00000000/decision"  # any id: validation happens first
    assert client.post(url, json={"approver": "x", "decisions": {"a": "maybe"}}, headers=H).status_code == 422  # bad verdict
    assert client.post(url, json={"approver": "", "decisions": {}}, headers=H).status_code == 422  # empty approver
    assert client.post(url, json={"approver": "x", "decisions": {}}, headers=H).status_code == 409  # nothing pending


def test_knowledge_search():  # semantic search through the agent API
    # best match for an MFA fatigue query
    r = client.get("/v1/knowledge/search", params={"q": "MFA push bombing number matching", "k": 2}, headers=H)
    assert r.status_code == 200 and r.json()["results"][0]["id"].startswith("rb-password-spray-mfa-fatigue")  # right runbook


def _private_data_dir(monkeypatch, tmp_path):
    """A data dir for one test, seeded and embedded like a fresh start (the session's data dir stays untouched)."""
    from core import reset_all  # caches
    from core.bootstrap import ensure_ready  # seed + vectors

    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))  # private folder
    monkeypatch.setenv("VECTOR_DIR", str(tmp_path / "data" / "vectors"))  # vectors inside it
    reset_all()  # re-read the env
    ensure_ready()  # what start-up does
    return tmp_path / "data"  # the folder the test deletes


def test_deleted_data_dir_comes_back_while_running(monkeypatch, tmp_path):  # the next request repairs ai/data first
    from core import reset_all  # caches
    from core.bootstrap import missing  # completeness check

    data = _private_data_dir(monkeypatch, tmp_path)  # running service with its data
    try:  # always restore the caches below
        shutil.rmtree(data)  # the user deletes ai/data; the service keeps running
        r = client.get("/v1/knowledge/search", params={"q": "MFA push bombing number matching", "k": 1}, headers=H)  # a request
        assert r.status_code == 200 and r.json()["results"][0]["id"].startswith("rb-password-spray-mfa-fatigue")  # served
        assert missing() == [] and len(list((data / "knowledge").glob("*.md"))) == 10  # folder complete again
    finally:
        reset_all()  # caches


def test_background_check_recreates_without_requests(monkeypatch, tmp_path):  # nobody calls the service
    from core import reset_all  # caches
    from core.bootstrap import missing  # completeness check

    data = _private_data_dir(monkeypatch, tmp_path)  # running service with its data
    datawatch.start(0.1)  # FOLDER_CHECK_SECONDS=0.1
    try:  # always restore the caches below
        shutil.rmtree(data)  # deleted
        deadline = time.time() + 10  # generous for slow CI machines
        while missing() and time.time() < deadline:  # wait for the background thread
            time.sleep(0.05)  # short pause
        assert missing() == [] and (data / "vectors" / "knowledge.json").exists()  # recreated without a request
    finally:
        datawatch.stop()  # end the thread
        reset_all()  # caches


def test_lost_checkpoints_mark_paused_incidents(monkeypatch):  # paused graphs lived in the deleted database
    registry.reset()  # empty index
    registry.register("b1", {"incident_id": "INC-paused"})  # one incident ...
    registry._set("INC-paused", status="awaiting_approval")  # ... waiting for a human
    registry.register("b1", {"incident_id": "INC-done"})  # and one that finished
    registry._set("INC-done", status="closed")  # nothing pending
    monkeypatch.setattr(datawatch, "heal", lambda: {"missing": ["checkpoints.sqlite"], "checkpoints_reset": True})  # db lost
    datawatch.check()  # what the middleware / background thread run
    assert registry.get("INC-paused")["status"] == "error"  # can no longer be approved ...
    assert "checkpoints.sqlite was deleted" in registry.get("INC-paused")["error"]  # ... and the console says why
    assert registry.get("INC-done")["status"] == "closed"  # finished incidents are untouched
    registry.reset()  # clean up
