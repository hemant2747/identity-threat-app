"""tests/test_api.py - HTTP API: auth, detection, approvals (approver from the token), knowledge search, readiness.

What each test proves
    test_requires_auth                            no token -> 401
    test_only_admins_detect_and_decide            read-only user -> 403 on detection
    test_detect_approve_and_replay_protection     4 incidents; approver recorded = token user; silence rejects; replay -> 409
    test_knowledge_search_endpoint                /a6/knowledge/search returns the MFA fatigue runbook first
    test_ready_reports_configuration_without_secrets   /ready shows backends and chunk count, never secrets

Covers
    app/main.py, app/auth.py, itdr/api.py (through FastAPI's TestClient, no server needed).
"""
from fastapi.testclient import TestClient  # calls the app in-process

from app.main import app  # the FastAPI application

client = TestClient(app)  # one in-process client for all tests


def _h(user: str) -> dict:
    """Authorization header with a dev token for a user from data/users.json."""
    tok = client.post(f"/auth/dev-token?user={user}").json()["access_token"]  # dev token for this user
    return {"Authorization": f"Bearer {tok}"}  # header dict


def test_requires_auth():  # no token
    assert client.post("/a6/detect", json={}).status_code == 401  # unauthorised


def test_only_admins_detect_and_decide():  # non-admin
    assert client.post("/a6/detect", json={"days": 14}, headers=_h("erin")).status_code == 403  # erin is read-only


def test_detect_approve_and_replay_protection():  # full approval flow over HTTP
    r = client.post("/a6/detect", json={"days": 14}, headers=_h("frank"))  # admin runs detection
    assert r.status_code == 200 and len(r.json()["incidents"]) == 4  # the four standard chains
    aitm = next(i for i in r.json()["incidents"] if "AiTM" in i["hypothesis"])["incident_id"]  # the AiTM incident
    detail = client.get(f"/a6/incidents/{aitm}", headers=_h("erin")).json()  # read-only users may look
    pend = detail["pending"][0]["pending"]  # actions waiting for a human
    body = {"decisions": {pend[0]["action_id"]: "approve"}}  # approve only the first pending action
    done = client.post(f"/a6/incidents/{aitm}/decision", json=body, headers=_h("hemant"))  # a different admin decides
    assert done.status_code == 200  # accepted
    by_id = {a["action_id"]: a for a in done.json()["actions"]}  # action id -> action
    assert by_id[pend[0]["action_id"]]["approver"] == "hemant"  # from the token, not the body
    assert all(by_id[p["action_id"]]["status"] == "rejected" for p in pend[1:])  # silence = reject
    assert client.post(f"/a6/incidents/{aitm}/decision", json=body, headers=_h("hemant")).status_code == 409  # no replay


def test_knowledge_search_endpoint():  # semantic search
    # query about MFA push bombing
    r = client.get("/a6/knowledge/search", params={"q": "MFA push bombing number matching", "k": 2}, headers=_h("erin"))
    # the MFA fatigue runbook ranks first
    assert r.status_code == 200 and r.json()["results"][0]["id"].startswith("rb-password-spray-mfa-fatigue")


def test_ready_reports_configuration_without_secrets():  # readiness probe
    r = client.get("/ready")  # no token needed
    assert r.status_code == 200  # ready: knowledge present, embeddings match
    body = r.json()  # response body
    assert body["config"]["vector_backend"] == "json" and body["checks"]["knowledge_chunks"] > 0  # backend shown, chunks present
    assert "jwt_secret" not in str(body) and "llm_api_key" not in str(body)  # never expose secrets
