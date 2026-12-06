"""HTTP API: auth, detection, approval with the approver from the token, knowledge search, readiness."""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _h(user: str) -> dict:
    tok = client.post(f"/auth/dev-token?user={user}").json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_requires_auth():
    assert client.post("/a6/detect", json={}).status_code == 401


def test_only_admins_detect_and_decide():
    assert client.post("/a6/detect", json={"days": 14}, headers=_h("erin")).status_code == 403


def test_detect_approve_and_replay_protection():
    r = client.post("/a6/detect", json={"days": 14}, headers=_h("frank"))
    assert r.status_code == 200 and len(r.json()["incidents"]) == 4
    aitm = next(i for i in r.json()["incidents"] if "AiTM" in i["hypothesis"])["incident_id"]
    detail = client.get(f"/a6/incidents/{aitm}", headers=_h("erin")).json()  # read-only users may look
    pend = detail["pending"][0]["pending"]
    body = {"decisions": {pend[0]["action_id"]: "approve"}}
    done = client.post(f"/a6/incidents/{aitm}/decision", json=body, headers=_h("hemant"))
    assert done.status_code == 200
    by_id = {a["action_id"]: a for a in done.json()["actions"]}
    assert by_id[pend[0]["action_id"]]["approver"] == "hemant"  # from the token, not the body
    assert all(by_id[p["action_id"]]["status"] == "rejected" for p in pend[1:])  # silence = reject
    assert client.post(f"/a6/incidents/{aitm}/decision", json=body, headers=_h("hemant")).status_code == 409


def test_knowledge_search_endpoint():
    r = client.get("/a6/knowledge/search", params={"q": "MFA push bombing number matching", "k": 2}, headers=_h("erin"))
    assert r.status_code == 200 and r.json()["results"][0]["id"].startswith("rb-password-spray-mfa-fatigue")


def test_ready_reports_configuration_without_secrets():
    r = client.get("/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["config"]["vector_backend"] == "json" and body["checks"]["knowledge_chunks"] > 0
    assert "jwt_secret" not in str(body) and "llm_api_key" not in str(body)
