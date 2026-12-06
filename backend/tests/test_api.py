"""tests/test_api.py - the backend: authentication, roles, forwarding to the agent, error translation.

What each test proves
    test_requires_auth                         no token -> 401 (the agent is never called)
    test_only_admins_detect_and_decide         read-only user -> 403 on detection and decisions
    test_detect_forwards_token_and_request_id  the agent receives X-Service-Token and the caller's x-request-id
    test_approver_comes_from_the_token         a body "approver" is ignored; the token user is sent; replay -> 409
    test_agent_errors_are_translated           404 passes through; agent down -> 503; agent 5xx -> 502;
                                               service-token mismatch -> 502 (not a user 401)
    test_dev_users_and_me                      sign-in list has no secrets; /auth/me shows roles and is_admin
    test_ready_includes_the_agent              /ready reports both services, never secrets
    test_knowledge_search_validates_input      too-short queries never reach the agent (422)
    test_deleted_data_dir_is_recreated         backend/data deleted while running: sign-in still works
    test_deleted_data_dir_comes_back_on_any_request  any request (not only a sign-in) copies it back first
    test_background_check_recreates_data       the FOLDER_CHECK_SECONDS thread restores it with no request at all

Covers
    app/main.py, app/routes.py, app/auth.py, app/agent_client.py, app/config.py, app/bootstrap.py, app/datawatch.py.
"""
import asyncio  # run the async client directly
import json  # parse recorded bodies

import httpx  # failing transport
import pytest  # raises
from fastapi import HTTPException  # expected error type
from fastapi.testclient import TestClient  # in-process HTTP client

from app import agent_client  # the client under test
from app.main import app  # the backend
from conftest import CALLS  # what the fake agent received

client = TestClient(app)  # one client for all tests


def _h(user: str) -> dict:
    """Authorization header with a dev token for a user from data/users.json."""
    tok = client.post(f"/auth/dev-token?user={user}").json()["access_token"]  # dev token
    return {"Authorization": f"Bearer {tok}"}  # header dict


def test_requires_auth():  # no token
    assert client.post("/a6/detect", json={}).status_code == 401  # unauthorised
    assert client.get("/a6/incidents").status_code == 401  # reads need a token too
    assert CALLS == []  # the agent was never called


def test_only_admins_detect_and_decide():  # erin is read-only
    assert client.post("/a6/detect", json={"days": 14}, headers=_h("erin")).status_code == 403  # no detection
    body = {"decisions": {"a1": "approve"}}  # a decision
    assert client.post("/a6/incidents/INC-1/decision", json=body, headers=_h("erin")).status_code == 403  # no approvals
    assert CALLS == []  # refused before reaching the agent


def test_detect_forwards_token_and_request_id():  # what the agent receives
    r = client.post("/a6/detect", json={"days": 7}, headers=_h("frank") | {"x-request-id": "rid-test-1"})  # admin
    assert r.status_code == 200 and r.headers["x-request-id"] == "rid-test-1"  # id echoed back
    call = CALLS[-1]  # the agent call
    assert call["path"] == "/v1/detect" and call["headers"]["x-service-token"] == "test-service-token"  # secret sent
    assert call["headers"]["x-request-id"] == "rid-test-1"  # same id in both logs
    assert json.loads(call["body"])["days"] == 7  # body forwarded
    assert "authorization" not in call["headers"]  # the user's token is not passed on to the agent


def test_approver_comes_from_the_token():  # no impersonation through the body
    client.post("/a6/detect", json={}, headers=_h("frank"))  # creates INC-1 with two pending actions
    body = {"decisions": {"a1": "approve"}, "approver": "mallory"}  # tries to set the approver
    r = client.post("/a6/incidents/INC-1/decision", json=body, headers=_h("hemant"))  # a different admin decides
    assert r.status_code == 200  # accepted
    sent = json.loads(CALLS[-1]["body"])  # what the agent received
    assert sent["approver"] == "hemant"  # from the token; "mallory" was dropped
    acts = {a["action_id"]: a for a in r.json()["actions"]}  # result per action
    assert acts["a1"]["status"] == "approved" and acts["a2"]["status"] == "rejected"  # silence = reject
    assert client.post("/a6/incidents/INC-1/decision", json=body, headers=_h("hemant")).status_code == 409  # replay
    bad = {"decisions": {"a1": "maybe"}}  # not a verdict
    assert client.post("/a6/incidents/INC-1/decision", json=bad, headers=_h("hemant")).status_code == 422  # validated


def test_agent_errors_are_translated(monkeypatch):  # the frontend gets meaningful codes
    assert client.get("/a6/incidents/NOPE", headers=_h("erin")).status_code == 404  # agent 404 passes through
    with pytest.raises(HTTPException) as e:  # agent 5xx
        asyncio.run(agent_client.call("GET", "/v1/boom", "rid"))  # crashes on the fake
    assert e.value.status_code == 502  # bad gateway

    def refuse(request):  # simulates a stopped agent service
        raise httpx.ConnectError("connection refused")  # what httpx raises when nothing listens

    agent_client.use_transport(httpx.MockTransport(refuse))  # agent "down"
    r = client.get("/a6/incidents", headers=_h("erin"))  # any agent call
    assert r.status_code == 503 and "agent service unavailable" in r.json()["detail"]  # clear message

    from app.config import get_settings  # settings cache
    from conftest import FAKE_AGENT  # the fake agent

    monkeypatch.setenv("AGENT_SERVICE_TOKEN", "a-different-token")  # backend and agent disagree
    get_settings.cache_clear()  # re-read
    agent_client.use_transport(httpx.ASGITransport(app=FAKE_AGENT))  # agent "up" again
    r = client.get("/a6/incidents/INC-1", headers=_h("erin"))  # the agent answers 401 to the backend
    assert r.status_code == 502 and "tokens do not match" in r.json()["detail"]  # configuration error, not the user's


def test_dev_users_and_me():  # sign-in page and current user
    users = client.get("/auth/dev-users").json()["users"]  # the list
    assert {u["id"] for u in users} == {"frank", "hemant", "erin"}  # from data/users.json
    assert all(set(u) == {"id", "title", "roles"} for u in users)  # nothing else
    me = client.get("/auth/me", headers=_h("erin")).json()  # read-only user
    assert me["id"] == "erin" and me["is_admin"] is False  # not an admin
    assert client.get("/auth/me", headers=_h("frank")).json()["is_admin"] is True  # admin


def test_ready_includes_the_agent():  # readiness of both services
    r = client.get("/ready")  # no token needed
    assert r.status_code == 200 and r.json()["agent"]["ready"] is True  # agent ready
    assert r.json()["backend"]["service_token_set"] is True and "test-service-token" not in r.text  # never the secret


def test_knowledge_search_validates_input():  # validation before forwarding
    assert client.get("/a6/knowledge/search", params={"q": "ab"}, headers=_h("erin")).status_code == 422  # too short
    r = client.get("/a6/knowledge/search", params={"q": "token replay", "k": 1}, headers=_h("erin"))  # valid
    assert r.status_code == 200 and CALLS[-1]["query"] == {"q": "token replay", "k": "1"}  # forwarded, no "type"


def test_deleted_data_dir_is_recreated(monkeypatch, tmp_path):  # rm -rf backend/data -> sign-in still works
    import shutil  # delete like the user would

    from app.config import get_settings  # settings cache

    data = tmp_path / "data"  # a private data folder for this test
    monkeypatch.setenv("USERS_FILE", str(data / "users.json"))  # point the backend at it
    get_settings.cache_clear()  # re-read env
    try:  # always restore the caches below
        assert client.get("/auth/dev-users").status_code == 200  # first use creates it from backend/seed/
        assert (data / "users.json").exists() and (data / "README.md").exists()  # folder has its data
        shutil.rmtree(data)  # deleted while the backend is running
        users = client.get("/auth/dev-users").json()["users"]  # next sign-in page load
        assert {u["id"] for u in users} == {"frank", "hemant", "erin"}  # recreated with the test users
        assert client.post("/auth/dev-token?user=frank").status_code == 200  # and sign-in works
    finally:
        monkeypatch.delenv("USERS_FILE")  # back to the default
        get_settings.cache_clear()  # re-read env


def test_deleted_data_dir_comes_back_on_any_request(monkeypatch, tmp_path):  # e.g. the console asking who is signed in
    from app.bootstrap import missing  # completeness check
    from app.config import get_settings  # settings cache

    headers = _h("erin")  # signed in before the delete
    data = tmp_path / "data"  # a private data folder for this test
    monkeypatch.setenv("USERS_FILE", str(data / "users.json"))  # point the backend at it
    get_settings.cache_clear()  # re-read env
    try:  # always restore the caches below
        client.get("/health")  # /health never repairs: the folder does not exist yet
        assert not data.exists()  # still missing
        assert client.get("/auth/me", headers=headers).json()["id"] == "erin"  # any other request ...
        assert missing() == [] and (data / "users.json").exists()  # ... copied it back first
    finally:
        monkeypatch.delenv("USERS_FILE")  # back to the default
        get_settings.cache_clear()  # re-read env


def test_background_check_recreates_data(monkeypatch, tmp_path):  # nobody uses the backend
    import shutil  # delete like the user would
    import time  # polling

    from app import datawatch  # background check
    from app.bootstrap import ensure_data, missing  # seed copy, completeness check
    from app.config import get_settings  # settings cache

    data = tmp_path / "data"  # a private data folder for this test
    monkeypatch.setenv("USERS_FILE", str(data / "users.json"))  # point the backend at it
    get_settings.cache_clear()  # re-read env
    ensure_data()  # start-up copy
    datawatch.start(0.1)  # FOLDER_CHECK_SECONDS=0.1
    try:  # always restore the caches below
        shutil.rmtree(data)  # deleted
        deadline = time.time() + 10  # generous for slow CI machines
        while missing() and time.time() < deadline:  # wait for the background thread
            time.sleep(0.05)  # short pause
        assert missing() == [] and (data / "users.json").exists()  # recreated without a request
    finally:
        datawatch.stop()  # end the thread
        monkeypatch.delenv("USERS_FILE")  # back to the default
        get_settings.cache_clear()  # re-read env
