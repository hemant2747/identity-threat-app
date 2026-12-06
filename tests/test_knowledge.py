"""Knowledge agents: runbook retrieval, LangChain retriever adapter, incident memory, fail-open behaviour."""
from core.vectorstore.retriever import StoreRetriever
from itdr.correlation import Incident
from itdr.graph import pending_approvals, resume_response, run_detection, start_response
from itdr.knowledge import retrieve_playbooks, search_knowledge, similar_incidents

EXPECTED = {"Password spray": "rb-password-spray-mfa-fatigue", "AiTM": "rb-aitm-session-theft",
            "Illicit OAuth": "rb-illicit-oauth-consent", "Service principal": "rb-service-principal-persistence"}


def test_playbook_agent_puts_the_right_runbook_first():
    out = run_detection()
    for inc in out["incidents"]:
        want = next(v for k, v in EXPECTED.items() if inc["hypothesis"].startswith(k))
        top = retrieve_playbooks(Incident.model_validate(inc))
        assert top[0]["doc_id"] == want, (inc["hypothesis"], [t["doc_id"] for t in top])
        assert max(sum(t["doc_id"] == d for t in top) for d in {t["doc_id"] for t in top}) <= 2  # diversity cap


def test_langchain_retriever_adapter_filters_by_type():
    docs = StoreRetriever(collection="knowledge", k=3, filter={"type": "technique"}).invoke("session cookie replay")
    assert docs and all(d.metadata["type"] == "technique" for d in docs)
    assert search_knowledge("illicit consent malicious app", 1)[0]["id"].startswith("rb-illicit-oauth-consent")


def test_narrative_cites_the_knowledge_base():
    out = run_detection()
    inc = next(i for i in out["incidents"] if "AiTM" in i["hypothesis"])
    r = start_response(out["batch_id"], inc)
    assert "[kb:rb-aitm-session-theft#" in r["narrative"]
    assert pending_approvals(inc["incident_id"])[0]["runbooks"][0]["id"].startswith("rb-aitm-session-theft")


def test_closed_incidents_become_searchable_memory():
    out = run_detection()
    inc = next(i for i in out["incidents"] if "Service principal" in i["hypothesis"])
    start_response(out["batch_id"], inc)
    pend = pending_approvals(inc["incident_id"])[0]["pending"]
    resume_response(inc["incident_id"], "frank", {p["action_id"]: "approve" for p in pend})  # close -> remember
    again = run_detection()
    inc2 = next(i for i in again["incidents"] if "Service principal" in i["hypothesis"])
    sims = similar_incidents(Incident.model_validate(inc2))
    assert sims and sims[0]["incident_id"] == inc["incident_id"] and sims[0]["score"] > 0.9


def test_knowledge_agents_fail_open(monkeypatch):
    """A broken vector store must not stop containment."""
    import itdr.knowledge as kn

    def boom(*a, **k):
        raise ConnectionError("vector store down")

    monkeypatch.setattr(kn.StoreRetriever, "invoke", boom)
    out = run_detection()
    inc = next(i for i in out["incidents"] if "AiTM" in i["hypothesis"])
    r = start_response(out["batch_id"], inc)
    assert r["playbooks"] == []
    assert any(a["action"] == "revoke_sessions" and a["status"] == "dry_run" for a in r["actions"])


def test_same_agents_on_the_mongodb_backend(monkeypatch):
    """Flip VECTOR_BACKEND=mongo (mongomock here, Atlas Local in docker-compose): same ingest, same answers."""
    from core import reset_all
    from scripts.ingest_knowledge import ingest

    out = run_detection()
    aitm = Incident.model_validate(next(i for i in out["incidents"] if "AiTM" in i["hypothesis"]))
    json_top = [p["id"] for p in retrieve_playbooks(aitm)]
    for k, v in {"VECTOR_BACKEND": "mongo", "MONGO_URI": "mongomock://", "MONGO_VECTOR_MODE": "client",
                 "AUDIT_BACKEND": "mongo"}.items():
        monkeypatch.setenv(k, v)
    reset_all()
    try:
        assert ingest(force=True)["backend"] == "mongo"
        assert [p["id"] for p in retrieve_playbooks(aitm)] == json_top
        from core.audit import AuditLog

        log = AuditLog("mongo-unit")
        log.append("evt", {"i": 1})
        assert log.verify() == (True, None) and log.coll is not None
    finally:
        for k in ("VECTOR_BACKEND", "MONGO_URI", "MONGO_VECTOR_MODE", "AUDIT_BACKEND"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("VECTOR_BACKEND", "json")
        monkeypatch.setenv("AUDIT_BACKEND", "file")
        reset_all()
