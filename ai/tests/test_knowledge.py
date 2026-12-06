"""tests/test_knowledge.py - knowledge agents on the vector store: runbook RAG, LangChain retriever, memory, fail-open.

What each test proves
    test_playbook_agent_puts_the_right_runbook_first  each chain's runbook ranks first; at most 2 chunks per document
    test_langchain_retriever_adapter_filters_by_type  StoreRetriever honours metadata filters; search endpoint logic works
    test_narrative_cites_the_knowledge_base           the narrative cites [kb:...] and the approval payload lists runbooks
    test_closed_incidents_become_searchable_memory    closing an incident stores it; the next run finds it as similar
    test_knowledge_agents_fail_open                   a broken vector store never stops containment
    test_same_agents_on_the_mongodb_backend           VECTOR_BACKEND=mongo (mongomock) gives the same results; audit in Mongo

Covers
    itdr/knowledge.py, core/vectorstore/retriever.py, json_store.py, mongo_store.py, itdr/graph.py, core/audit.py,
    scripts/ingest_knowledge.py.
"""
from core.vectorstore.retriever import StoreRetriever  # LangChain retriever over our store
from itdr.correlation import Incident  # incident model
from itdr.graph import pending_approvals, resume_response, run_detection, start_response  # graph entry points
from itdr.knowledge import retrieve_playbooks, search_knowledge, similar_incidents  # the agents under test

# hypothesis prefix -> runbook doc id the playbook agent must rank first
EXPECTED = {"Password spray": "rb-password-spray-mfa-fatigue", "AiTM": "rb-aitm-session-theft",
            "Illicit OAuth": "rb-illicit-oauth-consent", "Service principal": "rb-service-principal-persistence"}


def test_playbook_agent_puts_the_right_runbook_first():  # playbook agent ranks the expected runbook first
    out = run_detection()  # detect
    for inc in out["incidents"]:  # each standard chain
        want = next(v for k, v in EXPECTED.items() if inc["hypothesis"].startswith(k))  # expected runbook for this hypothesis
        top = retrieve_playbooks(Incident.model_validate(inc))  # playbook agent output
        assert top[0]["doc_id"] == want, (inc["hypothesis"], [t["doc_id"] for t in top])  # right runbook on top
        assert max(sum(t["doc_id"] == d for t in top) for d in {t["doc_id"] for t in top}) <= 2  # diversity cap


def test_langchain_retriever_adapter_filters_by_type():  # LangChain retriever honours metadata filters
    # only technique notes
    docs = StoreRetriever(collection="knowledge", k=3, filter={"type": "technique"}).invoke("session cookie replay")
    assert docs and all(d.metadata["type"] == "technique" for d in docs)  # only technique notes returned
    # semantic search finds the consent runbook
    assert search_knowledge("illicit consent malicious app", 1)[0]["id"].startswith("rb-illicit-oauth-consent")


def test_narrative_cites_the_knowledge_base():  # narrative cites [kb:...] sources
    out = run_detection()  # detect
    inc = next(i for i in out["incidents"] if "AiTM" in i["hypothesis"])  # the AiTM incident
    r = start_response(out["batch_id"], inc)  # run the response graph
    assert "[kb:rb-aitm-session-theft#" in r["narrative"]  # citation from the vector store
    assert pending_approvals(inc["incident_id"])[0]["runbooks"][0]["id"].startswith("rb-aitm-session-theft")  # shown to approvers


def test_closed_incidents_become_searchable_memory():  # closed incidents feed the memory collection
    out = run_detection()  # detect
    inc = next(i for i in out["incidents"] if "Service principal" in i["hypothesis"])  # the service principal incident
    start_response(out["batch_id"], inc)  # run the response graph
    pend = pending_approvals(inc["incident_id"])[0]["pending"]  # actions waiting for approval
    resume_response(inc["incident_id"], "frank", {p["action_id"]: "approve" for p in pend})  # close -> remember
    again = run_detection()  # same synthetic tenant again
    inc2 = next(i for i in again["incidents"] if "Service principal" in i["hypothesis"])  # same incident in the new run
    sims = similar_incidents(Incident.model_validate(inc2))  # memory agent search
    assert sims and sims[0]["incident_id"] == inc["incident_id"] and sims[0]["score"] > 0.9  # found the earlier one


def test_knowledge_agents_fail_open(monkeypatch):
    """A broken vector store must not stop containment."""
    import itdr.knowledge as kn  # module to patch

    def boom(*a, **k):  # fake failure
        raise ConnectionError("vector store down")  # simulate an outage

    monkeypatch.setattr(kn.StoreRetriever, "invoke", boom)  # every retrieval now fails
    out = run_detection()  # detect
    inc = next(i for i in out["incidents"] if "AiTM" in i["hypothesis"])  # the AiTM incident
    r = start_response(out["batch_id"], inc)  # response still runs
    assert r["playbooks"] == []  # no runbooks...
    assert any(a["action"] == "revoke_sessions" and a["status"] == "dry_run" for a in r["actions"])  # ...but containment ran


def test_same_agents_on_the_mongodb_backend(monkeypatch):
    """Flip VECTOR_BACKEND=mongo (mongomock here, Atlas Local in docker-compose): same ingest, same answers."""
    from core import reset_all  # cache reset helper
    from scripts.ingest_knowledge import ingest  # knowledge ingestion

    out = run_detection()  # detect
    aitm = Incident.model_validate(next(i for i in out["incidents"] if "AiTM" in i["hypothesis"]))  # the AiTM incident
    json_top = [p["id"] for p in retrieve_playbooks(aitm)]  # ranking from the JSON backend
    for k, v in {"VECTOR_BACKEND": "mongo", "MONGO_URI": "mongomock://", "MONGO_VECTOR_MODE": "client",  # mongomock settings
                 "AUDIT_BACKEND": "mongo"}.items():
        monkeypatch.setenv(k, v)  # set for this test only
    reset_all()  # rebuild stores/settings for the new backend
    try:  # always restore afterwards
        assert ingest(force=True)["backend"] == "mongo"  # ingest into MongoDB
        assert [p["id"] for p in retrieve_playbooks(aitm)] == json_top  # identical ranking on MongoDB
        from core.audit import AuditLog  # audit log class

        log = AuditLog("mongo-unit")  # separate stream for the test
        log.append("evt", {"i": 1})  # one entry
        assert log.verify() == (True, None) and log.coll is not None  # audit chain stored in MongoDB
    finally:
        for k in ("VECTOR_BACKEND", "MONGO_URI", "MONGO_VECTOR_MODE", "AUDIT_BACKEND"):  # remove the overrides
            monkeypatch.delenv(k, raising=False)  # missing is fine
        monkeypatch.setenv("VECTOR_BACKEND", "json")  # back to the JSON backend for the following tests
        monkeypatch.setenv("AUDIT_BACKEND", "file")  # file audit for the next tests
        reset_all()  # rebuild for the JSON backend
