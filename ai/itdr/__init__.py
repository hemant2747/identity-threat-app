"""itdr/ - the A6 identity threat detection and response agents.

Pipeline (file -> role):
    generator.py       synthetic Entra ID + Okta telemetry with labelled attack chains
    normalize.py       ingestion agent: vendor records -> one Event schema
    detectors.py       eight deterministic detector agents -> Signals
    correlation.py     correlation agent (Signals -> Incidents), forensics agent, LLM narrative agent
    identity_graph.py  attack-path agent over the identity graph
    knowledge.py       playbook agent (runbook RAG) and memory agent (similar incidents) on the vector store
    response.py        response agent: risk-tiered containment plan + guarded executor
    graph.py           the LangGraph detection and response graphs that run all of the above
    api.py             FastAPI routes under /a6
    evaluate.py        quality, false-positive, gating, latency and retrieval metrics
"""
