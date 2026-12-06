"""scripts/ingest_knowledge.py - command line for building the "knowledge" collection from data/knowledge/*.md.

Purpose
    Load every markdown file (runbooks, MITRE technique notes, policy), split it into heading-aware chunks,
    embed the chunks with the configured EMBEDDING_PROVIDER and write them to the configured VECTOR_BACKEND.
    Before anything else it recreates ai/data/ from ai/seed/ if the folder (or a file in it) was deleted.
    The work itself is in core/bootstrap.py; this file is the command line around it.

        python -m scripts.ingest_knowledge              # seed data/, then add or update chunks
        python -m scripts.ingest_knowledge --force      # seed data/, then drop and rebuild (after changing EMBEDDING_*)
        python -m scripts.ingest_knowledge --if-needed  # seed data/, rebuild only if empty, built by another model,
                                                        # or the knowledge files changed (start-all runs this)

Outcome
    VECTOR_BACKEND=json  -> VECTOR_DIR/knowledge.json (data/vectors/ offline, data/vectors-ollama/ with the Ollama .env)
    VECTOR_BACKEND=mongo -> the "knowledge" collection in MONGO_DB plus its vector search index (waits until queryable)
    Prints what was restored from the seed and {"collection", "backend", "chunks", "fingerprint", "embed_seconds", ...}.

Used by
    start-all.sh / start-all.ps1 (--if-needed before the agent starts), ai/Dockerfile, tasks.ps1 / Makefile "ingest",
    tests/test_knowledge.py (Mongo test).

Uses
    core/bootstrap.py (ensure_data, ensure_ready, ingest).
"""
from __future__ import annotations  # postponed annotations

import argparse  # --force / --if-needed flags

from core.bootstrap import KNOWLEDGE as KB  # collection name "knowledge"
from core.bootstrap import ensure_data, ensure_ready, ingest, needs_ingest  # the implementation
from core.embeddings import fingerprint  # embedding fingerprint for the "skipped" message

__all__ = ["KB", "ingest", "needs_ingest"]  # kept importable from here for older callers and tests

if __name__ == "__main__":  # python -m scripts.ingest_knowledge [--force | --if-needed]
    ap = argparse.ArgumentParser()  # command-line parser
    ap.add_argument("--force", action="store_true", help="drop the collection and rebuild it")  # rebuild flag
    # start-script mode
    ap.add_argument("--if-needed", action="store_true", help="rebuild only if empty, built by another model, or changed")
    a = ap.parse_args()  # parse options
    if a.if_needed:  # start-script mode
        out = ensure_ready()  # seed data/ + rebuild if needed
        for note in out["seeded"]:  # files restored or updated from ai/seed/
            print({"data": note})  # one line each in logs/agent.log
        if out["ingest"] == "skipped":  # already matches the configured embeddings and files
            print({"collection": KB, "ingest": "skipped", "reason": f"up to date ({fingerprint()})"})  # nothing to do
        else:  # rebuilt
            print({"ingest": "rebuilt", "reason": out["reason"]})  # why
            print(out["ingest"])  # build summary
    else:  # explicit run
        for note in ensure_data():  # data/ folders and seed files first
            print({"data": note})  # what was restored
        print(ingest(a.force))  # run and print the summary
