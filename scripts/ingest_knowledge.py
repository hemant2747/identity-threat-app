"""scripts/ingest_knowledge.py - build the "knowledge" collection from data/knowledge/*.md.

Purpose
    Load every markdown file (runbooks, MITRE technique notes, policy), split it into heading-aware chunks,
    embed the chunks with the configured EMBEDDING_PROVIDER and write them to the configured VECTOR_BACKEND.

        python -m scripts.ingest_knowledge            # add or update chunks
        python -m scripts.ingest_knowledge --force    # drop and rebuild (after changing EMBEDDING_* settings)

Outcome
    VECTOR_BACKEND=json  -> data/vectors/knowledge.json (commit it; the repo then works right after cloning)
    VECTOR_BACKEND=mongo -> the "knowledge" collection in MONGO_DB plus its vector search index (waits until queryable)
    Prints {"collection", "backend", "chunks", "fingerprint", "embed_seconds", "count_in_store"}.

Used by
    tests/conftest.py (builds the test knowledge base), tests/test_knowledge.py (Mongo test), tasks.ps1/Makefile "ingest".

Uses
    core/chunking.py, core/embeddings.py, core/vectorstore, core/config.py, itdr/knowledge.py (collection name).
"""
from __future__ import annotations  # postponed annotations

import argparse  # --force flag
import time  # embedding duration

from core.chunking import chunk_markdown, load_markdown  # markdown -> chunks
from core.config import get_settings  # DATA_DIR, VECTOR_BACKEND
from core.embeddings import fingerprint, get_embeddings  # embedding model and its fingerprint
from core.vectorstore import EmbeddingMismatch, Record, get_store  # store factory
from itdr.knowledge import KB  # collection name "knowledge"


def ingest(force: bool = False) -> dict:
    """Chunk, embed and store the knowledge base. Refuses to mix embedding spaces unless force=True."""
    s = get_settings()  # current configuration
    store = get_store(KB)  # JSON file or MongoDB collection
    stored = getattr(store, "stored_fingerprint", None)  # which embeddings built the existing data
    if stored and stored != fingerprint() and not force:  # different model: adding would mix vector spaces
        # stop: re-run with --force
        raise EmbeddingMismatch(f"'{KB}' was built with '{stored}', config is '{fingerprint()}'. Re-run with --force.")
    if force:  # rebuild requested
        store.reset()  # empty the collection; it adopts the current fingerprint
    chunks = []  # all chunks
    for path in sorted((s.data_dir / "knowledge").glob("*.md")):  # every knowledge file, in name order
        fm, body = load_markdown(path)  # front matter + body
        meta = {"title": fm.get("title", path.stem), "type": fm.get("type", "runbook"),  # metadata copied from the front matter
                "techniques": fm.get("techniques", []), "signals": fm.get("signals", []), "source": path.name}
        chunks += chunk_markdown(fm.get("id", path.stem), fm.get("title", ""), body, meta)  # heading-aware chunks
    t0 = time.perf_counter()  # start timer
    vectors = get_embeddings().embed_documents([c.text for c in chunks])  # one vector per chunk
    embed_s = time.perf_counter() - t0  # embedding time
    store.upsert([Record(c.id, c.text, c.metadata, v) for c, v in zip(chunks, vectors)])  # write (atomic for JSON)
    if hasattr(store, "ensure_indexes"):  # MongoDB store
        store.ensure_indexes()  # MongoDB: filter-field indexes + $vectorSearch index (waits until queryable)
    # summary printed by the CLI
    return {"collection": KB, "backend": s.vector_backend, "chunks": len(chunks), "fingerprint": fingerprint(),
            "embed_seconds": round(embed_s, 2), "count_in_store": store.count()}


if __name__ == "__main__":  # python -m scripts.ingest_knowledge [--force]
    ap = argparse.ArgumentParser()  # command-line parser
    ap.add_argument("--force", action="store_true", help="drop the collection and rebuild it")  # rebuild flag
    print(ingest(ap.parse_args().force))  # run and print the summary
