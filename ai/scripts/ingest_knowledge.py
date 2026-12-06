"""scripts/ingest_knowledge.py - build the "knowledge" collection from data/knowledge/*.md.

Purpose
    Load every markdown file (runbooks, MITRE technique notes, policy), split it into heading-aware chunks,
    embed the chunks with the configured EMBEDDING_PROVIDER and write them to the configured VECTOR_BACKEND.

        python -m scripts.ingest_knowledge              # add or update chunks
        python -m scripts.ingest_knowledge --force      # drop and rebuild (after changing EMBEDDING_* settings)
        python -m scripts.ingest_knowledge --if-needed  # rebuild only if empty or built by another model
                                                        # (start-all.sh runs this before starting the agent)

Outcome
    VECTOR_BACKEND=json  -> VECTOR_DIR/knowledge.json; data/vectors/knowledge.json (hash embeddings) is committed so
                            the offline profile works right after cloning; the Ollama .env uses data/vectors-ollama/
    VECTOR_BACKEND=mongo -> the "knowledge" collection in MONGO_DB plus its vector search index (waits until queryable)
    Prints {"collection", "backend", "chunks", "fingerprint", "embed_seconds", "count_in_store"}.

Used by
    tests/conftest.py (builds the test knowledge base), tests/test_knowledge.py (Mongo test),
    start-all.sh / start-all.ps1 (--if-needed before the agent starts), tasks.ps1/Makefile "ingest".

Uses
    core/chunking.py, core/embeddings.py, core/vectorstore, core/config.py, itdr/knowledge.py (collection name).
"""
from __future__ import annotations  # postponed annotations

import argparse  # --force / --if-needed flags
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


def needs_ingest() -> str | None:
    """Why the knowledge collection must be (re)built, or None when it is ready for the current embeddings."""
    store = get_store(KB)  # JSON file or MongoDB collection
    if store.count() == 0:  # never built (or emptied)
        return "collection is empty"  # build it
    stored = getattr(store, "stored_fingerprint", None)  # embeddings that built it
    if stored and stored != fingerprint():  # another embedding model or dimension
        return f"built with '{stored}', config is '{fingerprint()}'"  # rebuild it
    return None  # nothing to do


if __name__ == "__main__":  # python -m scripts.ingest_knowledge [--force | --if-needed]
    ap = argparse.ArgumentParser()  # command-line parser
    ap.add_argument("--force", action="store_true", help="drop the collection and rebuild it")  # rebuild flag
    # start-script mode
    ap.add_argument("--if-needed", action="store_true", help="rebuild only if empty or built by another model")
    a = ap.parse_args()  # parse options
    if a.if_needed:  # start-script mode
        reason = needs_ingest()  # empty or mismatched?
        if reason is None:  # already matches the configured embeddings
            print({"collection": KB, "ingest": "skipped", "reason": f"up to date ({fingerprint()})"})  # nothing to do
        else:  # (re)build with the configured embedding model
            print({"ingest": "rebuilding", "reason": reason})  # tell the log why
            print(ingest(force=True))  # rebuild and print the summary
    else:  # explicit run
        print(ingest(a.force))  # run and print the summary
