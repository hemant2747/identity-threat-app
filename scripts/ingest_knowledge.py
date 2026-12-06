"""Build the knowledge collection from data/knowledge/*.md into the configured vector store.

    python -m scripts.ingest_knowledge            # add or update chunks
    python -m scripts.ingest_knowledge --force    # drop and rebuild (after changing EMBEDDING_* settings)

VECTOR_BACKEND=json  -> writes data/vectors/knowledge.json (commit it; the repo then works on clone)
VECTOR_BACKEND=mongo -> writes the MongoDB collection and creates the vector search index
"""
from __future__ import annotations

import argparse
import time

from core.chunking import chunk_markdown, load_markdown
from core.config import get_settings
from core.embeddings import fingerprint, get_embeddings
from core.vectorstore import EmbeddingMismatch, Record, get_store
from itdr.knowledge import KB


def ingest(force: bool = False) -> dict:
    s = get_settings()
    store = get_store(KB)
    stored = getattr(store, "stored_fingerprint", None)
    if stored and stored != fingerprint() and not force:
        raise EmbeddingMismatch(f"'{KB}' was built with '{stored}', config is '{fingerprint()}'. Re-run with --force.")
    if force:
        store.reset()
    chunks = []
    for path in sorted((s.data_dir / "knowledge").glob("*.md")):
        fm, body = load_markdown(path)
        meta = {"title": fm.get("title", path.stem), "type": fm.get("type", "runbook"),
                "techniques": fm.get("techniques", []), "signals": fm.get("signals", []), "source": path.name}
        chunks += chunk_markdown(fm.get("id", path.stem), fm.get("title", ""), body, meta)
    t0 = time.perf_counter()
    vectors = get_embeddings().embed_documents([c.text for c in chunks])
    embed_s = time.perf_counter() - t0
    store.upsert([Record(c.id, c.text, c.metadata, v) for c, v in zip(chunks, vectors)])
    if hasattr(store, "ensure_indexes"):
        store.ensure_indexes()  # MongoDB: filter-field indexes + $vectorSearch index (waits until queryable)
    return {"collection": KB, "backend": s.vector_backend, "chunks": len(chunks), "fingerprint": fingerprint(),
            "embed_seconds": round(embed_s, 2), "count_in_store": store.count()}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="drop the collection and rebuild it")
    print(ingest(ap.parse_args().force))
