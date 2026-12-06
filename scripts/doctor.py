"""Check that the configured LLM, embeddings and vector store work.

    python -m scripts.doctor
"""
from __future__ import annotations

import time

from core.config import get_settings


def check(name: str, fn) -> bool:
    t0 = time.perf_counter()
    try:
        detail = fn()
        print(f"  OK    {name:<28} {detail}  ({(time.perf_counter() - t0) * 1000:.0f} ms)")
        return True
    except Exception as exc:  # report every failure, keep going
        print(f"  FAIL  {name:<28} {type(exc).__name__}: {str(exc)[:200]}")
        return False


def main() -> int:
    s = get_settings()
    print("Configuration:")
    for k, v in s.describe().items():
        print(f"  {k:<16} {v}")
    print("Checks:")
    from core.embeddings import fingerprint, get_embeddings
    from core.llm import ask
    from core.vectorstore import get_store
    from itdr.knowledge import KB, search_knowledge

    def embeddings_ok() -> str:
        n = len(get_embeddings().embed_query("token replay"))
        if n != s.embedding_dim:
            raise ValueError(f"model returns {n} dims but EMBEDDING_DIM={s.embedding_dim}; fix .env")
        return f"dim={n}"

    ok = check("chat model", lambda: ask("doctor", "Reply with the single word OK.", "ping")[:60])
    ok &= check("embeddings", embeddings_ok)
    ok &= check("vector store", lambda: f"{s.vector_backend}: {get_store(KB).count()} chunks, built with "
                f"{get_store(KB).stored_fingerprint}, config {fingerprint()}")
    ok &= check("knowledge search", lambda: search_knowledge("stolen session cookie replay", 1)[0]["id"])
    print("All good." if ok else "Some checks failed - see above. Common fix: python -m scripts.ingest_knowledge --force")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
