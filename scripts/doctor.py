"""scripts/doctor.py - check that the configured LLM, embeddings and vector store actually work.

Purpose
    The first thing to run after switching a profile (.\\tasks.ps1 env ollama-json) or editing .env.

        python -m scripts.doctor

Outcome
    Prints the active configuration (no secrets) and one OK/FAIL line per check:
        chat model        one tiny request to the model
        embeddings        vector length equals EMBEDDING_DIM
        vector store      how many chunks, and which embeddings built them vs the current config
        knowledge search  a real query returns a runbook
    Exit code 0 if everything passed, 1 otherwise (usable in scripts and CI).

Used by
    You, and tasks.ps1 / Makefile "doctor".

Uses
    core/config.py, core/llm.py (ask), core/embeddings.py, core/vectorstore, itdr/knowledge.py.
"""
from __future__ import annotations  # postponed annotations

import time  # per-check duration

from core.config import get_settings  # configuration summary


def check(name: str, fn) -> bool:
    """Run one check, print OK with its detail or FAIL with the error, and return success."""
    t0 = time.perf_counter()  # start timer
    try:  # the check may raise
        detail = fn()  # run it
        print(f"  OK    {name:<28} {detail}  ({(time.perf_counter() - t0) * 1000:.0f} ms)")  # success line
        return True  # passed
    except Exception as exc:  # report every failure, keep going with the next check
        print(f"  FAIL  {name:<28} {type(exc).__name__}: {str(exc)[:200]}")  # failure line with the error
        return False  # failed


def main() -> int:  # entry point; returns the exit code
    s = get_settings()  # fails here with a clear message if .env is invalid (e.g. missing API key)
    print("Configuration:")  # section header
    for k, v in s.describe().items():  # each summary item
        print(f"  {k:<16} {v}")  # aligned output
    print("Checks:")  # section header
    # imported after printing the configuration, so a broken optional package still shows the config first
    from core.embeddings import fingerprint, get_embeddings
    from core.llm import ask  # one-shot model call
    from core.vectorstore import get_store  # store factory
    from itdr.knowledge import KB, search_knowledge  # collection name and search

    def embeddings_ok() -> str:
        """The model's vector length must equal EMBEDDING_DIM, or the stores will refuse the vectors."""
        n = len(get_embeddings().embed_query("token replay"))  # embed a short query
        if n != s.embedding_dim:  # wrong size
            raise ValueError(f"model returns {n} dims but EMBEDDING_DIM={s.embedding_dim}; fix .env")  # explain the fix
        return f"dim={n}"  # detail for the OK line

    ok = check("chat model", lambda: ask("doctor", "Reply with the single word OK.", "ping")[:60])  # round trip to the LLM
    ok &= check("embeddings", embeddings_ok)  # embedding size check
    ok &= check("vector store", lambda: f"{s.vector_backend}: {get_store(KB).count()} chunks, built with "
                f"{get_store(KB).stored_fingerprint}, config {fingerprint()}")  # mismatch here = run ingest --force
    ok &= check("knowledge search", lambda: search_knowledge("stolen session cookie replay", 1)[0]["id"])  # end-to-end RAG
    # overall verdict
    print("All good." if ok else "Some checks failed - see above. Common fix: python -m scripts.ingest_knowledge --force")
    return 0 if ok else 1  # 0 = all passed


if __name__ == "__main__":  # python -m scripts.doctor
    raise SystemExit(main())  # exit with the code
