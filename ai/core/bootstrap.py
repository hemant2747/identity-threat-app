"""core/bootstrap.py - recreate ai/data/ from ai/seed/ and keep the knowledge vectors up to date.

Purpose
    ai/data/ is a working folder: you can delete it at any time. Everything in it is either copied from the
    committed seed (ai/seed/) or generated from it:

        ai/seed/README.md            -> ai/data/README.md
        ai/seed/knowledge/*.md       -> ai/data/knowledge/*.md      (the RAG corpus; add your own files here)
        (generated)                  -> ai/data/vectors*/knowledge.json, incident_memory.json
        (generated)                  -> ai/data/audit/, eval/, checkpoints.sqlite

    ensure_data() copies seed files into DATA_DIR without ever overwriting your edits:
        missing in data/                         -> copied
        same as the seed                         -> nothing to do
        unchanged since copied, seed has changed -> updated to the new seed version (a git pull brought a new runbook)
        edited by you                            -> kept as is
    It remembers what it copied in DATA_DIR/.seed-state.json (relative path -> SHA-256 of the copied seed file).

    needs_ingest() / ingest() rebuild the knowledge collection when it is empty, was built with other embeddings, or
    the knowledge markdown changed since the last build (DATA_DIR/.ingest-state.json keeps a hash of the files
    per vector backend + location + embedding fingerprint).

Outcome
    ensure_data()      -> list of notes ("restored knowledge/rb-aitm-session-theft.md", ...)
    needs_ingest()     -> None, or the reason the vectors must be rebuilt
    ingest(force)      -> summary dict of a build
    ensure_ready()     -> {"seeded": [...], "ingest": "skipped" | summary}   (both steps; what start-up calls)

Used by
    agent_api/main.py (start-up), scripts/ingest_knowledge.py (CLI, run by start-all before the agent starts),
    scripts/demo.py, itdr/evaluate.py, tests/conftest.py, ai/Dockerfile (through the ingest CLI).

Uses
    core/config.py (DATA_DIR, VECTOR_BACKEND, VECTOR_DIR, MONGO_DB), core/chunking.py, core/embeddings.py,
    core/vectorstore/ (store factory).

Tested by
    tests/test_platform.py (test_deleted_data_dir_is_rebuilt_from_seed, test_seed_sync_keeps_edits_and_applies_updates).
"""
from __future__ import annotations  # postponed annotations

import hashlib  # file fingerprints
import json  # state files
import logging  # notes in logs/agent.log
import os  # atomic replace
import shutil  # copy seed files
import threading  # one bootstrap at a time
import time  # embedding duration
from pathlib import Path  # file-system paths

from .chunking import chunk_markdown, load_markdown  # markdown -> chunks
from .config import ROOT, get_settings  # ai/ folder, DATA_DIR, VECTOR_* settings
from .embeddings import fingerprint, get_embeddings  # embedding model and its fingerprint
from .vectorstore import EmbeddingMismatch, Record, get_store  # store factory

log = logging.getLogger(__name__)  # logger "core.bootstrap"
SEED = ROOT / "seed"  # committed source of ai/data/
KNOWLEDGE = "knowledge"  # collection with runbooks / technique notes / policy
_LOCK = threading.Lock()  # the API start-up and a script must not seed the same folder at once


def _sha(path: Path) -> str:
    """SHA-256 of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()  # content fingerprint


def _read_json(path: Path) -> dict:
    """A small JSON state file, or {} when missing or unreadable."""
    try:  # folder may be gone
        return json.loads(path.read_text(encoding="utf-8"))  # parsed state
    except (OSError, ValueError):  # missing (folder deleted) or half-written
        return {}  # start fresh


def _write_json(path: Path, data: dict) -> None:
    """Write a state file atomically (temp file + replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)  # the folder may have been deleted
    tmp = path.with_suffix(path.suffix + ".tmp")  # temp file next to it
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")  # full content
    os.replace(tmp, path)  # atomic on Windows and Linux


def ensure_data() -> list[str]:
    """Create DATA_DIR (and VECTOR_DIR, audit/) and copy seed files that are missing or outdated. Returns notes."""
    s = get_settings()  # current configuration
    data = Path(s.data_dir)  # ai/data unless DATA_DIR says otherwise
    notes: list[str] = []  # what changed, for the log
    with _LOCK:  # one seeding at a time in this process
        for d in (data, data / "knowledge", data / "audit", Path(s.vector_dir)):  # folders the agents write to
            d.mkdir(parents=True, exist_ok=True)  # recreate after a delete
        state_file = data / ".seed-state.json"  # what was copied, and which seed version
        state = _read_json(state_file)  # {} after a delete
        for src in sorted(p for p in SEED.rglob("*") if p.is_file()):  # every seed file
            rel = src.relative_to(SEED).as_posix()  # e.g. "knowledge/rb-aitm-session-theft.md"
            dst = data / rel  # where it belongs in data/
            seed_sha = _sha(src)  # current seed version
            if not dst.exists():  # deleted (or first run)
                dst.parent.mkdir(parents=True, exist_ok=True)  # sub-folder may be gone too
                shutil.copyfile(src, dst)  # restore it
                state[rel] = seed_sha  # remember the version we copied
                notes.append(f"restored {rel}")  # report
                continue  # next file
            cur = _sha(dst)  # what is in data/ now
            if cur == seed_sha:  # identical to the seed
                state[rel] = seed_sha  # in sync
            elif state.get(rel) == cur:  # untouched since we copied it, but the seed has a new version
                shutil.copyfile(src, dst)  # take the new seed version
                state[rel] = seed_sha  # remember it
                notes.append(f"updated {rel} from the seed")  # report
            # else: you edited it - keep your version
        _write_json(state_file, state)  # save the copy record
    for n in notes:  # one line per change in logs/agent.log
        log.info("data: %s", n)  # logs/agent.log
    return notes  # for scripts and tests


def _knowledge_files() -> list[Path]:
    """The markdown files the knowledge collection is built from, in name order."""
    return sorted((Path(get_settings().data_dir) / "knowledge").glob("*.md"))  # data/knowledge/*.md


def _knowledge_hash() -> str:
    """One hash over the names and contents of all knowledge files (changes when any file changes)."""
    h = hashlib.sha256()  # running hash
    for p in _knowledge_files():  # in name order
        h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")  # name and content
    return h.hexdigest()  # combined fingerprint


def _ingest_key() -> str:
    """Which build the state refers to: backend + location + embeddings."""
    s = get_settings()  # current configuration
    where = str(Path(s.vector_dir).resolve()) if s.vector_backend == "json" else f"{s.mongo_uri}/{s.mongo_db}"  # store location
    return f"{s.vector_backend}|{where}|{fingerprint()}"  # one entry per vector store and embedding model


def needs_ingest() -> str | None:
    """Why the knowledge collection must be (re)built, or None when it is up to date."""
    store = get_store(KNOWLEDGE)  # JSON file or MongoDB collection
    if store.count() == 0:  # never built, or its folder was deleted
        return "collection is empty"  # build it
    stored = getattr(store, "stored_fingerprint", None)  # embeddings that built it
    if stored and stored != fingerprint():  # another embedding model or dimension
        return f"built with '{stored}', config is '{fingerprint()}'"  # rebuild it
    state = _read_json(Path(get_settings().data_dir) / ".ingest-state.json")  # last build per store
    if state.get(_ingest_key()) != _knowledge_hash():  # files added, edited or removed since the last build
        return "knowledge files changed since the last build"  # rebuild it
    return None  # nothing to do


def ingest(force: bool = False) -> dict:
    """Chunk, embed and store data/knowledge/*.md. Refuses to mix embedding spaces unless force=True."""
    s = get_settings()  # current configuration
    store = get_store(KNOWLEDGE)  # JSON file or MongoDB collection
    stored = getattr(store, "stored_fingerprint", None)  # which embeddings built the existing data
    if stored and stored != fingerprint() and not force:  # different model: adding would mix vector spaces
        # stop: re-run with --force
        raise EmbeddingMismatch(f"'{KNOWLEDGE}' was built with '{stored}', config is '{fingerprint()}'. Re-run with --force.")
    if force:  # rebuild requested
        store.reset()  # empty the collection; it adopts the current fingerprint
    chunks = []  # all chunks
    for path in _knowledge_files():  # every knowledge file, in name order
        fm, body = load_markdown(path)  # front matter + body
        meta = {"title": fm.get("title", path.stem), "type": fm.get("type", "runbook"),  # metadata from the front matter
                "techniques": fm.get("techniques", []), "signals": fm.get("signals", []), "source": path.name}
        chunks += chunk_markdown(fm.get("id", path.stem), fm.get("title", ""), body, meta)  # heading-aware chunks
    t0 = time.perf_counter()  # start timer
    vectors = get_embeddings().embed_documents([c.text for c in chunks]) if chunks else []  # one vector per chunk
    embed_s = time.perf_counter() - t0  # embedding time
    store.upsert([Record(c.id, c.text, c.metadata, v) for c, v in zip(chunks, vectors)])  # write (atomic for JSON)
    if hasattr(store, "ensure_indexes"):  # MongoDB store
        store.ensure_indexes()  # filter-field indexes + $vectorSearch index (waits until queryable)
    state_file = Path(s.data_dir) / ".ingest-state.json"  # last build per store
    state = _read_json(state_file)  # previous builds
    state[_ingest_key()] = _knowledge_hash()  # this build is current for these files
    _write_json(state_file, state)  # save
    return {"collection": KNOWLEDGE, "backend": s.vector_backend, "chunks": len(chunks), "fingerprint": fingerprint(),
            "embed_seconds": round(embed_s, 2), "count_in_store": store.count()}  # summary


def ensure_ready() -> dict:
    """Seed ai/data/ and rebuild the knowledge vectors if needed - what every entry point calls first."""
    seeded = ensure_data()  # folders + seed files
    reason = needs_ingest()  # vectors up to date?
    if reason is None:  # nothing to rebuild
        return {"seeded": seeded, "ingest": "skipped", "fingerprint": fingerprint()}  # quick path
    log.info("knowledge vectors: rebuilding (%s)", reason)  # visible in logs/agent.log
    return {"seeded": seeded, "ingest": ingest(force=True), "reason": reason}  # rebuilt
