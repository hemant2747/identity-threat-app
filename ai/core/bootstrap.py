"""core/bootstrap.py - recreate ai/data/ from ai/seed/ and keep the knowledge vectors up to date.

Purpose
    ai/data/ is a working folder: you can delete it at any time - also while the agent service runs. Everything in
    it is either copied from the committed seed (ai/seed/) or generated from it:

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

    While the service runs, missing() and heal() keep the folder complete. missing() is cheap (a few file-exists
    checks), so the agent service calls it before every request and every FOLDER_CHECK_SECONDS
    (agent_api/datawatch.py). When something is gone, heal() puts it back:
        seed files (README, knowledge/*.md), .seed-state.json  -> copied again (ensure_data)
        vectors*/knowledge.json, .ingest-state.json            -> re-embedded (ingest); collections whose file was
                                                                  deleted (incident memory) start empty
        checkpoints.sqlite (CHECKPOINTER=sqlite)               -> a new, empty database; responses that were
                                                                  paused in the deleted one cannot be resumed
        audit/                                                 -> recreated; the next entry starts a new chain
    (On Windows the open checkpoints.sqlite cannot be deleted while the service runs; everything else can.)
    A repair that fails (e.g. Ollama down while re-embedding) is retried after RETRY_SECONDS, not on every request.

Outcome
    ensure_data()      -> list of notes ("restored knowledge/rb-aitm-session-theft.md", ...)
    needs_ingest()     -> None, or the reason the vectors must be rebuilt
    ingest(force)      -> summary dict of a build
    ensure_ready()     -> {"seeded": [...], "ingest": "skipped" | summary}   (both steps; what start-up calls)
    missing()          -> [] when ai/data/ is complete, else what is gone (["knowledge/rb-aitm-session-theft.md", ...])
    heal()             -> None when nothing was missing, else {"missing", "seeded", "ingest", "checkpoints_reset"}
                          (or {"missing", "error", "checkpoints_reset"} when the repair failed)

Used by
    agent_api/main.py (start-up), agent_api/datawatch.py (heal before requests and in the background),
    scripts/ingest_knowledge.py (CLI, run by start-all before the agent starts), scripts/demo.py, itdr/evaluate.py,
    tests/conftest.py, ai/Dockerfile (through the ingest CLI).

Uses
    core/config.py (DATA_DIR, VECTOR_BACKEND, VECTOR_DIR, MONGO_DB), core/chunking.py, core/embeddings.py,
    core/vectorstore/ (store factory, cached stores), core/checkpoint.py (the SQLite file in use).

Tested by
    tests/test_platform.py (test_deleted_data_dir_is_rebuilt_from_seed, test_seed_sync_keeps_edits_and_applies_updates,
    test_heal_*), tests/test_agent_api.py (test_deleted_data_dir_comes_back_while_running).
"""
from __future__ import annotations  # postponed annotations

import hashlib  # file fingerprints
import json  # state files
import logging  # notes in logs/agent.log
import os  # atomic replace
import shutil  # copy seed files
import threading  # one bootstrap at a time
import time  # embedding duration, retry time
from functools import lru_cache  # seed file list
from pathlib import Path  # file-system paths

from .checkpoint import get_checkpointer, reset_checkpointer, sqlite_file  # the SQLite file in use
from .chunking import chunk_markdown, load_markdown  # markdown -> chunks
from .config import ROOT, get_settings  # ai/ folder, DATA_DIR, VECTOR_* settings
from .embeddings import fingerprint, get_embeddings  # embedding model and its fingerprint
from .vectorstore import EmbeddingMismatch, Record, cached_stores, get_store, reset_stores  # store factory and cache

log = logging.getLogger(__name__)  # logger "core.bootstrap"
SEED = ROOT / "seed"  # committed source of ai/data/
KNOWLEDGE = "knowledge"  # collection with runbooks / technique notes / policy
_LOCK = threading.Lock()  # the API start-up and a script must not seed the same folder at once
_HEAL_LOCK = threading.Lock()  # one repair at a time (several requests and the background check may notice at once)
RETRY_SECONDS = 30.0  # after a failed repair, wait this long before trying again (not on every request)
_retry_at = 0.0  # time.monotonic() before which heal() does not try again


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


# --------------------------------------------------------------------------- while the service runs
@lru_cache(maxsize=8)  # listing the seed folder on every request would cost more than all the other checks together
def _seed_list(seed: str, stamp: tuple) -> tuple[str, ...]:
    """Seed files below `seed`; `stamp` (folder modification times) changes when files are added or removed."""
    root = Path(seed)  # ai/seed
    return tuple(sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()))  # "knowledge/x.md"


def _seed_files() -> list[str]:
    """Relative paths of the seed files that belong in DATA_DIR (README.md, knowledge/*.md)."""
    stamp = tuple(d.stat().st_mtime_ns for d in (SEED, SEED / "knowledge") if d.is_dir())  # two stat calls
    return list(_seed_list(str(SEED), stamp))  # cached until the seed folders change


def _stale_stores() -> list[str]:
    """Cached JSON collections whose file was deleted: their records only exist in this process's memory now."""
    out = []  # collection names
    for name, store in cached_stores().items():  # stores built so far in this process
        path = getattr(store, "path", None)  # JSON stores have a file; MongoDB stores do not
        if path is not None and not Path(path).exists() and store.count() > 0:  # file gone, memory still full
            out.append(name)  # e.g. "incident_memory"
    return out  # [] in the normal case


def _where() -> str:
    """DATA_DIR for log lines: "ai/data" when it is inside the repository, else the full path."""
    data = Path(get_settings().data_dir)  # configured folder
    try:  # relative to the repository root
        return Path(os.path.relpath(data, ROOT.parent)).as_posix()  # e.g. "ai/data"
    except ValueError:  # Windows: another drive
        return str(data)  # full path


def missing() -> list[str]:
    """What should be in DATA_DIR but is not; [] when it is complete. Only file-exists checks - cheap enough to run
    before every request of the agent service."""
    s = get_settings()  # current configuration
    data = Path(s.data_dir)  # ai/data unless DATA_DIR says otherwise
    if not data.is_dir():  # the whole folder was deleted
        return ["the whole folder"]  # nothing else to check
    gone = [rel for rel in _seed_files() if not (data / rel).exists()]  # README.md, knowledge/*.md
    gone += [n for n in (".seed-state.json", ".ingest-state.json", "audit") if not (data / n).exists()]  # bookkeeping
    vectors = Path(s.vector_dir)  # data/vectors (or vectors-<model> with a profile)
    if s.vector_backend == "json" and not (vectors / f"{KNOWLEDGE}.json").exists():  # the RAG corpus file
        gone.append(f"{vectors.name}/{KNOWLEDGE}.json")  # must be re-embedded
    gone += [f"{vectors.name}/{n}.json" for n in _stale_stores() if n != KNOWLEDGE]  # e.g. incident_memory.json
    db = sqlite_file()  # checkpoints.sqlite while CHECKPOINTER=sqlite is in use
    if db is not None and not db.exists():  # deleted while the service runs (Linux/macOS)
        gone.append(db.name)  # a new database is needed
    return gone  # [] = complete


def heal() -> dict | None:
    """Recreate whatever missing() reports. None when nothing was missing (or a failed repair waits for its retry
    time). Safe to call from several threads: one repairs, the others find nothing missing afterwards."""
    global _retry_at  # set after a failure
    if time.monotonic() < _retry_at or not missing():  # waiting after a failure, or nothing to do (the usual case)
        return None  # quick path
    with _HEAL_LOCK:  # one repair at a time
        gone = missing()  # again: another thread may have repaired it while we waited for the lock
        if not gone:  # it did
            return None  # nothing left to do
        shown = ", ".join(gone[:6]) + (f" (+{len(gone) - 6} more)" if len(gone) > 6 else "")  # short list for the log
        log.warning("data: missing in %s: %s - recreating", _where(), shown)  # logs/agent.log
        new_db = False  # whether a new checkpoint database was started
        try:  # re-embedding may fail (Ollama stopped), the disk may be full
            if _stale_stores():  # vector files deleted: drop the in-memory copies
                reset_stores()  # next get_store() reads the (missing) files: deleted collections start empty
            db = sqlite_file()  # SQLite checkpoint file in use
            if db is not None and not db.exists():  # deleted
                reset_checkpointer()  # forget the saver that writes into the deleted file
                new_db = True  # paused responses in it are lost (agent_api/datawatch.py tells the registry)
            ready = ensure_ready()  # seed files + knowledge vectors
            if new_db:  # create checkpoints.sqlite now, not on the next response
                get_checkpointer()  # opens data/checkpoints.sqlite and creates its tables
        except Exception as exc:  # keep the service running; try again later
            _retry_at = time.monotonic() + RETRY_SECONDS  # not on every request
            log.exception("data: could not recreate %s completely; next try in %.0f s", _where(), RETRY_SECONDS)  # trace
            return {"missing": gone, "error": f"{type(exc).__name__}: {exc}", "checkpoints_reset": new_db}  # report
        _retry_at = 0.0  # success: no waiting
        log.info("data: %s repaired - %d file(s) from ai/seed/, knowledge vectors %s%s", _where(),
                 len(ready["seeded"]), "up to date" if ready["ingest"] == "skipped" else "rebuilt",
                 ", new checkpoints.sqlite" if new_db else "")  # one summary line in logs/agent.log
        return {"missing": gone, **ready, "checkpoints_reset": new_db}  # what was done
