"""core/checkpoint.py - LangGraph checkpointer factory: CHECKPOINTER=memory|sqlite|mongo.

Purpose
    A checkpointer saves the state of a LangGraph thread after every step. That is what makes the
    approval gate work: interrupt() pauses the response thread for an incident, the state is saved,
    and Command(resume=...) continues it later - minutes or hours later, from another process.

        memory -> langgraph.checkpoint.memory.InMemorySaver   (lost when the process stops; tests)
        sqlite -> data/checkpoints.sqlite                      (survives restarts; pip install -e ".[sqlite]")
        mongo  -> MONGO_URI / MONGO_DB                          (survives restarts, shared by replicas; [mongo])

Outcome
    get_checkpointer() -> one saver object for this process; reset_checkpointer() forgets it.
    If the package for sqlite/mongo is missing, a warning is logged and the in-memory saver is used.

Used by
    itdr/graph.py (response_graph() compiles the response graph with it), core/__init__.py (reset),
    tests/test_itdr.py (restart-durability test).

Uses
    core/config.py; langgraph; optional langgraph-checkpoint-sqlite, langgraph-checkpoint-mongodb, pymongo.
"""
from __future__ import annotations  # postponed annotations

import logging  # warn when an optional package is missing
import threading  # one saver per process, even when several threads ask at once

from .config import get_settings  # CHECKPOINTER, DATA_DIR, MONGO_URI, MONGO_DB

log = logging.getLogger(__name__)  # logger "core.checkpoint"
_SAVER = None  # the cached saver for this process
_LOCK = threading.Lock()  # the agent service's response threads may all ask for the saver at the same moment


def get_checkpointer():
    """Return the configured checkpointer (built once per process, thread-safe)."""
    global _SAVER  # we assign the module-level cache below
    if _SAVER is not None:  # already built: reuse it (one connection per process)
        return _SAVER  # reuse
    with _LOCK:  # without it, parallel first calls each opened their own SQLite connection and ran the table
        #          setup at the same time -> "database is locked" on Windows
        if _SAVER is None:  # another thread may have built it while we waited
            _SAVER = _build()  # build once
    return _SAVER  # the saver in use


def _build():
    """Create the saver for CHECKPOINTER (called once, under _LOCK)."""
    s = get_settings()  # read CHECKPOINTER and connection settings
    from langgraph.checkpoint.memory import InMemorySaver  # always available with langgraph

    saver = InMemorySaver()  # default and fallback
    try:  # optional packages may be missing
        if s.checkpointer == "sqlite":  # SQLite file
            import sqlite3  # standard library database driver

            from langgraph.checkpoint.sqlite import SqliteSaver  # [sqlite] extra

            s.data_dir.mkdir(parents=True, exist_ok=True)  # make sure data/ exists
            # check_same_thread=False: the API and the response pool use the graph from different threads;
            # timeout=30: wait for a lock held by another process (a second agent, antivirus) instead of failing at once
            conn = sqlite3.connect(s.data_dir / "checkpoints.sqlite", check_same_thread=False, timeout=30)
            saver = SqliteSaver(conn)  # stores checkpoints in data/checkpoints.sqlite
            saver.setup()  # create tables / WAL mode now, in one thread, instead of on the first parallel request
        elif s.checkpointer == "mongo":  # MongoDB
            from langgraph.checkpoint.mongodb import MongoDBSaver  # [mongo] extra
            from pymongo import MongoClient  # MongoDB driver

            saver = MongoDBSaver(MongoClient(s.mongo_uri), db_name=s.mongo_db)  # checkpoints collections in MONGO_DB
    except ImportError as exc:  # optional package not installed
        log.warning("checkpointer %s unavailable (%s); using in-memory", s.checkpointer, exc)  # fall back, keep running
    return saver  # cached by get_checkpointer()


def reset_checkpointer() -> None:
    """Forget the cached saver (core.reset_all(); the restart test uses it to simulate a new process)."""
    global _SAVER  # assign the module variable
    with _LOCK:  # not while another thread is building it
        _SAVER = None  # rebuilt on next use
