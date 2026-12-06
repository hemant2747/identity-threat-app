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

from .config import get_settings  # CHECKPOINTER, DATA_DIR, MONGO_URI, MONGO_DB

log = logging.getLogger(__name__)  # logger "core.checkpoint"
_SAVER = None  # the cached saver for this process


def get_checkpointer():
    """Return the configured checkpointer (built once per process)."""
    global _SAVER  # we assign the module-level cache below
    if _SAVER is not None:  # already built: reuse it (one connection per process)
        return _SAVER  # reuse
    s = get_settings()  # read CHECKPOINTER and connection settings
    from langgraph.checkpoint.memory import InMemorySaver  # always available with langgraph

    saver = InMemorySaver()  # default and fallback
    try:  # optional packages may be missing
        if s.checkpointer == "sqlite":  # SQLite file
            import sqlite3  # standard library database driver

            from langgraph.checkpoint.sqlite import SqliteSaver  # [sqlite] extra

            s.data_dir.mkdir(parents=True, exist_ok=True)  # make sure data/ exists
            # check_same_thread=False: FastAPI may call the graph from different worker threads
            conn = sqlite3.connect(s.data_dir / "checkpoints.sqlite", check_same_thread=False)
            saver = SqliteSaver(conn)  # stores checkpoints in data/checkpoints.sqlite
        elif s.checkpointer == "mongo":  # MongoDB
            from langgraph.checkpoint.mongodb import MongoDBSaver  # [mongo] extra
            from pymongo import MongoClient  # MongoDB driver

            saver = MongoDBSaver(MongoClient(s.mongo_uri), db_name=s.mongo_db)  # checkpoints collections in MONGO_DB
    except ImportError as exc:  # optional package not installed
        log.warning("checkpointer %s unavailable (%s); using in-memory", s.checkpointer, exc)  # fall back, keep running
    _SAVER = saver  # cache for the next call
    return saver  # the saver in use


def reset_checkpointer() -> None:
    """Forget the cached saver (core.reset_all(); the restart test uses it to simulate a new process)."""
    global _SAVER  # assign the module variable
    _SAVER = None  # rebuilt on next use
