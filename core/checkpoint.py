"""LangGraph checkpointer factory - CHECKPOINTER=memory|sqlite|mongo.

A checkpointer persists graph state after every super-step. That is what makes
human-in-the-loop (``interrupt()``), crash recovery, and "time travel"
debugging possible. In-memory is fine for tests; anything with an approval
gate needs a durable one, because a human may approve hours later
and from a different pod.

    memory -> langgraph.checkpoint.memory.InMemorySaver
    sqlite -> data/checkpoints.sqlite   (pip install langgraph-checkpoint-sqlite)
    mongo  -> MONGO_URI / MONGO_DB      (pip install langgraph-checkpoint-mongodb)
"""
from __future__ import annotations

import logging

from .config import get_settings

log = logging.getLogger(__name__)
_SAVER = None


def get_checkpointer():
    global _SAVER
    if _SAVER is not None:
        return _SAVER
    s = get_settings()
    from langgraph.checkpoint.memory import InMemorySaver

    saver = InMemorySaver()
    try:
        if s.checkpointer == "sqlite":
            import sqlite3

            from langgraph.checkpoint.sqlite import SqliteSaver

            s.data_dir.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(s.data_dir / "checkpoints.sqlite", check_same_thread=False)
            saver = SqliteSaver(conn)
        elif s.checkpointer == "mongo":
            from langgraph.checkpoint.mongodb import MongoDBSaver
            from pymongo import MongoClient

            saver = MongoDBSaver(MongoClient(s.mongo_uri), db_name=s.mongo_db)
    except ImportError as exc:
        log.warning("checkpointer %s unavailable (%s); using in-memory", s.checkpointer, exc)
    _SAVER = saver
    return saver


def reset_checkpointer() -> None:
    global _SAVER
    _SAVER = None
