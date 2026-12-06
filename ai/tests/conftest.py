"""tests/conftest.py - shared pytest setup for the agent service: every test runs offline against a copy of data/.

Purpose
    LLM_PROVIDER=fake + EMBEDDING_PROVIDER=hash + VECTOR_BACKEND=json means the suite needs no network,
    no GPU and no database. The MongoDB code path is exercised with mongomock (tests/test_knowledge.py,
    tests/test_platform.py).

    The environment is pinned at IMPORT time - before any test module imports the app - so the repo's
    shared .env (for example LLM_PROVIDER=ollama) never leaks into the tests, and nothing is written under data/.

Outcome
    A temporary DATA_DIR seeded from ai/seed/ exactly the way a deleted ai/data/ is recreated
    (core/bootstrap.py: ensure_data), a freshly ingested knowledge collection (JSON),
    a known service token (tests/test_agent_api.py sends it) and clean caches. The temp directory is deleted
    after the session.

Used by
    pytest (automatically, for every test in tests/).

Uses
    core/__init__.py (reset_all), scripts/ingest_knowledge.py (ingest).
"""
import os  # set environment variables
import shutil  # copy and delete directories
import tempfile  # temporary data directory
from pathlib import Path  # paths

import pytest  # fixtures

ROOT = Path(__file__).resolve().parent.parent  # the ai/ service folder
DATA = Path(tempfile.mkdtemp(prefix="a6-test-data-"))  # throw-away data dir for this test session
os.environ.update({  # real env vars win over .env, so this pins the offline profile
    "ENV": "local", "LLM_PROVIDER": "fake", "LLM_API_KEY": "", "EMBEDDING_PROVIDER": "hash", "EMBEDDING_DIM": "384",
    "VECTOR_BACKEND": "json", "CHECKPOINTER": "memory", "AUDIT_BACKEND": "file",
    "ITDR_MEMORY": "true", "ITDR_DRY_RUN": "true", "DATA_DIR": str(DATA), "VECTOR_DIR": str(DATA / "vectors"),
    "AGENT_SERVICE_TOKEN": "test-service-token", "LOG_LEVEL": "WARNING",  # agent_api: shared secret, quiet logs
    "FOLDER_CHECK_SECONDS": "0",  # no background data check unless a test starts one (requests still check)
})


@pytest.fixture(scope="session", autouse=True)  # runs once, before the first test, for every test
def offline_env():
    from core import reset_all  # cache reset helper

    reset_all()  # drop anything cached before the env vars were set
    from core.bootstrap import ensure_data, ingest  # seed the temp data dir, then build the vectors

    ensure_data()  # copy ai/seed/ into the temp DATA_DIR (README, knowledge/*.md)
    ingest(force=True)  # build DATA/vectors/knowledge.json with hash embeddings
    yield DATA  # tests run here
    shutil.rmtree(DATA, ignore_errors=True)  # clean up the temp directory
