"""Every test runs fully offline against a throw-away copy of data/.

LLM_PROVIDER=fake + EMBEDDING_PROVIDER=hash + VECTOR_BACKEND=json means the suite needs no network,
no GPU and no database. The MongoDB code path is exercised with mongomock.

The environment is pinned at import time - before any test module imports the app - so a developer's
.env (for example LLM_PROVIDER=ollama) never leaks into the tests, and nothing is written under data/.
"""
import os
import shutil
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(tempfile.mkdtemp(prefix="a6-test-data-"))
shutil.copytree(ROOT / "data" / "knowledge", DATA / "knowledge")
shutil.copy(ROOT / "data" / "users.json", DATA / "users.json")
os.environ.update({
    "ENV": "local", "LLM_PROVIDER": "fake", "LLM_API_KEY": "", "EMBEDDING_PROVIDER": "hash", "EMBEDDING_DIM": "384",
    "VECTOR_BACKEND": "json", "CHECKPOINTER": "memory", "AUDIT_BACKEND": "file", "AUTH_MODE": "dev",
    "ITDR_MEMORY": "true", "ITDR_DRY_RUN": "true", "DATA_DIR": str(DATA), "VECTOR_DIR": str(DATA / "vectors"),
})


@pytest.fixture(scope="session", autouse=True)
def offline_env():
    from core import reset_all

    reset_all()
    from scripts.ingest_knowledge import ingest

    ingest(force=True)
    yield DATA
    shutil.rmtree(DATA, ignore_errors=True)
