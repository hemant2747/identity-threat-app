"""app/bootstrap.py - recreate backend/data/ from backend/seed/ whenever it is missing.

Purpose
    backend/data/ is a working folder: you can delete it at any time. It holds the test users for
    AUTH_MODE=dev and a README; both come from the committed seed:

        backend/seed/users.json  -> USERS_FILE            (default backend/data/users.json)
        backend/seed/README.md   -> <folder of USERS_FILE>/README.md

    ensure_data() copies seed files without ever overwriting your edits (add a test user to data/users.json and
    it stays): missing -> copied; unchanged since copied but the seed changed -> updated; edited by you -> kept.
    What was copied is remembered in <folder of USERS_FILE>/.seed-state.json (file -> SHA-256 of the seed version).

    It runs when the backend starts and again before test users are read, so deleting backend/data/ even while
    the backend is running only costs one file copy on the next sign-in.

Outcome
    ensure_data() -> list of notes ("restored users.json", ...)

Used by
    app/main.py (create_app), app/auth.py (before reading USERS_FILE).

Uses
    app/config.py (USERS_FILE).

Tested by
    tests/test_api.py (test_deleted_data_dir_is_recreated).
"""
from __future__ import annotations  # postponed annotations

import hashlib  # file fingerprints
import json  # state file
import logging  # notes in logs/backend.log
import os  # atomic replace
import shutil  # copy seed files
import threading  # one copy at a time
from pathlib import Path  # file-system paths

from .config import ROOT, get_settings  # backend/ folder, USERS_FILE

log = logging.getLogger("bootstrap")  # logger "bootstrap"
SEED = ROOT / "seed"  # committed source of backend/data/
_LOCK = threading.Lock()  # concurrent sign-ins must not copy the same file at once


def _sha(path: Path) -> str:
    """SHA-256 of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()  # content fingerprint


def ensure_data() -> list[str]:
    """Copy seed files that are missing or outdated into the backend's data folder. Returns notes."""
    users = Path(get_settings().users_file)  # where the test users are read from
    targets = {"users.json": users, "README.md": users.parent / "README.md"}  # seed name -> destination
    notes: list[str] = []  # what changed
    with _LOCK:  # one copy at a time
        users.parent.mkdir(parents=True, exist_ok=True)  # recreate the folder after a delete
        state_file = users.parent / ".seed-state.json"  # what was copied, and which seed version
        try:  # folder may be gone
            state = json.loads(state_file.read_text(encoding="utf-8"))  # previous copies
        except (OSError, ValueError):  # missing (folder deleted) or half-written
            state = {}  # start fresh
        for name, dst in targets.items():  # each seed file
            src = SEED / name  # committed version
            seed_sha = _sha(src)  # its fingerprint
            if not dst.exists():  # deleted (or first run)
                shutil.copyfile(src, dst)  # restore it
                state[name] = seed_sha  # remember the version
                notes.append(f"restored {name}")  # report
            elif _sha(dst) == seed_sha:  # identical to the seed
                state[name] = seed_sha  # in sync
            elif state.get(name) == _sha(dst):  # untouched since copied, seed changed
                shutil.copyfile(src, dst)  # take the new version
                state[name] = seed_sha  # remember it
                notes.append(f"updated {name} from the seed")  # report
            # else: edited by you - keep it
        tmp = state_file.with_suffix(".json.tmp")  # temp file
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")  # full content
        os.replace(tmp, state_file)  # atomic
    for n in notes:  # one line per change in logs/backend.log
        log.info("data: %s", n)  # logs/backend.log
    return notes  # for tests
