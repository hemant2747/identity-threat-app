"""Markdown loading and chunking for the knowledge base.

Strategy: split on headings, keep the heading path as a breadcrumb at the top of every chunk
("AiTM session theft > Contain"), and split long sections by paragraphs with a small overlap.
Runbooks are short, structured documents, so heading-aware chunks keep each step with its context;
the breadcrumb lets a chunk be understood on its own when it is retrieved.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_HEADING = re.compile(r"^(#{1,6})\s+(.*)$", re.M)


@dataclass
class Chunk:
    id: str
    text: str
    metadata: dict = field(default_factory=dict)


def load_markdown(path: Path) -> tuple[dict, str]:
    """Return (front matter, body). Front matter is a YAML block between --- lines."""
    raw = Path(path).read_text(encoding="utf-8")
    if raw.startswith("---"):
        _, fm, body = raw.split("---", 2)
        return yaml.safe_load(fm) or {}, body.strip()
    return {}, raw.strip()


def _sections(body: str) -> list[tuple[list[str], str]]:
    """Split a markdown body into (heading path, text) sections."""
    out: list[tuple[list[str], str]] = []
    path: list[str] = []
    pos, last_path = 0, []
    for m in _HEADING.finditer(body):
        text = body[pos:m.start()].strip()
        if text:
            out.append((list(last_path), text))
        level, title = len(m.group(1)), m.group(2).strip()
        path = path[: level - 1] + [title]
        last_path, pos = list(path), m.end()
    tail = body[pos:].strip()
    if tail:
        out.append((list(last_path), tail))
    return out


def chunk_markdown(doc_id: str, title: str, body: str, metadata: dict, max_words: int = 180,
                   overlap_words: int = 30) -> list[Chunk]:
    chunks: list[Chunk] = []
    for heads, text in _sections(body):
        if heads and title and heads[0].lower() in title.lower():
            heads = heads[1:]  # "Runbook - AiTM ... > AiTM ..." -> "Runbook - AiTM ..."
        crumb = " > ".join(dict.fromkeys(h for h in [title, *heads] if h))
        paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
        buf: list[str] = []
        for p in paras:
            if buf and len(" ".join(buf + [p]).split()) > max_words:
                chunks.append(_mk(doc_id, len(chunks), crumb, buf, metadata))
                tail = " ".join(buf).split()[-overlap_words:]
                buf = [" ".join(tail)] if overlap_words else []
            buf.append(p)
        if buf:
            chunks.append(_mk(doc_id, len(chunks), crumb, buf, metadata))
    return chunks


def _mk(doc_id: str, i: int, crumb: str, buf: list[str], metadata: dict) -> Chunk:
    section = crumb.split(" > ")[-1]
    return Chunk(f"{doc_id}#{i}", f"{crumb}\n" + "\n".join(buf), {**metadata, "doc_id": doc_id, "section": section})
