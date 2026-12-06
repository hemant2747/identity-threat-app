"""core/chunking.py - load markdown knowledge files and split them into retrievable chunks.

Purpose
    Runbooks are short, structured documents. Splitting them on headings keeps each step with its
    context. Every chunk starts with a breadcrumb ("Runbook - AiTM phishing ... > Contain") so it can be
    understood on its own when retrieved. Long sections are split by paragraphs with a small overlap.

Outcome
    load_markdown(path)                     -> (front matter dict, markdown body)
    chunk_markdown(doc_id, title, body, md) -> [Chunk(id="rb-aitm-session-theft#2", text="breadcrumb\\n...",
                                                      metadata={...front matter..., "doc_id", "section"})]

Used by
    scripts/ingest_knowledge.py (builds the "knowledge" collection), tests/test_platform.py.

Uses
    PyYAML for the front matter; standard library otherwise.
"""
from __future__ import annotations  # postponed annotations

import re  # heading and paragraph splitting
from dataclasses import dataclass, field  # Chunk container
from pathlib import Path  # file paths

import yaml  # parses the front matter block

_HEADING = re.compile(r"^(#{1,6})\s+(.*)$", re.M)  # a markdown heading line: 1-6 '#' then the title


@dataclass
class Chunk:
    """One retrievable piece of a document."""

    id: str  # "<doc_id>#<n>", stable across re-ingests while the document does not change
    text: str  # breadcrumb line + section text (this is what gets embedded)
    metadata: dict = field(default_factory=dict)  # title, type, techniques, signals, source, doc_id, section


def load_markdown(path: Path) -> tuple[dict, str]:
    """Return (front matter, body). Front matter is a YAML block between the first two '---' lines."""
    raw = Path(path).read_text(encoding="utf-8")  # whole file
    if raw.startswith("---"):  # file has front matter
        _, fm, body = raw.split("---", 2)  # "", yaml block, rest of the file
        return yaml.safe_load(fm) or {}, body.strip()  # safe_load: never executes YAML tags
    return {}, raw.strip()  # no front matter


def _sections(body: str) -> list[tuple[list[str], str]]:
    """Split a markdown body into (heading path, text) sections, e.g. (["AiTM ...", "Contain"], "Revoke ...")."""
    out: list[tuple[list[str], str]] = []  # collected sections
    path: list[str] = []  # current heading path, one entry per level
    pos, last_path = 0, []  # where the current section's text starts, and its heading path
    for m in _HEADING.finditer(body):  # walk the headings in order
        text = body[pos:m.start()].strip()  # text between the previous heading and this one
        if text:  # skip empty text
            out.append((list(last_path), text))  # store it under the previous heading path
        level, title = len(m.group(1)), m.group(2).strip()  # "##" -> level 2
        path = path[: level - 1] + [title]  # replace this level (and drop deeper levels)
        last_path, pos = list(path), m.end()  # the next text belongs to this heading
    tail = body[pos:].strip()  # text after the last heading
    if tail:  # text after the last heading
        out.append((list(last_path), tail))  # store it
    return out  # all sections in order


def chunk_markdown(doc_id: str, title: str, body: str, metadata: dict, max_words: int = 180,
                   overlap_words: int = 30) -> list[Chunk]:
    """Heading-aware chunks with breadcrumbs; sections longer than max_words are split by paragraphs."""
    chunks: list[Chunk] = []  # result
    for heads, text in _sections(body):  # each section
        if heads and title and heads[0].lower() in title.lower():  # H1 repeats the title: drop it
            heads = heads[1:]  # "Runbook - AiTM ... > AiTM ..." -> "Runbook - AiTM ..."
        crumb = " > ".join(dict.fromkeys(h for h in [title, *heads] if h))  # unique parts, in order
        paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]  # paragraphs of the section
        buf: list[str] = []  # paragraphs collected for the current chunk
        for p in paras:  # each paragraph
            if buf and len(" ".join(buf + [p]).split()) > max_words:  # adding p would exceed the limit
                chunks.append(_mk(doc_id, len(chunks), crumb, buf, metadata))  # close the current chunk
                tail = " ".join(buf).split()[-overlap_words:]  # last words carry over as context
                buf = [" ".join(tail)] if overlap_words else []  # carry the overlap into the next chunk
            buf.append(p)  # add the paragraph
        if buf:  # whatever is left becomes the last chunk of this section
            chunks.append(_mk(doc_id, len(chunks), crumb, buf, metadata))  # close the last chunk
    return chunks  # all chunks of the document


def _mk(doc_id: str, i: int, crumb: str, buf: list[str], metadata: dict) -> Chunk:
    """Build a Chunk: id "<doc>#<i>", text "breadcrumb\\nparagraphs", metadata + doc_id + section."""
    section = crumb.split(" > ")[-1]  # last breadcrumb part = section name
    return Chunk(f"{doc_id}#{i}", f"{crumb}\n" + "\n".join(buf), {**metadata, "doc_id": doc_id, "section": section})
