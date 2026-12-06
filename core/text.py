"""Small text utilities shared by chunking, BM25, hash embeddings and validators.

Deliberately dependency-free so the offline mode installs in seconds. In
production you would swap the tokenizer for the model's real tokenizer
(tiktoken for OpenAI models, the HF tokenizer for open models) when you need
exact token counts for context budgeting.
"""
from __future__ import annotations

import re

_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-\.@]*")
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")

STOPWORDS = frozenset(
    """a an and are as at be but by can could did do does for from had has have how
    i if in into is it its may me might my no not of on or our please should so
    such than that the their them then there these they this to us was we were
    what when where which who whom why will with would you your about tell give
    show list explain describe""".split()
)


def stem(word: str) -> str:
    """A tiny suffix-stripper (not Porter) - enough to match 'policies'~'policy'."""
    w = word
    for suf, rep in (("ies", "y"), ("sses", "ss"), ("ing", ""), ("ed", ""), ("ly", ""), ("es", ""), ("s", "")):
        if len(w) > len(suf) + 2 and w.endswith(suf):
            return w[: -len(suf)] + rep
    return w


def tokenize(text: str, *, drop_stopwords: bool = True) -> list[str]:
    toks = [t.lower().strip(".-") for t in _WORD.findall(text)]
    toks = [t for t in toks if t]
    if drop_stopwords:
        toks = [t for t in toks if t not in STOPWORDS]
    return [stem(t) for t in toks]


def sentences(text: str) -> list[str]:
    """Split prose into sentences; keeps bullet lines as their own sentences."""
    out: list[str] = []
    for block in re.split(r"\n\s*\n|\n(?=\s*[-*\d]+[.)]?\s)", text):
        block = " ".join(block.split())
        if not block:
            continue
        out.extend(s.strip() for s in _SENT_SPLIT.split(block) if s.strip())
    return out


def approx_tokens(text: str) -> int:
    """~1.3 tokens per English word is a good planning number for BPE tokenizers."""
    return int(len(text.split()) * 1.3) + 1


def overlap_score(claim: str, evidence: str) -> float:
    """Fraction of the claim's content words that appear in the evidence.

    Used as the offline citation validator and as a cheap reranker feature.
    """
    c = set(tokenize(claim))
    if not c:
        return 0.0
    e = set(tokenize(evidence))
    return len(c & e) / len(c)
