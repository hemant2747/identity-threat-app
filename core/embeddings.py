"""Embedding factory: switch with EMBEDDING_PROVIDER / EMBEDDING_MODEL / EMBEDDING_DIM.

    hash                   offline feature hashing (lexical, deterministic, no download) - tests and CI
    ollama                 local model through Ollama (nomic-embed-text = 768 dims, mxbai-embed-large = 1024)
    openai                 OpenAI (text-embedding-3-small/large; EMBEDDING_DIM truncates, Matryoshka-style)
    azure_openai           Azure OpenAI embedding deployment (EMBEDDING_MODEL = deployment name)
    sentence_transformers  any Hugging Face model on CPU/GPU, no server

Three production lessons are built in:
* query/document prefixes per model family (nomic, e5, bge) - forgetting them costs recall silently;
* every vector is L2-normalised, so cosine similarity is a dot product;
* ``fingerprint()`` identifies the vector space; the stores refuse to mix vectors from two models.
"""
from __future__ import annotations

import hashlib
import math
from functools import lru_cache

import numpy as np
from langchain_core.embeddings import Embeddings

from .config import get_settings
from .text import tokenize

_PREFIXES: dict[str, tuple[str, str]] = {  # (query prefix, document prefix)
    "nomic": ("search_query: ", "search_document: "),
    "e5": ("query: ", "passage: "),
    "bge": ("Represent this sentence for searching relevant passages: ", ""),
    "mxbai": ("Represent this sentence for searching relevant passages: ", ""),
}


class HashEmbeddings(Embeddings):
    """Offline embeddings with the hashing trick.

    Word unigrams, bigrams and character trigrams are hashed (blake2b, stable
    across processes) into ``dim`` buckets with a +/-1 sign. Documents that
    share vocabulary end up close. Not semantic, but every pipeline and test
    runs with zero downloads.
    """

    def __init__(self, dim: int = 384):
        self.dim = dim

    def _features(self, text: str):
        toks = tokenize(text)
        for t in toks:
            yield "w:" + t, 1.0
        for a, b in zip(toks, toks[1:]):
            yield f"b:{a}_{b}", 0.7
        for t in toks:
            padded = f"#{t}#"
            for i in range(len(padded) - 2):
                yield "c:" + padded[i: i + 3], 0.25

    def _embed(self, text: str) -> list[float]:
        v = np.zeros(self.dim, dtype=np.float32)
        for feat, w in self._features(text):
            h = int.from_bytes(hashlib.blake2b(feat.encode(), digest_size=8).digest(), "little")
            v[h % self.dim] += w if (h >> 63) & 1 else -w
        n = float(np.linalg.norm(v))
        return (v / n).tolist() if n > 0 else v.tolist()

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text)


class PrefixedEmbeddings(Embeddings):
    """Adds model-specific prefixes, batches requests and L2-normalises the output."""

    def __init__(self, inner: Embeddings, query_prefix: str = "", doc_prefix: str = "", batch_size: int = 32):
        self.inner, self.qp, self.dp, self.bs = inner, query_prefix, doc_prefix, batch_size

    @staticmethod
    def _norm(vecs: list[list[float]]) -> list[list[float]]:
        out = []
        for v in vecs:
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / n for x in v])
        return out

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        vecs: list[list[float]] = []
        for i in range(0, len(texts), self.bs):
            vecs.extend(self.inner.embed_documents([self.dp + t for t in texts[i: i + self.bs]]))
        return self._norm(vecs)

    def embed_query(self, text: str) -> list[float]:
        return self._norm([self.inner.embed_query(self.qp + text)])[0]


class _SentenceTransformers(Embeddings):
    def __init__(self, model: str):
        from sentence_transformers import SentenceTransformer  # pip install -e ".[hf]"

        self.model = SentenceTransformer(model)

    def embed_documents(self, texts):
        return self.model.encode(texts, normalize_embeddings=True, convert_to_numpy=True).tolist()

    def embed_query(self, text):
        return self.embed_documents([text])[0]


def _auto_prefixes(model: str) -> tuple[str, str]:
    m = model.lower()
    for family, pref in _PREFIXES.items():
        if family in m:
            return pref
    return "", ""


@lru_cache(maxsize=1)
def get_embeddings() -> Embeddings:
    s = get_settings()
    p = s.embedding_provider
    if p == "hash":
        return HashEmbeddings(s.embedding_dim)
    if p == "ollama":
        from langchain_ollama import OllamaEmbeddings

        inner: Embeddings = OllamaEmbeddings(model=s.embedding_model, base_url=s.ollama_base_url)
    elif p == "openai":
        from langchain_openai import OpenAIEmbeddings

        inner = OpenAIEmbeddings(model=s.embedding_model, dimensions=s.embedding_dim, api_key=s.embedding_key or None)
    elif p == "azure_openai":
        from langchain_openai import AzureOpenAIEmbeddings

        inner = AzureOpenAIEmbeddings(azure_endpoint=s.azure_openai_endpoint, azure_deployment=s.embedding_model,
                                      api_version=s.azure_openai_api_version, api_key=s.embedding_key or None,
                                      dimensions=s.embedding_dim)
    elif p == "sentence_transformers":
        inner = _SentenceTransformers(s.embedding_model)
    else:  # pragma: no cover
        raise ValueError(p)
    qp, dp = _auto_prefixes(s.embedding_model)
    return PrefixedEmbeddings(inner, qp, dp, s.embedding_batch_size)


def fingerprint() -> str:
    """Identifies the vector space. If it changes, the collection must be re-built."""
    s = get_settings()
    model = "feature-hash-v1" if s.embedding_provider == "hash" else s.embedding_model
    return f"{s.embedding_provider}:{model}:{s.embedding_dim}"
