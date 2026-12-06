"""core/vectorstore/retriever.py - LangChain adapter: expose any of our vector stores as a BaseRetriever.

Purpose
    Let LangChain code use our stores like any LangChain retriever (".invoke(query)" returns Documents,
    and the retriever can be piped in LCEL):

        retriever = StoreRetriever(collection="knowledge", k=4, filter={"type": "runbook"})
        chain = {"context": retriever | format_docs, "question": RunnablePassthrough()} | prompt | llm

Outcome
    StoreRetriever(...).invoke("session cookie replay") -> [Document(page_content=..., metadata={..., "id", "score"})]
    format_docs(docs) -> "[kb:<id>] <title>\\n<text>\\n\\n..." ready to paste into a prompt

Used by
    itdr/knowledge.py (playbook agent and knowledge search), tests/test_knowledge.py.

Uses
    core/embeddings.py (embed the query), core/vectorstore (get_store), langchain-core.
"""
from __future__ import annotations  # postponed annotations

from langchain_core.callbacks import CallbackManagerForRetrieverRun  # callback handle LangChain passes in
from langchain_core.documents import Document  # LangChain's document type
from langchain_core.retrievers import BaseRetriever  # base class: gives .invoke(), batching, tracing hooks

from ..embeddings import get_embeddings  # the configured embedding model
from . import get_store  # the configured backend


class StoreRetriever(BaseRetriever):
    """Retriever over one collection. Fields are pydantic fields (BaseRetriever is a pydantic model)."""

    collection: str = "knowledge"  # which collection to search
    k: int = 4  # how many documents to return
    filter: dict | None = None  # optional MongoDB-style metadata filter
    min_score: float = -1.0  # drop hits below this cosine similarity (-1 keeps everything)

    def _get_relevant_documents(self, query: str, *, run_manager: CallbackManagerForRetrieverRun) -> list[Document]:
        """Called by .invoke(): embed the query, search the store, convert hits to Documents."""
        vec = get_embeddings().embed_query(query)  # query vector (with the model's query prefix)
        hits = get_store(self.collection).search(vec, self.k, self.filter)  # top-k from JSON or MongoDB
        return [Document(page_content=h.record.text, id=h.record.id,
                         metadata={**h.record.metadata, "id": h.record.id, "score": round(h.score, 4)})  # keep id + score
                for h in hits if h.score >= self.min_score]


def format_docs(docs: list[Document]) -> str:
    """Render retrieved documents with their ids so the model can cite them as [kb:<id>]."""
    # blank line between documents
    return "\n\n".join(f"[kb:{d.metadata['id']}] {d.metadata.get('title', '')}\n{d.page_content}" for d in docs)
