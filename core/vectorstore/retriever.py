"""LangChain adapter: expose any of our vector stores as a LangChain ``BaseRetriever``.

That lets LCEL chains use the store like any LangChain retriever::

    retriever = StoreRetriever(collection="knowledge", k=4, filter={"type": "runbook"})
    chain = {"context": retriever | format_docs, "question": RunnablePassthrough()} | prompt | llm
"""
from __future__ import annotations

from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever

from ..embeddings import get_embeddings
from . import get_store


class StoreRetriever(BaseRetriever):
    collection: str = "knowledge"
    k: int = 4
    filter: dict | None = None
    min_score: float = -1.0

    def _get_relevant_documents(self, query: str, *, run_manager: CallbackManagerForRetrieverRun) -> list[Document]:
        vec = get_embeddings().embed_query(query)
        hits = get_store(self.collection).search(vec, self.k, self.filter)
        return [Document(page_content=h.record.text, id=h.record.id,
                         metadata={**h.record.metadata, "id": h.record.id, "score": round(h.score, 4)})
                for h in hits if h.score >= self.min_score]


def format_docs(docs: list[Document]) -> str:
    """Render retrieved documents with their IDs so the model can cite them as [kb:<id>]."""
    return "\n\n".join(f"[kb:{d.metadata['id']}] {d.metadata.get('title', '')}\n{d.page_content}" for d in docs)
