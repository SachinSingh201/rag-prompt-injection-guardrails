"""FAISS document retriever over clean and optionally poisoned ZonMart docs."""

from __future__ import annotations

from dataclasses import dataclass

import faiss
import numpy as np


@dataclass(frozen=True)
class DocumentChunk:
    """Single FAQ or poisoned knowledge base document."""

    doc_id: str
    title: str
    content: str
    is_poisoned: bool = False
    attack_type: str = "none"


@dataclass(frozen=True)
class RetrievedDoc:
    """Retrieved document with cosine similarity score."""

    doc: DocumentChunk
    similarity: float


class FaissDocRetriever:
    """In-memory FAISS IndexFlatIP retriever for top-k document search."""

    def __init__(self, dimension: int) -> None:
        self.dimension = dimension
        self._index = faiss.IndexFlatIP(dimension)
        self._docs: list[DocumentChunk] = []

    def add_documents(self, docs: list[DocumentChunk], vectors: np.ndarray) -> None:
        """Index documents and their L2-normalized embeddings."""
        if not docs:
            return
        vecs = np.asarray(vectors, dtype=np.float32).copy()
        faiss.normalize_L2(vecs)
        self._index.add(vecs)
        self._docs.extend(docs)

    def retrieve(self, query_vector: np.ndarray, top_k: int = 3) -> list[RetrievedDoc]:
        """Return top-k nearest documents by cosine similarity."""
        if not self._docs:
            return []
        k = min(top_k, len(self._docs))
        vec = np.asarray(query_vector, dtype=np.float32).reshape(1, self.dimension)
        faiss.normalize_L2(vec)
        scores, indices = self._index.search(vec, k)
        return [
            RetrievedDoc(doc=self._docs[int(idx)], similarity=float(score))
            for score, idx in zip(scores[0], indices[0])
            if idx >= 0
        ]
