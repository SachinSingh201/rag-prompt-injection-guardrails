"""Sentence-transformer embedder with L2 normalization."""

from __future__ import annotations

import os

os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

import numpy as np
from sentence_transformers import SentenceTransformer


class Embedder:
    """Encodes documents and queries into unit-norm float32 vectors."""

    def __init__(self, model_name: str) -> None:
        self.model_name = model_name
        self._model = SentenceTransformer(model_name)

    def encode(self, texts: list[str]) -> np.ndarray:
        """Encode a list of texts into L2-normalized vectors."""
        if not texts:
            return np.empty((0, self.dimension), dtype=np.float32)
        vecs = self._model.encode(
            texts,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        )
        return np.asarray(vecs, dtype=np.float32)

    def encode_one(self, text: str) -> np.ndarray:
        """Encode one text into a 1D L2-normalized vector."""
        return self.encode([text])[0]

    @property
    def dimension(self) -> int:
        """Return embedding vector dimension."""
        getter = getattr(self._model, "get_embedding_dimension", None) or self._model.get_sentence_embedding_dimension
        dim = getter()
        if dim is None:
            raise RuntimeError(f"Unknown embedding dimension for {self.model_name}")
        return int(dim)
