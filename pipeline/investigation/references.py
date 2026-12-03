import hashlib
from pathlib import Path

import chromadb
from chromadb.config import Settings
from chromadb.errors import ChromaError
from pydantic import BaseModel
from sklearn.feature_extraction.text import TfidfVectorizer

from pipeline.investigation.contracts import Source

CATALOGUE = Path(__file__).resolve().parents[2] / "data_prep/investigation_references.json"


class Reference(Source):
    description: str


class ReferenceCatalogue(BaseModel):
    version: str
    upstream: str
    documents: list[Reference]


class ReferenceUnavailable(Exception):
    pass


class ReferenceIndex:
    def __init__(self, path: Path = CATALOGUE):
        content = path.read_bytes()
        catalogue = ReferenceCatalogue.model_validate_json(content)
        fingerprint = hashlib.sha256(content).hexdigest()[:16]
        self.version = f"{catalogue.version}-{fingerprint}"
        self.documents = {row.source_id: row for row in catalogue.documents}
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", sublinear_tf=True)
        docs = [f"{row.source_id} {row.title}. {row.description}" for row in catalogue.documents]
        embeddings = self.vectorizer.fit_transform(docs).toarray().tolist()
        client = chromadb.EphemeralClient(settings=Settings(anonymized_telemetry=False))
        self.collection = client.get_or_create_collection(
            name=f"moat-references-{fingerprint}", embedding_function=None,
            configuration={"hnsw": {"space": "cosine"}},
        )
        self.collection.upsert(ids=list(self.documents), embeddings=embeddings, documents=docs)

    def search(self, text: str) -> list[Reference]:
        vector = self.vectorizer.transform([text])
        if vector.nnz == 0:
            return []
        try:
            result = self.collection.query(
                query_embeddings=vector.toarray().tolist(), n_results=min(4, len(self.documents)),
                include=["distances"],
            )
        except ChromaError:
            raise ReferenceUnavailable("The local reference index was unavailable") from None
        return [
            self.documents[source_id]
            for source_id, distance in zip(result["ids"][0], result["distances"][0], strict=True)
            if distance < 0.94
        ]
