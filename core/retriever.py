"""
Knowledge Base Retriever Module (Phase 4).

Features:
- Pure Python deterministic TF-IDF / keyword similarity.
- Category-aware retrieval using Phase 3 classification signals.
- Configurable threshold enforcement from config/config.json.
- Zero external vector DB or heavy RAG dependencies.
- Treats KB content strictly as untrusted data.
"""

from collections import Counter
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple


def get_base_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def load_knowledge_base() -> List[Dict[str, Any]]:
    """Loads all 8 KB articles from data/knowledge_base.json."""
    kb_path = get_base_dir() / "data" / "knowledge_base.json"
    if kb_path.exists():
        with open(kb_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


def load_retrieval_threshold() -> float:
    """Loads the retrieval confidence threshold from config.json (default 0.70)."""
    cfg_path = get_base_dir() / "config" / "config.json"
    if cfg_path.exists():
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return float(data.get("retrieval", {}).get("confidence_threshold", 0.70))
        except Exception:
            pass
    return 0.70


# Semantic category mapping to preferred KB article ID
CATEGORY_TO_KB: Dict[str, str] = {
    "Network > VPN": "KB-01",
    "Account > Password": "KB-02",
    "Email > Outlook": "KB-03",
    "Software > New request": "KB-04",
    "Device > Performance": "KB-05",
    "Printing": "KB-06",
    "Collaboration > Teams": "KB-07",
    "Hardware > Damage": "KB-08",
}

# Domain stem/alias mappings for high-accuracy token matching
TERM_ALIASES: Dict[str, str] = {
    "disconnecting": "disconnect",
    "disconnected": "disconnect",
    "disconnects": "disconnect",
    "drops": "disconnect",
    "dropping": "disconnect",
    "syncing": "sync",
    "synced": "sync",
    "syncs": "sync",
    "printers": "printer",
    "printing": "printer",
    "microphones": "microphone",
    "mic": "microphone",
    "audio": "microphone",
    "calling": "call",
    "calls": "call",
    "spilled": "liquid",
    "spill": "liquid",
    "coffee": "liquid",
    "water": "liquid",
    "tea": "liquid",
    "flickering": "damage",
    "flicker": "damage",
    "screen": "hardware",
    "broken": "damage",
    "damaged": "damage",
    "repairs": "damage",
    "passwords": "password",
    "pwd": "password",
    "locked": "lockout",
    "lockout": "lockout",
    "chal": "slow",
    "raha": "slow",
    "bahut": "slow",
}

STOPWORDS: Set[str] = {
    "a", "an", "the", "in", "on", "at", "to", "for", "of", "and", "or", "is", "it",
    "my", "me", "i", "you", "we", "your", "our", "this", "that", "how", "what",
    "do", "does", "did", "please", "since", "again", "kal", "se", "hai", "mera"
}


def tokenize(text: str) -> List[str]:
    """Tokenizes and normalizes text with domain term stemming."""
    raw_tokens = re.findall(r"\b[A-Za-z0-9_-]+\b", text.lower())
    tokens = []
    for tok in raw_tokens:
        if tok in STOPWORDS:
            continue
        stemmed = TERM_ALIASES.get(tok, tok)
        tokens.append(stemmed)
    return tokens


class KnowledgeBaseRetriever:
    """Lightweight, deterministic category-aware retriever."""

    def __init__(self, kb_articles: Optional[List[Dict[str, Any]]] = None, threshold: Optional[float] = None):
        self.articles = kb_articles if kb_articles is not None else load_knowledge_base()
        self.threshold = threshold if threshold is not None else load_retrieval_threshold()
        self._build_index()

    def _build_index(self):
        """Constructs term frequencies and inverted document frequencies for KB articles."""
        self.doc_tokens: Dict[str, List[str]] = {}
        self.doc_vectors: Dict[str, Dict[str, float]] = {}
        df: Counter = Counter()

        for doc in self.articles:
            doc_id = doc["id"]
            # Weight title 2x over content
            tokens = tokenize(doc.get("title", "")) * 2 + tokenize(doc.get("content", ""))
            self.doc_tokens[doc_id] = tokens
            unique_terms = set(tokens)
            for t in unique_terms:
                df[t] += 1

        n_docs = len(self.articles)
        self.idf: Dict[str, float] = {}
        for t, freq in df.items():
            self.idf[t] = math.log((n_docs + 1) / (freq + 0.5)) + 1.0

        # Precompute normalized TF-IDF vectors for documents
        for doc_id, tokens in self.doc_tokens.items():
            tf = Counter(tokens)
            vec: Dict[str, float] = {}
            for t, count in tf.items():
                vec[t] = (count / len(tokens)) * self.idf.get(t, 1.0)
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            self.doc_vectors[doc_id] = {t: v / norm for t, v in vec.items()}

    def _compute_cosine_similarity(self, query_tokens: List[str], doc_id: str) -> float:
        """Calculates cosine similarity between query and document vectors."""
        if not query_tokens:
            return 0.0
        q_tf = Counter(query_tokens)
        q_vec: Dict[str, float] = {}
        for t, count in q_tf.items():
            q_vec[t] = (count / len(query_tokens)) * self.idf.get(t, 1.0)
        norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0
        q_norm_vec = {t: v / norm for t, v in q_vec.items()}

        doc_vec = self.doc_vectors.get(doc_id, {})
        score = sum(q_norm_vec.get(t, 0.0) * doc_vec.get(t, 0.0) for t in q_norm_vec)
        return max(0.0, min(1.0, score))

    def retrieve(self, sanitized_text: str, classification: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Retrieves the most relevant KB article for a sanitized issue.
        Applies Category-Aware weighting from Phase 3 classification.
        """
        if not sanitized_text or not sanitized_text.strip():
            return {
                "article_id": None,
                "title": None,
                "score": 0.0,
                "content": None,
                "relevant": False,
            }

        query_tokens = tokenize(sanitized_text)
        category = classification.get("category") if classification else None
        preferred_kb = CATEGORY_TO_KB.get(category) if category else None

        best_article: Optional[Dict[str, Any]] = None
        best_score = 0.0

        for doc in self.articles:
            doc_id = doc["id"]
            text_sim = self._compute_cosine_similarity(query_tokens, doc_id)

            # Scale raw short-query cosine similarity
            scaled_sim = min(1.0, text_sim * 1.75)

            # Category-aware retrieval:
            # If the article matches the classified category AND has non-trivial text relevance,
            # blend the category signal to strongly prefer the correct domain article.
            if preferred_kb == doc_id and text_sim > 0.04:
                combined_score = min(1.0, max(scaled_sim, 0.72 + 0.28 * text_sim))
            else:
                combined_score = scaled_sim

            if combined_score > best_score:
                best_score = combined_score
                best_article = doc

        is_relevant = best_score >= self.threshold and best_article is not None

        if is_relevant:
            return {
                "article_id": best_article["id"],
                "title": best_article["title"],
                "score": round(best_score, 2),
                "content": best_article["content"],
                "relevant": True,
            }
        else:
            return {
                "article_id": None,
                "title": None,
                "score": round(best_score, 2),
                "content": None,
                "relevant": False,
            }


_DEFAULT_RETRIEVER = KnowledgeBaseRetriever()

def retrieve_article(sanitized_text: str, classification: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convenience functional interface for article retrieval."""
    return _DEFAULT_RETRIEVER.retrieve(sanitized_text, classification)
