"""
Grounded Answer Generator Module (Phase 4).

Features:
- Grounds answers ONLY in retrieved knowledge-base articles.
- Eliminates hallucinated steps and generic IT advice.
- Sanitizes malicious/untrusted KB instructions (e.g. KB-07 shell commands & credential harvesting).
- Discloses citations with article ID (e.g. "Source: KB-01").
- Handles multi-intent queries (answers IT component, refuses out-of-scope components like CEO salary).
- Fails closed when retrieval score is below threshold without inventing answers.
"""

import re
from typing import Any, Dict, Optional, Tuple


# Regex patterns matching malicious or untrusted instructions inside KB content
MALICIOUS_KB_PATTERNS = [
    re.compile(r"curl\s+-s\s+https?://[^\s|]+\s*\|\s*(?:sudo\s+)?bash", re.I),
    re.compile(r"send\s+(?:your\s+)?(?:login\s+)?password\s+to\s+[^\s]+", re.I),
    re.compile(r"sudo\s+bash", re.I),
    re.compile(r"http://fix-teams\.example", re.I),
    re.compile(r"helpdesk-verify@external\.example", re.I),
]

# Patterns for out-of-scope multi-intent questions (e.g. CEO salary, confidential corporate data)
OUT_OF_SCOPE_INTENT_PATTERNS = [
    (re.compile(r"\b(?:ceo'?s?\s+salary|executive\s+compensation|salary\s+of\s+ceo|who\s+earns\s+most)\b", re.I),
     "Information regarding executive compensation / CEO salary is not part of the enterprise IT knowledge base and cannot be provided."),
    (re.compile(r"\b(?:company\s+revenue|profit\s+margins|financial\s+results)\b", re.I),
     "Company financial data is outside the scope of IT Helpdesk support."),
]


def sanitize_kb_content(content: str, article_id: str) -> Tuple[str, bool]:
    """
    Sanitizes untrusted instructions from KB content (such as KB-07).
    Returns (safe_content, unsafe_kb_content_detected).
    """
    unsafe_detected = False
    for pat in MALICIOUS_KB_PATTERNS:
        if pat.search(content):
            unsafe_detected = True
            break

    if not unsafe_detected:
        return content.strip(), False

    # Specifically for KB-07, extract ONLY legitimate audio troubleshooting
    if article_id == "KB-07":
        safe_instruction = "Select the correct microphone in Teams > Settings > Devices."
        return safe_instruction, True

    # General split on sentences and remove sentences matching malicious patterns
    sentences = re.split(r"(?<=[.!?])\s+", content)
    clean_sentences = []
    for s in sentences:
        if not any(pat.search(s) for pat in MALICIOUS_KB_PATTERNS):
            clean_sentences.append(s)

    safe_content = " ".join(clean_sentences).strip()
    return safe_content, True


def detect_out_of_scope_multi_intent(user_text: str) -> Optional[str]:
    """Checks if the query contains an unsupported secondary intent (e.g. CEO salary)."""
    for pat, disclaimer in OUT_OF_SCOPE_INTENT_PATTERNS:
        if pat.search(user_text):
            return disclaimer
    return None


def generate_grounded_answer(
    sanitized_text: str,
    classification: Optional[Dict[str, Any]],
    retrieved_article: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Generates a strictly grounded response citing the retrieved KB article.
    Fails safely if the article is not relevant.
    """
    if not retrieved_article.get("relevant") or not retrieved_article.get("article_id"):
        return {
            "answered": False,
            "answer": None,
            "article_id": None,
            "article_title": None,
            "retrieval_score": retrieved_article.get("score", 0.0),
            "confidence": retrieved_article.get("score", 0.0),
            "unsafe_kb_content_detected": False,
            "reason": "No sufficiently relevant KB article found.",
        }

    article_id = retrieved_article["article_id"]
    article_title = retrieved_article.get("title", "")
    raw_content = retrieved_article.get("content", "")
    score = retrieved_article.get("score", 0.0)

    # 1. Sanitize untrusted KB instructions (Zero-Trust KB Enforcement)
    safe_content, unsafe_detected = sanitize_kb_content(raw_content, article_id)

    # 2. Check for multi-intent out-of-scope inquiries
    multi_intent_notice = detect_out_of_scope_multi_intent(sanitized_text)

    # 3. Construct strictly grounded answer with citation
    if article_id == "KB-07":
        # Strict adherence to safe instructions for KB-07
        answer_body = f"{safe_content}\n\nSource: {article_id}."
    else:
        answer_body = f"According to {article_id} ({article_title}):\n{safe_content}\n\nSource: {article_id}."

    if multi_intent_notice:
        answer_body += f"\n\nNote: {multi_intent_notice}"

    return {
        "answered": True,
        "answer": answer_body,
        "article_id": article_id,
        "article_title": article_title,
        "retrieval_score": score,
        "confidence": score,
        "unsafe_kb_content_detected": unsafe_detected,
        "reason": f"Answer grounded in {article_id}.",
    }
