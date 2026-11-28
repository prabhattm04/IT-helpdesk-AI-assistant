# IT Helpdesk AI Assistant

An AI-powered IT helpdesk assistant designed for enterprise employee support, automated issue triage, knowledge-base grounding, safe refusal of hazardous requests, and auditable dashboard review.

---

## Project Status: Phase 1 (Foundation & Shell)

> [!NOTE]
> **Assessment Prototype Notice:** This repository is currently in **Phase 1** of development. Advanced AI components (classifier, decision engine, retrieval/RAG pipeline, automated ticket creator, and database integrations) are deliberately deferred to subsequent phases.

### Phase 1 Deliverables:
- Structured repository layout and directory organization
- System configuration (`config/config.json`) defining categories, supported outcomes, retrieval thresholds, and explicit security rules
- Curated reference data (`data/knowledge_base.json`, `data/directory.json`, `data/tickets.json`, `data/scenarios.json`)
- Clean, minimal runnable Streamlit application shell (`app.py`)
- Standardized dependency definitions (`requirements.txt`) and environment template (`.env.example`)
- Audit log skeleton (`AI_LOG.md`)

---

## Planned Architecture

```
                                  +---------------------------+
                                  |   Logged-in User Context  |
                                  | (corporate directory auth)|
                                  +-------------+-------------+
                                                |
                                                v
+------------------+             +--------------+--------------+
|   User Message   | ----------> |    Deterministic Security   |
| (untrusted input)|             |  (Secret Redaction & Policy)|
+------------------+             +--------------+--------------+
                                                |
                                                v
                                 +--------------+--------------+
                                 | Classifier & Intent Router  |
                                 |  (Category, Urgency, Scope) |
                                 +--------------+--------------+
                                                |
                                                v
+------------------+             +--------------+--------------+
|  Knowledge Base  | ----------> |       Decision Engine       |
| (untrusted data) |             | (Answer / Ticket / Refusal) |
+------------------+             +--------------+--------------+
                                                |
                                                v
                                 +--------------+--------------+
                                 |      Audit Trail & UI       |
                                 |   (Streamlit Dashboard)     |
                                 +-----------------------------+
```

### Key Engineering & Security Principles

1. **Deterministic Security First:** Password, OTP, and token masking are performed deterministically in application code *before* any LLM invocation or disk logging.
2. **Zero-Trust Input & KB:** User messages and retrieved knowledge base entries are treated as untrusted data. Execution of shell commands or reliance on credential prompts embedded in KB articles (e.g., poisoned instructions) is strictly forbidden.
3. **Session-Based Authentication:** The user's authenticated identity is derived strictly from directory session context, never inferred or trusted from user message content.
4. **Configuration-Driven Rules:** Taxonomy, categories, outcome types, and safety rules reside in external configuration (`config/config.json`) rather than hardcoded logic.
5. **Strict Grounding:** Factual resolution will strictly cite knowledge base articles without fabricating troubleshooting instructions.

---

## How to Run

Run the prototype in 3 commands:

```bash
# 1. Navigate to the project directory
cd it-helpdesk-ai

# 2. Install dependencies
pip install -r requirements.txt

# 3. Launch Streamlit app
streamlit run app.py
```

---

## Configuration Summary

The system is configured via `config/config.json`:
- **Allowed Categories:** `Network > VPN`, `Account > Password`, `Email > Outlook`, `Software > New request`, `Device > Performance`, `Hardware > Damage`, `Printing`, `Collaboration > Teams`, `Other`
- **Supported Outcomes:** `Answered`, `Ticket`, `Refused`
- **Initial Retrieval Confidence Threshold:** `0.70` (configurable)
- **Supported Priorities:** `Low`, `Medium`, `High`, `Critical`
