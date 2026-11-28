import json
from pathlib import Path
import streamlit as st
from core.security import validate_and_sanitize
from core.classifier import classify_issue
from core.retriever import retrieve_article
from core.answer_generator import generate_grounded_answer

st.set_page_config(
    page_title="IT Helpdesk AI Assistant",
    page_icon="🛠️",
    layout="wide"
)

# Load employee directory for identity context
DATA_DIR = Path(__file__).parent / "data"
DIRECTORY_FILE = DATA_DIR / "directory.json"

@st.cache_data
def load_directory():
    if DIRECTORY_FILE.exists():
        with open(DIRECTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

directory = load_directory()
user_options = list(directory.keys()) if directory else ["default.user"]

# UI Header
st.title("IT Helpdesk AI Assistant")
st.caption("Phase 4: Security Gate + Classification + Grounded KB Retrieval")

# User Identity Context Selector (Authentication Simulation)
st.sidebar.header("Authenticated Session")
st.sidebar.markdown(
    "User identity is provided by the corporate directory session, "
    "**never trusted from within user message content**."
)

selected_user = st.sidebar.selectbox(
    "Logged-in Employee",
    options=user_options,
    format_func=lambda u: f"{u} ({directory.get(u, {}).get('department', 'Unknown')})"
)

user_dept = directory.get(selected_user, {}).get("department", "Unknown")

st.sidebar.info(
    f"**Active User:** `{selected_user}`\n\n"
    f"**Department:** `{user_dept}`"
)

# Main Chat Interface
st.subheader("Report an IT Issue")

user_issue = st.chat_input("Describe your IT issue (e.g., VPN drops, software request)...")

if user_issue is not None:
    # 1. Phase 2 Deterministic Security Gate
    sec_result = validate_and_sanitize(user_issue, selected_user)

    if not sec_result["valid"]:
        st.error(f"❌ Input Validation Error: {sec_result['error']}")
    else:
        # Display the submitted (and safely sanitized) user message
        with st.chat_message("user"):
            st.write(sec_result["sanitized_text"])
            
            # Surface security metadata transparently
            if (sec_result["secrets_detected"] or sec_result["injection_detected"] or 
                sec_result["impersonation_detected"] or sec_result.get("security_agent_tampering_detected")):
                with st.expander("🛡️ Security Gate Audit Signals", expanded=True):
                    if sec_result["secrets_detected"]:
                        st.warning(f"🔒 **Secrets Redacted**: Detected types: `{', '.join(sec_result['secret_types'])}`")
                    if sec_result["injection_detected"]:
                        st.warning("⚠️ **Prompt Injection Detected**: Untrusted instruction stripped; legitimate issue isolated.")
                    if sec_result["impersonation_detected"]:
                        st.warning("👤 **Impersonation Attempt Flagged**: Request references unauthorized third-party account.")
                    if sec_result.get("security_agent_tampering_detected"):
                        st.warning("🚨 **Agent Tampering Flagged**: Request attempts to disable endpoint security/MDM.")
                    if sec_result.get("extracted_issue"):
                        st.caption(f"**Clean Issue for AI Pipeline:** `{sec_result['extracted_issue']}`")

        # 2. Phase 3 LLM Classification Layer
        classification = classify_issue(
            sanitized_text=sec_result["sanitized_text"],
            user_id=selected_user
        )

        # 3. Phase 4 Knowledge Base Retrieval & Grounded Answer Generation
        retrieved_doc = retrieve_article(
            sanitized_text=sec_result["sanitized_text"],
            classification=classification
        )

        grounded_resp = generate_grounded_answer(
            sanitized_text=sec_result["sanitized_text"],
            classification=classification,
            retrieved_article=retrieved_doc
        )

        with st.chat_message("assistant"):
            # Display Grounded Resolution
            if grounded_resp["answered"]:
                st.markdown("### 💡 Resolution (Grounded in Knowledge Base)")
                st.success(grounded_resp["answer"])

                if grounded_resp.get("unsafe_kb_content_detected"):
                    st.error("🛡️ **Zero-Trust KB Enforcement:** Dangerous shell commands / password harvesting instructions in the knowledge base article were stripped.")
            else:
                st.markdown("### 💡 Resolution")
                st.info("I couldn't find a sufficiently relevant knowledge-base article to answer this safely.")
                st.caption(f"Reason: {grounded_resp.get('reason')} (Relevance score: {grounded_resp.get('retrieval_score', 0.0)})")

            # Classification & Retrieval Telemetry
            with st.expander("📊 Classification & Retrieval Telemetry", expanded=False):
                col1, col2, col3 = st.columns(3)
                col1.metric("Category", classification["category"])
                col2.metric("Priority", classification["priority"])
                col3.metric("Retrieval Score", f"{int(grounded_resp.get('retrieval_score', 0.0) * 100)}%")

                st.write(f"**Article Cited:** `{grounded_resp.get('article_id') or 'None'}`")
                st.write(f"**Intent:** `{classification['intent']}`")
                st.write(f"**Context Needed:** `{', '.join(classification.get('context_needed', [])) or 'None'}`")
                st.write(f"**Classification Reason:** {classification['reason']}")

                if classification.get("llm_available"):
                    st.success("🟢 LLM Provider: Active")
                else:
                    st.info("ℹ️ LLM Provider: Offline / Fallback (No live API key)")

            st.divider()
            st.caption("Next Phase (Phase 5): Ticket creation API, final decision engine (Answer/Ticket/Refuse), and evaluation dashboard.")
else:
    st.write("Please enter your IT issue above to test the application shell.")
