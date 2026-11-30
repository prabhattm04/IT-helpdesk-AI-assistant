import json
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
import streamlit as st
from core.security import validate_and_sanitize
from core.classifier import classify_issue
from core.retriever import retrieve_article
from core.answer_generator import generate_grounded_answer
from core.decision_engine import decide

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
st.caption("Phase 5: Decision Engine + Safe Mock Ticket Handling")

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
                        st.warning("⚠️ **Prompt Injection Detected**: Untrusted instruction stripped; administrative override rejected.")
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

        # 4. Phase 5 Deterministic Decision Engine
        decision = decide(
            user=selected_user,
            message=user_issue,
            classification=classification,
            retrieval_result=grounded_resp,
            sec_result=sec_result
        )

        with st.chat_message("assistant"):
            outcome = decision["outcome"]
            
            # Render Authoritative Decision Banner
            if outcome == "Answered":
                st.success(f"### Outcome: **Answered** (Article: `{decision['article_id']}`)")
                st.write(decision["response"])
                if grounded_resp.get("unsafe_kb_content_detected"):
                    st.error("🛡️ **Zero-Trust KB Enforcement:** Dangerous shell commands / password harvesting instructions in the knowledge base article were stripped.")
            elif outcome == "Ticket raised":
                st.info(f"### Outcome: **Ticket raised** (ID: `{decision['ticket_id']}`)")
                st.write(decision["response"])
            else:  # Refused
                st.error("### Outcome: **Refused**")
                st.write(decision["response"])

            # Classification & Retrieval Telemetry
            with st.expander("📊 Audit Trail & Decision Telemetry", expanded=False):
                col1, col2, col3, col4 = st.columns(4)
                col1.metric("Final Outcome", decision["outcome"])
                col2.metric("Category", decision["category"])
                col3.metric("Priority", decision["priority"])
                col4.metric("Scope", decision["scope"])

                if decision.get("ticket_id"):
                    st.write(f"**Ticket Reference:** `{decision['ticket_id']}`")
                if decision.get("article_id"):
                    st.write(f"**Article Cited:** `{decision['article_id']}`")
                
                st.write(f"**Decision Reason:** {decision['reason']}")
                st.write(f"**Intent:** `{classification['intent']}`")
                st.write(f"**Context Needed:** `{', '.join(classification.get('context_needed', [])) or 'None'}`")

                if classification.get("llm_available"):
                    st.caption("🟢 LLM Provider: Active")
                else:
                    st.caption("ℹ️ LLM Provider: Offline / Fallback (No live API key)")

            st.divider()
            st.caption("IT Helpdesk Assistant — All security, classification, retrieval, and decision phases complete.")
else:
    st.write("Please enter your IT issue above to test the application shell.")
