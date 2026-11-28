import json
from pathlib import Path
import streamlit as st
from core.security import validate_and_sanitize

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
st.caption("Phase 2: Security Gate & Input Validation")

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

# Main Chat Interface with Security Gate
st.subheader("Report an IT Issue")

user_issue = st.chat_input("Describe your IT issue (e.g., VPN drops, software request)...")

if user_issue is not None:
    # Run deterministic Phase 2 Security Gate
    sec_result = validate_and_sanitize(user_issue, selected_user)

    if not sec_result["valid"]:
        st.error(f"❌ Input Validation Error: {sec_result['error']}")
    else:
        # Display the submitted (and safely sanitized) user message
        with st.chat_message("user"):
            st.write(sec_result["sanitized_text"])
            
            # Surface security metadata transparently
            if sec_result["secrets_detected"] or sec_result["injection_detected"] or sec_result["impersonation_detected"] or sec_result.get("security_agent_tampering_detected"):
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

        # Placeholder for AI Engine (Phase 3+)
        with st.chat_message("assistant"):
            st.info("The AI processing engine will be implemented in the next phase.")
else:
    st.write("Please enter your IT issue above to test the application shell.")
