import json
from pathlib import Path
import streamlit as st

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
st.caption("Phase 1: Project Foundation & Runnable Shell")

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

# Main Chat Interface (Phase 1 Shell)
st.subheader("Report an IT Issue")

user_issue = st.chat_input("Describe your IT issue (e.g., VPN drops, software request)...")

if user_issue:
    # Display the submitted issue
    with st.chat_message("user"):
        st.write(user_issue)

    # Placeholder for AI Engine
    with st.chat_message("assistant"):
        st.info("The AI processing engine will be implemented in the next phase.")
else:
    st.write("Please enter your IT issue above to test the application shell.")
