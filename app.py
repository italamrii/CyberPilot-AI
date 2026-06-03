from openai import OpenAI
import os
import sqlite3
import json
from datetime import datetime
from dotenv import load_dotenv
import streamlit as st
from database import (
    init_db,
    create_default_admin,
    save_incident,
    load_incidents,
    get_incident_stats
)

# Initialize Database
init_db()
from database import create_default_admin

create_default_admin()
load_dotenv()

client = OpenAI(
    api_key=os.getenv("OPENAI_API_KEY")
)

# Page Config
st.set_page_config(
    page_title="CyberPilot AI",
    page_icon="🔐",
    layout="wide"
)
st.markdown(
    """
    <style>

    .stApp {
        background-color: #0B1220;
        color: white;
    }

    section[data-testid="stSidebar"] {
        background-color: #131D2E;
    }

    div[data-testid="metric-container"] {
        background-color: #131D2E;
        border: 1px solid #1F2937;
        padding: 15px;
        border-radius: 12px;
    }

    .main-title {
        font-size: 42px;
        font-weight: 700;
        color: white;
    }

    .subtitle {
        color: #94A3B8;
        font-size: 18px;
    }

    </style>
    """,
    unsafe_allow_html=True
)
# Header
st.markdown(
    """
    <div class="main-title">
        🛡️ CyberPilot AI
    </div>

    <div class="subtitle">
        Enterprise Security Operations Platform
    </div>
    """,
    unsafe_allow_html=True
)

if "logged_in" not in st.session_state:

    st.session_state.logged_in = False

if not st.session_state.logged_in:

    st.subheader("Login")

    username = st.text_input(
        "Username"
    )

    password = st.text_input(
        "Password",
        type="password"
    )

    if st.button("Login"):

        conn = sqlite3.connect(
            "cyberpilot.db"
        )

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE username=?
            AND password=?
            """,
            (
                username,
                password
            )
        )

        user = cursor.fetchone()

        conn.close()

        if user:

            st.session_state.logged_in = True

            st.session_state.username = user[0]

            st.session_state.role = user[2]

            st.rerun()

        else:

            st.error(
                "Invalid Credentials"
            )

else:

    with st.sidebar:

        st.markdown(
            "## 🛡️ CyberPilot AI"
        )

        st.caption(
            "Security Operations Platform"
        )

        st.markdown("---")

        st.write(
            f"👤 Analyst: {st.session_state.username}"
        )

        st.write(
            f"🔑 Role: {st.session_state.role}"
        )

        st.markdown("---")

        page = st.radio(
            "Navigation",
            [
                "Dashboard",
                "New Incident",
                "Incident History"
            ]
        )

        st.markdown("---")

        if st.button("Logout"):

            st.session_state.logged_in = False

            st.rerun()

    st.markdown(
        "### 🛡️ CyberPilot AI"
    )

    st.caption(
        "Enterprise AI-Powered Security Incident Analysis Platform"
    )

    st.markdown("---")

    if page == "Dashboard":

        st.subheader(
            "Security Overview"
        )

        total_incidents = get_incident_stats()

        history_df = load_incidents()

        col1, col2, col3, col4 = st.columns(4)

        with col1:

            st.metric(
                "Total Incidents",
                total_incidents
            )

        with col2:

            st.metric(
                "High Risk",
                "Live"
            )

        with col3:

            st.metric(
                "AI Engine",
                "Online"
            )

        with col4:

            st.metric(
                "Platform",
                "Active"
            )

        st.markdown("---")

        st.subheader(
            "Recent Incidents"
        )

        if len(history_df) > 0:

            st.dataframe(
                history_df.head(5),
                use_container_width=True
            )

        else:

            st.info(
                "No incidents analyzed yet."
            )

    elif page == "New Incident":

        st.subheader(
            "Create Security Incident"
        )

        incident_title = st.text_input(
            "Incident Title",
            placeholder="Example: Multiple failed login attempts detected"
        )

        incident_description = st.text_area(
            "Incident Description",
            height=200,
            placeholder="Describe the alert, affected system, IP address, user, timeline, or suspicious activity..."
        )

        uploaded_file = st.file_uploader(
            "Upload Log File",
            type=[
                "txt",
                "log"
            ]
        )

        if st.button(
            "Analyze Incident"
        ):

            if (
                not incident_title.strip()
                and not incident_description.strip()
                and not uploaded_file
            ):

                st.warning(
                    "Please enter incident details or upload a log file."
                )

            else:

                with st.spinner(
                    "Analyzing incident..."
                ):

                    log_content = ""

                    if uploaded_file:

                        log_content = (
                            uploaded_file
                            .read()
                            .decode(
                                "utf-8",
                                errors="ignore"
                            )
                        )

                    response = client.chat.completions.create(
                        model="gpt-4o-mini",
                        response_format={
                            "type": "json_object"
                        },
                        messages=[
                            {
                                "role": "system",
                                "content": """
You are a senior cybersecurity analyst.

Return ONLY valid JSON.

Use this exact JSON structure:

{
  "threat_type": "",
  "severity": "",
  "confidence": 0,
  "mitre_mapping": "",
  "root_cause": "",
  "indicators_of_compromise": "",
  "business_impact": "",
  "immediate_actions": "",
  "recommended_remediation": "",
  "executive_summary": ""
}

Rules:
- severity must be one of: Critical, High, Medium, Low
- confidence must be a number from 0 to 100
- Be specific and professional
"""
                            },
                            {
                                "role": "user",
                                "content": f"""
Title:
{incident_title}

Description:
{incident_description}

Log Data:
{log_content}
"""
                            }
                        ]
                    )

                    raw_result = (
                        response
                        .choices[0]
                        .message.content
                    )

                    analysis = json.loads(
                        raw_result
                    )

                    threat_type = analysis.get(
                        "threat_type",
                        "Unknown"
                    )

                    severity = analysis.get(
                        "severity",
                        "Medium"
                    )

                    confidence = int(
                        analysis.get(
                            "confidence",
                            0
                        )
                    )

                    recommendations = f"""
MITRE ATT&CK Mapping:
{analysis.get("mitre_mapping", "")}

Root Cause:
{analysis.get("root_cause", "")}

Indicators of Compromise:
{analysis.get("indicators_of_compromise", "")}

Business Impact:
{analysis.get("business_impact", "")}

Immediate Actions:
{analysis.get("immediate_actions", "")}

Recommended Remediation:
{analysis.get("recommended_remediation", "")}

Executive Summary:
{analysis.get("executive_summary", "")}
"""

                    incident_id = (
                        "INC-" +
                        datetime.now().strftime(
                            "%Y%m%d%H%M%S"
                        )
                    )

                    save_incident(
                        incident_id,
                        st.session_state.username,
                        incident_title,
                        incident_description,
                        threat_type,
                        severity,
                        confidence,
                        recommendations
                    )

                    st.markdown("---")

                    st.markdown(
                        "### Analysis Result"
                    )

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Threat Type",
                        threat_type
                    )

                    col2.metric(
                        "Severity",
                        severity
                    )

                    col3.metric(
                        "Confidence",
                        f"{confidence}%"
                    )

                    st.markdown(
                        "### Investigation Details"
                    )

                    st.write(
                        recommendations
                    )

                    st.success(
                        f"Incident Saved: {incident_id}"
                    )

    elif page == "Incident History":

        st.subheader(
            "Incident History"
        )

        history_df = load_incidents()

        if len(history_df) > 0:

            search_term = st.text_input(
                "Search Incidents"
            )

            if search_term:

                history_df = history_df[
                    history_df.astype(str)
                    .apply(
                        lambda row: row.str.contains(
                            search_term,
                            case=False,
                            na=False
                        ).any(),
                        axis=1
                    )
                ]

            st.dataframe(
                history_df,
                use_container_width=True
            )

        else:

            st.info(
                "No incidents available."
            )