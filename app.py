from openai import OpenAI
import os
import sqlite3
from database import *
import json
import pandas as pd
from fpdf import FPDF
import plotly.express as px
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
def generate_pdf_report(row):

    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    pdf.set_font("Arial", "B", 16)
    pdf.cell(0, 10, "CyberPilot AI Incident Report", ln=True)

    pdf.ln(5)

    pdf.set_font("Arial", "", 11)

    report_lines = [
        f"Incident ID: {row['incident_id']}",
        f"Analyst: {row['analyst']}",
        f"Created At: {row['created_at']}",
        "",
        f"Title: {row['title']}",
        f"Threat Type: {row['threat_type']}",
        f"Severity: {row['severity']}",
        f"Confidence: {row['confidence']}%",
        "",
        f"MITRE ATT&CK Mapping: {row['mitre_mapping']}",
        "",
        f"Root Cause: {row['root_cause']}",
        "",
        f"Indicators of Compromise: {row['indicators_of_compromise']}",
        "",
        f"Business Impact: {row['business_impact']}",
        "",
        f"Immediate Actions: {row['immediate_actions']}",
        "",
        f"Executive Summary: {row['executive_summary']}",
        "",
        f"Recommendations: {row['recommendations']}"
    ]

    for line in report_lines:

        safe_line = str(line).encode(
            "latin-1",
            "replace"
        ).decode(
            "latin-1"
        )

        pdf.multi_cell(0, 8, safe_line)

    return pdf.output(dest="S").encode("latin-1")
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
    <style>

    .stApp {
        background:
            radial-gradient(circle at 20% 20%, rgba(37, 99, 235, 0.18), transparent 30%),
            radial-gradient(circle at 80% 10%, rgba(16, 185, 129, 0.12), transparent 25%),
            linear-gradient(135deg, #050B14 0%, #0B1220 45%, #07111F 100%);
        color: white;
    }

    .stApp::before {
        content: "";
        position: fixed;
        inset: 0;
        background-image:
            linear-gradient(rgba(96, 165, 250, 0.07) 1px, transparent 1px),
            linear-gradient(90deg, rgba(96, 165, 250, 0.07) 1px, transparent 1px);
        background-size: 42px 42px;
        mask-image: linear-gradient(to bottom, rgba(0,0,0,0.8), transparent);
        pointer-events: none;
        z-index: 0;
    }

    .block-container {
        position: relative;
        z-index: 1;
    }

    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0F172A 0%, #111827 100%);
        border-right: 1px solid rgba(148, 163, 184, 0.15);
    }

    div[data-testid="metric-container"] {
        background: rgba(15, 23, 42, 0.88);
        border: 1px solid rgba(59, 130, 246, 0.25);
        padding: 18px;
        border-radius: 16px;
        box-shadow: 0 0 30px rgba(37, 99, 235, 0.08);
    }

    .main-title {
        font-size: 42px;
        font-weight: 800;
        color: white;
        letter-spacing: -0.5px;
    }

    .subtitle {
        color: #93C5FD;
        font-size: 18px;
        margin-top: -8px;
    }

    h1, h2, h3 {
        color: #F8FAFC;
    }

    .stTextInput input,
    .stTextArea textarea {
        background-color: rgba(15, 23, 42, 0.95);
        color: white;
        border: 1px solid rgba(148, 163, 184, 0.25);
        border-radius: 10px;
    }

    .stButton button {
        background: linear-gradient(90deg, #2563EB, #1D4ED8);
        color: white;
        border: 1px solid rgba(147, 197, 253, 0.35);
        border-radius: 10px;
        padding: 0.55rem 1rem;
        font-weight: 600;
    }

    .stButton button:hover {
        border-color: #60A5FA;
        box-shadow: 0 0 20px rgba(37, 99, 235, 0.35);
    }

    .cyber-card {
        background: rgba(15, 23, 42, 0.88);
        border: 1px solid rgba(59, 130, 246, 0.22);
        border-radius: 18px;
        padding: 22px;
        margin-bottom: 18px;
        box-shadow: 0 0 35px rgba(37, 99, 235, 0.08);
    }

    .cyber-card-title {
        font-size: 18px;
        font-weight: 700;
        color: #F8FAFC;
        margin-bottom: 8px;
    }

    .cyber-card-subtitle {
        font-size: 14px;
        color: #94A3B8;
    }

    .severity-high {
        color: #F87171;
        font-weight: 700;
    }

    .severity-medium {
        color: #FBBF24;
        font-weight: 700;
    }

    .severity-low {
        color: #34D399;
        font-weight: 700;
    }
    </style>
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

        st.markdown(
            """
<div class="cyber-card">
    <div class="cyber-card-title">Security Overview</div>
    <div class="cyber-card-subtitle">
        Real-time visibility into analyzed security incidents.
    </div>
</div>
            """,
            unsafe_allow_html=True
        )

        total_incidents = get_incident_stats()
        history_df = load_incidents()

        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        if len(history_df) > 0:

            critical_count = len(history_df[history_df["severity"] == "Critical"])
            high_count = len(history_df[history_df["severity"] == "High"])
            medium_count = len(history_df[history_df["severity"] == "Medium"])
            low_count = len(history_df[history_df["severity"] == "Low"])

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total Incidents", total_incidents)

        with col2:
            st.metric("Critical", critical_count)

        with col3:
            st.metric("High Severity", high_count)

        with col4:
            st.metric("Medium / Low", medium_count + low_count)

        st.markdown("---")

        st.markdown(
            """
<div class="cyber-card">
    <div class="cyber-card-title">Threat Analytics</div>
    <div class="cyber-card-subtitle">
        Visual breakdown of threat types and severity distribution.
    </div>
</div>
            """,
            unsafe_allow_html=True
        )

        if len(history_df) > 0:

            col1, col2 = st.columns(2)

            with col1:

                threat_chart = (
                    history_df["threat_type"]
                    .value_counts()
                    .reset_index()
                )

                threat_chart.columns = [
                    "Threat Type",
                    "Count"
                ]

                fig_threat = px.bar(
                    threat_chart,
                    x="Threat Type",
                    y="Count",
                    title=""
                )

                fig_threat.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                    height=450
                )

                st.plotly_chart(
                    fig_threat,
                    use_container_width=True
                )

            with col2:

                severity_chart = (
                    history_df["severity"]
                    .value_counts()
                    .reset_index()
                )

                severity_chart.columns = [
                    "Severity",
                    "Count"
                ]

                fig_severity = px.pie(
                    severity_chart,
                    names="Severity",
                    values="Count",
                    title="Severity Breakdown"
                )

                fig_severity.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    font_color="white",
                    height=450
                )

                st.plotly_chart(
                    fig_severity,
                    use_container_width=True
                )

        else:

            st.info(
                "No analytics available yet."
            )

        st.markdown("---")

        st.markdown(
            """
<div class="cyber-card">
    <div class="cyber-card-title">Recent Incidents</div>
    <div class="cyber-card-subtitle">
        Latest AI-analyzed security investigations.
    </div>
</div>
            """,
            unsafe_allow_html=True
        )

        if len(history_df) > 0:

            recent_df = history_df.head(5)

            for index, row in recent_df.iterrows():

                severity = str(row["severity"])
                severity_class = "severity-low"

                if severity in ["Critical", "High"]:

                    severity_class = "severity-high"

                elif severity == "Medium":

                    severity_class = "severity-medium"

                threat_type = str(row["threat_type"])

                if len(threat_type) > 60:

                    threat_type = threat_type[:60] + "..."

                incident_id = str(row["incident_id"])
                analyst = str(row["analyst"])
                confidence = str(row["confidence"])
                created_at = str(row["created_at"])

                card_html = f"""
<div class="cyber-card">
    <div class="cyber-card-title">
        {incident_id} - {threat_type}
    </div>
    <div class="cyber-card-subtitle">
        Analyst: {analyst} |
        Confidence: {confidence}% |
        Created: {created_at}
    </div>
    <br>
    <span class="{severity_class}">
        Severity: {severity}
    </span>
</div>
"""

                st.markdown(
                    card_html,
                    unsafe_allow_html=True
                )

        else:

            st.info(
                "No incidents analyzed yet."
            )

    elif page == "New Incident":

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

                    mitre_mapping = analysis.get(
                        "mitre_mapping",
                        "N/A"
                    )

                    root_cause = analysis.get(
                        "root_cause",
                        "Unknown"
                    )

                    business_impact = analysis.get(
                        "business_impact",
                        "Unknown"
                    )

                    ioc = analysis.get(
                        "indicators_of_compromise",
                        "Unknown"
                    )

                    immediate_actions = analysis.get(
                        "immediate_actions",
                        "Unknown"
                    )

                    executive_summary = analysis.get(
                        "executive_summary",
                        "Unknown"
                    )

                    recommended_remediation = analysis.get(
                        "recommended_remediation",
                        "Unknown"
                    )

                    recommendations = f"""
            MITRE ATT&CK Mapping:
            {mitre_mapping}

            Root Cause:
            {root_cause}

            Indicators of Compromise:
            {ioc}

            Business Impact:
            {business_impact}

            Immediate Actions:
            {immediate_actions}

            Recommended Remediation:
            {recommended_remediation}

            Executive Summary:
            {executive_summary}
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

                mitre_mapping,
                root_cause,
                ioc,
                business_impact,
                immediate_actions,
                executive_summary,

                recommendations
            )

                st.markdown("---")

                st.markdown(
                    "### Analysis Result"
                )

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "Threat Type",
                        threat_type
                    )

                with col2:

                    st.metric(
                        "Severity",
                        severity
                    )

                with col3:

                    st.metric(
                        "Confidence",
                        f"{confidence}%"
                    )

                st.markdown(
                    "### Investigation Details"
                )

                st.markdown(
                    f"""
            **MITRE ATT&CK Mapping:** {mitre_mapping}

            **Root Cause:** {root_cause}

            **Indicators of Compromise:** {ioc}

            **Business Impact:** {business_impact}

            **Immediate Actions:** {immediate_actions}

            **Recommended Remediation:** {recommended_remediation}

            **Executive Summary:** {executive_summary}
            """
                )

                st.success(
                    f"Incident Saved: {incident_id}"
                )

    elif page == "Incident History":

        st.markdown(
            """
<div class="cyber-card">
    <div class="cyber-card-title">Incident History</div>
    <div class="cyber-card-subtitle">
        Search, review and investigate all AI-analyzed security incidents.
    </div>
</div>
            """,
            unsafe_allow_html=True
        )

        history_df = load_incidents()
        if len(history_df) > 0:

            csv_file = history_df.to_csv(
                index=False
            ).encode(
                "utf-8"
            )

            st.download_button(
                label="Download Incidents CSV",
                data=csv_file,
                file_name="cyberpilot_incidents.csv",
                mime="text/csv"
            )
        if len(history_df) > 0:

            search_term = st.text_input(
                "Search Incidents",
                placeholder="Search by incident ID, threat type, severity, analyst..."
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

            severity_filter = st.selectbox(
                "Filter by Severity",
                [
                    "All",
                    "Critical",
                    "High",
                    "Medium",
                    "Low"
                ]
            )

            if severity_filter != "All":

                history_df = history_df[
                    history_df["severity"] == severity_filter
                ]

            if len(history_df) > 0:

                for index, row in history_df.iterrows():

                    severity = str(row["severity"])
                    severity_class = "severity-low"

                    if severity in [
                        "Critical",
                        "High"
                    ]:

                        severity_class = "severity-high"

                    elif severity == "Medium":

                        severity_class = "severity-medium"

                    st.markdown(
                        f"""
<div class="cyber-card">
    <div class="cyber-card-title">
        {row["incident_id"]} — {row["threat_type"]}
    </div>
    <div class="cyber-card-subtitle">
        Analyst: {row["analyst"]} |
        Confidence: {row["confidence"]}% |
        Created: {row["created_at"]}
    </div>
    <br>
    <span class="{severity_class}">
        Severity: {severity}
    </span>
</div>
                        """,
                        unsafe_allow_html=True
                    )

                    with st.expander(
                        f"View Details - {row['incident_id']}"
                    ):

                        st.write(
                            row["recommendations"]
                        )
                        pdf_file = generate_pdf_report(row)

                        st.download_button(
                            label=f"Download PDF Report - {row['incident_id']}",
                            data=pdf_file,
                            file_name=f"{row['incident_id']}_report.pdf",
                            mime="application/pdf",
                            key=f"pdf_{row['incident_id']}"
                        )
                        if st.button(
                            f"Delete {row['incident_id']}",
                            key=f"del_{row['incident_id']}"
                        ):

                            delete_incident(
                                row["incident_id"]
                            )

                            st.success(
                                "Incident deleted."
                            )

                            st.rerun()

                        

            else:

                st.warning(
                    "No incidents match your search or filter."
                )

        else:

            st.info(
                "No incidents available."
            )