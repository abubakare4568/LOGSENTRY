
import streamlit as st
import pandas as pd
import ipaddress
from io import BytesIO
from datetime import datetime

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet


# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="LOGSENTRY",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ LOGSENTRY")
st.caption("Security Log Analysis & Investigation System")


# -------------------------------
# SESSION STATE
# -------------------------------

if "logs" not in st.session_state:
    st.session_state.logs = None


# -------------------------------
# LOG ANALYSIS FUNCTION
# -------------------------------

def analyze_logs(data):

    required_columns = ["Time", "IP Address", "Event"]

    for column in required_columns:
        if column not in data.columns:
            st.error(f"Missing column: {column}")
            return None

    df = data.copy()

    df["IP Address"] = df["IP Address"].astype(str).str.strip()
    df["Event"] = df["Event"].astype(str).str.strip()

    failed_events = df["Event"].str.lower().apply(
        lambda event: any(
            word in event
            for word in ["fail", "failure", "denied"]
        )
    )

    failed_counts = (
        df[failed_events]
        .groupby("IP Address")
        .size()
    )

    df["Failed Attempts"] = (
        df["IP Address"]
        .map(failed_counts)
        .fillna(0)
        .astype(int)
    )

    def classify_risk(count):

        if count >= 5:
            return "High"

        elif count >= 3:
            return "Medium"

        else:
            return "Low"

    df["Risk Level"] = df["Failed Attempts"].apply(
        classify_risk
    )

    df["Status"] = df["Failed Attempts"].apply(
        lambda count: "Review" if count >= 2 else "Normal"
    )

    def validate_ip(value):

        try:
            ipaddress.ip_address(value)
            return "Valid"

        except ValueError:
            return "Invalid"

    df["IP Validation"] = df["IP Address"].apply(
        validate_ip
    )

    return df


# -------------------------------
# IP SUMMARY FUNCTION
# -------------------------------

def create_ip_summary(df):

    summary = (
        df.groupby("IP Address")
        .agg(
            Total_Events=("Event", "count"),
            Failed_Attempts=("Failed Attempts", "max")
        )
        .reset_index()
    )

    def risk_level(count):

        if count >= 5:
            return "High"

        elif count >= 3:
            return "Medium"

        return "Low"

    summary["Risk Level"] = summary["Failed_Attempts"].apply(
        risk_level
    )

    summary["Status"] = summary["Failed_Attempts"].apply(
        lambda count: "Review" if count >= 2 else "Normal"
    )

    return summary


# -------------------------------
# PDF REPORT FUNCTION
# -------------------------------

def create_pdf(df):

    buffer = BytesIO()

    document = SimpleDocTemplate(buffer)

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "LOGSENTRY Security Report",
            styles["Title"]
        )
    )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph(
            "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M"),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    summary = create_ip_summary(df)

    report_data = [
        ["IP Address", "Total Events", "Failed", "Risk"]
    ]

    for _, row in summary.iterrows():

        report_data.append([
            str(row["IP Address"]),
            str(row["Total_Events"]),
            str(row["Failed_Attempts"]),
            str(row["Risk Level"])
        ])

    table = Table(report_data, repeatRows=1)

    table.setStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8)
    ])

    elements.append(table)

    document.build(elements)

    buffer.seek(0)

    return buffer


# -------------------------------
# SIDEBAR NAVIGATION
# -------------------------------

st.sidebar.title("LOGSENTRY MENU")

page = st.sidebar.radio(
    "Choose Page",
    [
        "Dashboard",
        "Upload Logs",
        "Security Alerts",
        "Investigation",
        "Reports",
        "About"
    ]
)


# -------------------------------
# UPLOAD LOGS
# -------------------------------

if page == "Upload Logs":

    st.header("📂 Upload Security Logs")

    uploaded_file = st.file_uploader(
        "Choose your CSV file",
        type=["csv"]
    )

    if uploaded_file is not None:

        try:

            raw_data = pd.read_csv(uploaded_file)

            analyzed_data = analyze_logs(raw_data)

            if analyzed_data is not None:

                st.session_state.logs = analyzed_data

                st.success(
                    "Logs uploaded and analyzed successfully!"
                )

                st.dataframe(
                    analyzed_data,
                    use_container_width=True,
                    hide_index=True
                )

        except Exception as error:

            st.error(f"Upload Error: {error}")


# -------------------------------
# DASHBOARD
# -------------------------------

elif page == "Dashboard":

    st.header("📊 Security Dashboard")

    if st.session_state.logs is None:

        st.info("Please upload a CSV file first.")

    else:

        df = st.session_state.logs

        summary = create_ip_summary(df)

        total_events = len(df)

        failed_events = df["Event"].str.lower().apply(
            lambda event: any(
                word in event
                for word in ["fail", "failure", "denied"]
            )
        ).sum()

        successful_events = df["Event"].str.lower().str.contains(
            "success",
            na=False
        ).sum()

        review_ips = summary[
            summary["Status"] == "Review"
        ]["IP Address"].nunique()

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Events", total_events)

        col2.metric("Failed Logins", int(failed_events))

        col3.metric("Successful Logins", int(successful_events))

        col4.metric("IPs to Review", int(review_ips))

        st.divider()

        st.subheader("Risk Distribution")

        risk_counts = (
            summary["Risk Level"]
            .value_counts()
            .reindex(
                ["High", "Medium", "Low"],
                fill_value=0
            )
        )

        st.bar_chart(risk_counts)

        st.subheader("Security Event Filtering")

        selected_risk = st.selectbox(
            "Select Risk Level",
            ["All", "High", "Medium", "Low"]
        )

        if selected_risk == "All":

            filtered_data = df

        else:

            filtered_data = df[
                df["Risk Level"] == selected_risk
            ]

        st.write(
            "Events Found:",
            len(filtered_data)
        )

        st.dataframe(
            filtered_data,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("IP Activity Summary")

        st.dataframe(
            summary,
            use_container_width=True,
            hide_index=True
        )


# -------------------------------
# SECURITY ALERTS
# -------------------------------

elif page == "Security Alerts":

    st.header("🚨 Security Alerts Panel")

    if st.session_state.logs is None:

        st.info("Upload logs first.")

    else:

        df = st.session_state.logs

        summary = create_ip_summary(df)

        alerts = summary[
            summary["Risk Level"].isin(
                ["High", "Medium"]
            )
        ]

        if alerts.empty:

            st.success(
                "No High or Medium risk alerts found."
            )

        else:

            st.warning(
                f"{len(alerts)} IP address(es) need review."
            )

            st.dataframe(
                alerts,
                use_container_width=True,
                hide_index=True
            )

        st.subheader("All IP Activity")

        st.dataframe(
            summary,
            use_container_width=True,
            hide_index=True
        )


# -------------------------------
# IP INVESTIGATION
# -------------------------------

elif page == "Investigation":

    st.header("🔍 IP Investigation")

    if st.session_state.logs is None:

        st.info("Upload logs first.")

    else:

        df = st.session_state.logs

        summary = create_ip_summary(df)

        ip_list = sorted(
            df["IP Address"].unique()
        )

        selected_ip = st.selectbox(
            "Select IP Address",
            ip_list
        )

        ip_data = df[
            df["IP Address"] == selected_ip
        ]

        ip_summary = summary[
            summary["IP Address"] == selected_ip
        ].iloc[0]

        failed_count = int(
            ip_summary["Failed_Attempts"]
        )

        total_events = int(
            ip_summary["Total_Events"]
        )

        st.subheader("Investigation Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Total Events",
            total_events
        )

        col2.metric(
            "Failed Attempts",
            failed_count
        )

        col3.metric(
            "Risk Level",
            ip_summary["Risk Level"]
        )

        if failed_count >= 5:

            st.error(
                "High Risk - Further investigation recommended."
            )

        elif failed_count >= 3:

            st.warning(
                "Medium Risk - Review this activity."
            )

        else:

            st.success(
                "Low Risk - Continue normal monitoring."
            )

        st.subheader("Event History")

        st.dataframe(
            ip_data,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Event Summary")

        st.bar_chart(
            ip_data["Event"].value_counts()
        )


# -------------------------------
# REPORTS
# -------------------------------

elif page == "Reports":

    st.header("📄 Security Reports")

    if st.session_state.logs is None:

        st.info("Upload logs first.")

    else:

        df = st.session_state.logs

        summary = create_ip_summary(df)

        st.subheader("IP-wise Report")

        st.dataframe(
            summary,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download CSV Report",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name="logsentry_report.csv",
            mime="text/csv"
        )

        pdf_report = create_pdf(df)

        st.download_button(
            "Download PDF Report",
            data=pdf_report,
            file_name="logsentry_security_report.pdf",
            mime="application/pdf"
        )


# -------------------------------
# ABOUT
# -------------------------------

elif page == "About":

    st.header("About LOGSENTRY")

    st.write("""
    LOGSENTRY is an educational security log analysis project.

    Its main features include:

    1. Security log analysis.
    2. Failed login detection.
    3. IP address investigation.
    4. Risk classification.
    5. Security alert monitoring.
    6. Event filtering.
    7. PDF report generation.
    8. CSV report generation.

    Risk levels are based on failed login thresholds.
    They do not prove that an IP address is malicious.

    This project is designed for defensive cybersecurity learning.
    """)
