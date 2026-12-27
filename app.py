import streamlit as st
import pandas as pd
from pathlib import Path
import re

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="SecureWatch | SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}
[data-testid="stSidebar"] {
    background: #111a2e;
}
h1, h2, h3 {
    color: #e5edff !important;
}
p, label {
    color: #b8c5dc;
}
div[data-testid="stMetric"] {
    background: #151f35;
    border: 1px solid #263957;
    padding: 18px;
    border-radius: 12px;
}
div[data-testid="stMetricValue"] {
    color: #38bdf8;
}
.alert-card {
    background: #18243a;
    border-left: 4px solid #ef4444;
    padding: 14px;
    border-radius: 8px;
    margin: 8px 0;
}
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------

st.markdown("# 🛡️ SecureWatch")
st.markdown("### CYBERSECURITY MONITORING & THREAT DETECTION")
st.caption("Security Operations Center | Integrated Monitoring Platform")

st.divider()

# ---------------- SIDEBAR ----------------

st.sidebar.markdown("# 🛡️ SecureWatch")
st.sidebar.caption("SOC Monitoring Platform")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Login Analytics",
        "Threat Detection",
        "Network Monitoring",
        "Reports"
    ]
)

st.sidebar.divider()
st.sidebar.markdown("**System Information**")
st.sidebar.success("Monitoring System Active")
st.sidebar.caption("Login Dataset: Synthetic Records")
st.sidebar.caption("Network Dataset: Wireshark CSV")

# ---------------- LOAD LOGIN DATA ----------------

file_path = Path("login_logs.csv")

if not file_path.exists():
    st.error("login_logs.csv file not found!")
    st.stop()

try:
    df = pd.read_csv(file_path)

    required = [
        "timestamp", "username", "ip_address", "status"
    ]

    if not all(col in df.columns for col in required):
        st.error("Required CSV columns are missing.")
        st.stop()

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce"
    )

    df["status"] = (
        df["status"].astype(str).str.strip().str.upper()
    )

    df["ip_address"] = df["ip_address"].astype(str).str.strip()
    df["username"] = df["username"].astype(str).str.strip()

    df = df.dropna(subset=["timestamp"])

    if df.empty:
        st.error("No valid login records found.")
        st.stop()

except Exception as error:
    st.error(f"Unable to load login dataset: {error}")
    st.stop()

# ---------------- SEARCH & FILTERS ----------------

st.sidebar.divider()
st.sidebar.subheader("🔎 Search & Filters")

search_ip = st.sidebar.text_input(
    "Search IP Address",
    placeholder="Enter IP address"
)

search_user = st.sidebar.text_input(
    "Search Username",
    placeholder="Enter username"
)

min_date = df["timestamp"].min().date()
max_date = df["timestamp"].max().date()

start_date = st.sidebar.date_input(
    "Start Date",
    value=min_date,
    min_value=min_date,
    max_value=max_date
)

end_date = st.sidebar.date_input(
    "End Date",
    value=max_date,
    min_value=min_date,
    max_value=max_date
)

statuses = sorted(df["status"].unique().tolist())

selected_status = st.sidebar.multiselect(
    "Login Status",
    statuses,
    default=statuses
)

filtered_df = df[
    (df["status"].isin(selected_status)) &
    (df["timestamp"].dt.date >= start_date) &
    (df["timestamp"].dt.date <= end_date)
]

if search_ip:
    filtered_df = filtered_df[
        filtered_df["ip_address"].str.contains(
            search_ip, case=False, na=False, regex=False
        )
    ]

if search_user:
    filtered_df = filtered_df[
        filtered_df["username"].str.contains(
            search_user, case=False, na=False, regex=False
        )
    ]

st.sidebar.caption(
    f"Records matching filters: {len(filtered_df)}"
)

# ---------------- LOGIN DETECTION ----------------

failed = filtered_df[
    filtered_df["status"] == "FAILED"
]

successful = filtered_df[
    filtered_df["status"] == "SUCCESS"
]

THRESHOLD = 3

ip_counts = failed.groupby("ip_address").size()

suspicious_ips = ip_counts[
    ip_counts >= THRESHOLD
].sort_values(ascending=False)

user_counts = failed.groupby("username").size()

# ---------------- NETWORK DATA ----------------

network_path = Path("dns_traffic.csv")

network_df = pd.DataFrame()
network_error = None

if network_path.exists() and network_path.stat().st_size > 0:
    try:
        network_df = pd.read_csv(network_path)
        network_df.columns = network_df.columns.str.strip()

        required_network = [
            "Source", "Destination", "Protocol", "Length", "Info"
        ]

        if not all(col in network_df.columns for col in required_network):
            network_error = "Required network CSV columns are missing."
            network_df = pd.DataFrame()
        else:
            network_df["Length"] = pd.to_numeric(
                network_df["Length"], errors="coerce"
            )
            network_df["Info"] = (
                network_df["Info"].fillna("").astype(str)
            )

            network_df["Query Type"] = network_df["Info"].apply(
                lambda x: (
                    re.search(r"\b(AAAA|HTTPS|A)\b", x).group(1)
                    if re.search(r"\b(AAAA|HTTPS|A)\b", x)
                    else "Other"
                )
            )

    except Exception as error:
        network_error = str(error)
        network_df = pd.DataFrame()
else:
    network_error = "DNS traffic CSV is missing or empty."

# ---------------- MAIN DASHBOARD ----------------

if page == "Dashboard":

    st.subheader("📊 Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Logins", len(filtered_df))
    c2.metric("Successful", len(successful))
    c3.metric("Failed Attempts", len(failed))
    c4.metric("Suspicious IPs", len(suspicious_ips))

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("📈 Login Status")
        if not filtered_df.empty:
            st.bar_chart(filtered_df["status"].value_counts())
        else:
            st.info("No records available.")

    with right:
        st.subheader("👤 Failed Attempts by User")
        if not user_counts.empty:
            st.bar_chart(user_counts)
        else:
            st.info("No failed attempts.")

    st.divider()

    st.subheader("🌐 Failed Attempts by IP")
    if not ip_counts.empty:
        st.bar_chart(ip_counts)
    else:
        st.info("No failed login activity.")

    st.subheader("📅 Daily Login Activity")
    if not filtered_df.empty:
        daily = filtered_df.groupby(
            filtered_df["timestamp"].dt.date
        ).size()
        st.line_chart(daily)
    else:
        st.info("No daily activity available.")

    st.divider()
    st.subheader("🌐 Network Monitoring Status")

    if not network_df.empty:
        n1, n2 = st.columns(2)
        n1.metric("Captured DNS Packets", len(network_df))
        n2.metric(
            "Unique Network Sources",
            network_df["Source"].nunique()
        )
        st.success("Network monitoring data loaded.")
    else:
        st.warning(network_error)

# ---------------- LOGIN ANALYTICS ----------------

elif page == "Login Analytics":

    st.subheader("📊 Login Analytics")
    st.write("Detailed login activity and user analysis.")

    st.metric("Total Records", len(filtered_df))

    st.subheader("Login Records")
    st.dataframe(
        filtered_df.sort_values(
            "timestamp", ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Failed Attempts by Username")
    if not user_counts.empty:
        st.bar_chart(user_counts)
    else:
        st.info("No failed login attempts.")

# ---------------- THREAT DETECTION ----------------

elif page == "Threat Detection":

    st.subheader("🚨 Threat Detection Center")

    st.caption(
        f"Rule-based detection: {THRESHOLD} or more failed attempts per IP"
    )

    if not suspicious_ips.empty:

        st.error(
            f"{len(suspicious_ips)} suspicious IP address(es) detected."
        )

        for ip, count in suspicious_ips.items():
            st.markdown(
                f"""
                <div class="alert-card">
                    <b>🚨 HIGH PRIORITY ALERT</b><br>
                    IP Address: {ip}<br>
                    Failed Attempts: {count}
                </div>
                """,
                unsafe_allow_html=True
            )

        report = suspicious_ips.reset_index()
        report.columns = ["IP Address", "Failed Attempts"]
        report["Severity"] = "HIGH"

        st.dataframe(
            report,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No suspicious IP activity detected.")

    st.info(
        "Training detector: An IP is flagged after reaching "
        "the configured failed-login threshold."
    )

# ---------------- NETWORK MONITORING ----------------

elif page == "Network Monitoring":

    st.subheader("🌐 Network Traffic Monitoring")
    st.caption("Wireshark DNS Traffic Analysis")

    if network_df.empty:
        st.error(network_error)
        st.stop()

    n1, n2, n3, n4 = st.columns(4)

    n1.metric("Total Packets", len(network_df))
    n2.metric(
        "Unique Sources",
        network_df["Source"].nunique()
    )
    n3.metric(
        "Unique Destinations",
        network_df["Destination"].nunique()
    )
    n4.metric(
        "Total Traffic",
        f"{network_df['Length'].sum() / 1024:.2f} KB"
    )

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("📊 DNS Query Types")
        st.bar_chart(network_df["Query Type"].value_counts())

    with right:
        st.subheader("📦 Protocol Distribution")
        st.bar_chart(network_df["Protocol"].value_counts())

    st.divider()

    st.subheader("🌐 Top DNS Domains")

    domain_pattern = (
        r"\b(?:AAAA|HTTPS|A)\s+"
        r"([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"
    )

    network_df["Domain"] = network_df["Info"].str.extract(
        domain_pattern, expand=False
    )

    domains = network_df["Domain"].dropna().value_counts().head(10)

    if not domains.empty:
        st.bar_chart(domains)
    else:
        st.info("No identifiable DNS domains found.")

    st.divider()

    st.subheader("🔍 Network Address Analysis")

    ip_summary = pd.concat([
        network_df["Source"].value_counts().rename("Sent Packets"),
        network_df["Destination"].value_counts().rename("Received Packets")
    ], axis=1).fillna(0).astype(int)

    st.dataframe(
        ip_summary,
        use_container_width=True
    )

    st.subheader("📋 Captured Network Records")

    st.dataframe(
        network_df,
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        "Analysis of locally captured network traffic. "
        "Domain and packet counts are observations, not threat verdicts."
    )

# ---------------- REPORTS ----------------

elif page == "Reports":

    st.subheader("📁 Security Reports")

    report = suspicious_ips.reset_index()
    report.columns = ["IP Address", "Failed Attempts"]

    if not report.empty:
        report["Severity"] = "HIGH"
    else:
        report["Severity"] = pd.Series(dtype="str")

    st.write("Suspicious IP Summary")

    st.dataframe(
        report,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        label="⬇️ Download Security Report",
        data=report.to_csv(index=False).encode("utf-8"),
        file_name="security_alerts.csv",
        mime="text/csv"
    )

    st.write("Complete Login Records")

    st.download_button(
        label="⬇️ Download Login Records",
        data=filtered_df.to_csv(index=False).encode("utf-8"),
        file_name="login_records.csv",
        mime="text/csv"
    )

    if not network_df.empty:
        st.write("Network Traffic Records")

        st.download_button(
            label="⬇️ Download Network Report",
            data=network_df.to_csv(index=False).encode("utf-8"),
            file_name="network_report.csv",
            mime="text/csv"
        )

# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "SecureWatch | Cybersecurity Training Project | "
    "Synthetic Login Data + Local Network Capture"
)