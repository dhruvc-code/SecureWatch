import streamlit as st
import pandas as pd

st.set_page_config(
    page_title="SecureWatch",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SecureWatch")
st.caption("Cyber Threat Monitoring & Security Analysis Platform")

# Load login records
df = pd.read_csv("login_logs.csv")
df["timestamp"] = pd.to_datetime(df["timestamp"])

failed = df[df["status"] == "FAILED"]
successful = df[df["status"] == "SUCCESS"]

# Detection threshold
threshold = 5

# IP analysis
ip_counts = failed.groupby("ip_address").size()
suspicious_ips = ip_counts[ip_counts >= threshold]

# User analysis
user_counts = failed.groupby("username").size()

# Dashboard metrics
st.header("📊 Login Overview")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Logins", len(df))
c2.metric("Successful", len(successful))
c3.metric("Failed", len(failed))
c4.metric("Suspicious IPs", len(suspicious_ips))

st.divider()

# Login status chart
st.header("Login Status Analysis")
st.bar_chart(df["status"].value_counts())

# Failed attempts by user
st.header("Failed Attempts by Username")
st.bar_chart(user_counts)

# Failed attempts by IP
st.header("Failed Attempts by IP")
st.bar_chart(ip_counts)

# Daily activity
st.header("Daily Login Activity")
daily = df.groupby(df["timestamp"].dt.date).size()
st.line_chart(daily)

# Security alerts
st.header("🚨 Security Alerts")

if not suspicious_ips.empty:
    for ip, count in suspicious_ips.items():
        st.error(f"{ip} - {count} failed login attempts")
else:
    st.success("No suspicious IP detected.")

# Alert table
st.header("Suspicious IP Report")

if not suspicious_ips.empty:
    report = suspicious_ips.reset_index()
    report.columns = ["IP Address", "Failed Attempts"]
    st.dataframe(report, use_container_width=True)
else:
    st.info("No alerts to display.")

# Complete login records
st.header("All Login Records")
st.dataframe(df, use_container_width=True)

st.caption("Training project | Synthetic login data only")