import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path
from collections import Counter
import re

st.set_page_config(
    page_title="SecureWatch Network Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SecureWatch")
st.subheader("Network Traffic Analyzer")
st.caption("DNS Monitoring & Network Analysis")

file_path = Path("dns_traffic.csv")

if not file_path.exists() or file_path.stat().st_size == 0:
    st.error("DNS CSV file is missing or empty.")
    st.stop()

df = pd.read_csv(file_path)

if df.empty:
    st.warning("No packet records available.")
    st.stop()

df.columns = df.columns.str.strip()

required = ["Source", "Destination", "Protocol", "Length", "Info"]

missing = [col for col in required if col not in df.columns]

if missing:
    st.error(f"Missing columns: {missing}")
    st.stop()

df["Length"] = pd.to_numeric(df["Length"], errors="coerce")
df["Info"] = df["Info"].fillna("").astype(str)

# Extract DNS query types
def get_query_type(info):
    match = re.search(
        r"\b(A|AAAA|HTTPS)\b",
        info
    )
    return match.group(1) if match else "Other"

df["Query Type"] = df["Info"].apply(get_query_type)

# Extract domain names from DNS information
def get_domain(info):
    match = re.search(
        r"\b(?:A|AAAA|HTTPS)\s+([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
        info
    )
    return match.group(1) if match else "Not identified"

df["Domain"] = df["Info"].apply(get_domain)

# Dashboard metrics
st.divider()

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Packets", len(df))
c2.metric("DNS Queries", int(df["Info"].str.contains(
    "Standard query ", regex=False
).sum()))
c3.metric("Unique Sources", df["Source"].nunique())
c4.metric(
    "Total Data",
    f"{df['Length'].sum() / 1024:.2f} KB"
)

st.divider()

# Query type chart
st.subheader("📊 DNS Query Type Distribution")

query_counts = df["Query Type"].value_counts()

fig, ax = plt.subplots()
query_counts.plot(kind="bar", ax=ax)
ax.set_xlabel("Query Type")
ax.set_ylabel("Packet Count")
st.pyplot(fig)
plt.close(fig)

# Domain analysis
st.subheader("🌐 Top DNS Domains")

domains = df[df["Domain"] != "Not identified"]["Domain"]
domain_counts = domains.value_counts().head(10)

if not domain_counts.empty:
    st.bar_chart(domain_counts)
else:
    st.info("No identifiable domains found.")

# IP analysis
st.subheader("🔍 Network Address Analysis")

ip_summary = pd.concat([
    df["Source"].value_counts().rename("Sent Packets"),
    df["Destination"].value_counts().rename("Received Packets")
], axis=1).fillna(0).astype(int)

st.dataframe(ip_summary, use_container_width=True)

# Packet information
st.subheader("📦 Packet Length Analysis")

st.write(df["Length"].describe())

st.subheader("📋 Captured DNS Records")

st.dataframe(
    df,
    use_container_width=True,
    hide_index=True
)

st.caption("SecureWatch | Network Monitoring Module")