import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest


def analyze_login_logs(df):
    """Identify unusual login patterns using local ML."""

    if df is None or df.empty:
        return pd.DataFrame(), "No login data available."

    required = {"ip_address", "status"}

    if not required.issubset(df.columns):
        return pd.DataFrame(), "Required login columns are missing."

    data = df.copy()
    data["status"] = data["status"].astype(str).str.lower()

    summary = data.groupby("ip_address").agg(
        total_attempts=("status", "count"),
        failed_attempts=(
            "status",
            lambda x: x.isin(["failed", "failure"]).sum()
        )
    ).reset_index()

    summary["failure_rate"] = (
        summary["failed_attempts"] /
        summary["total_attempts"]
    )

    summary["ML_anomaly"] = 0
    summary["reason"] = "No unusual pattern detected"

    if len(summary) >= 5:
        features = summary[
            ["total_attempts", "failed_attempts", "failure_rate"]
        ].fillna(0)

        model = IsolationForest(
            contamination="auto",
            random_state=42
        )

        predictions = model.fit_predict(features)
        summary["ML_anomaly"] = (predictions == -1).astype(int)

    # Simple defensive rules
    suspicious = (
        (summary["failed_attempts"] >= 3) |
        (
            (summary["total_attempts"] >= 3) &
            (summary["failure_rate"] >= 0.7)
        )
    )

    summary.loc[suspicious, "reason"] = (
        "Repeated failed login activity"
    )

    summary.loc[
        summary["ML_anomaly"] == 1, "reason"
    ] = "Unusual login pattern flagged by ML"

    return summary, "Login analysis completed."


def analyze_dns_traffic(df):
    """Analyze DNS traffic patterns using local ML."""

    if df is None or df.empty:
        return pd.DataFrame(), "No DNS data available."

    data = df.copy()

    if "Info" not in data.columns:
        return pd.DataFrame(), "DNS Info column is missing."

    if "Length" not in data.columns:
        data["Length"] = 0

    data["Length"] = pd.to_numeric(
        data["Length"], errors="coerce"
    ).fillna(0)

    data["domain"] = (
        data["Info"]
        .astype(str)
        .str.extract(r"([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")[0]
        .fillna("Unknown")
    )

    summary = data.groupby("domain").agg(
        packet_count=("domain", "count"),
        average_packet_length=("Length", "mean")
    ).reset_index()

    summary["ML_anomaly"] = 0
    summary["reason"] = "No unusual pattern detected"

    if len(summary) >= 5:
        features = summary[
            ["packet_count", "average_packet_length"]
        ].fillna(0)

        model = IsolationForest(
            contamination="auto",
            random_state=42
        )

        predictions = model.fit_predict(features)
        summary["ML_anomaly"] = (predictions == -1).astype(int)

        summary.loc[
            summary["ML_anomaly"] == 1, "reason"
        ] = "Unusual DNS pattern flagged by ML"

    return summary, "DNS analysis completed."