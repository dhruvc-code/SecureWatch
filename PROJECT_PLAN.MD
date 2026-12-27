# READY NEST CORP
## Winter Internship 2026-27 – Week 1

# SecureWatch
### Cyber Threat Monitoring & Security Analysis Platform

## 1. Problem Statement
Organizations generate login and network logs every day.
Manually checking these logs makes it difficult to identify
suspicious login activity and unusual network behaviour.

SecureWatch is a security monitoring platform that analyzes
sample login and network logs to identify suspicious patterns
and present findings through a dashboard.

## 2. Threats to Detect
- Repeated failed login attempts.
- Suspicious login activity from an IP address.
- Unusual login patterns.
- Unusual DNS and network activity.
- Potential anomalies in login and network records.

These are monitoring indicators, not proof of an attack.

## 3. Feature List
- Login log monitoring.
- Failed login analysis by IP address.
- Threat detection and classification.
- Network and DNS monitoring.
- ML-based anomaly analysis.
- Security reports and CSV export.
- Streamlit monitoring dashboard.

## 4. System Flow

Logs → Parsing → Detection → Classify → Alerts → Report

1. Logs: Load sample login and network records.
2. Parsing: Read and organize log data using Python.
3. Detection: Identify repeated failures and unusual patterns.
4. Classify: Categorize findings by severity.
5. Alerts: Display suspicious activity for review.
6. Report: Present analysis and downloadable reports.

## 5. Technologies Used
- Python
- Pandas
- Streamlit
- Scikit-learn
- SQLite
- Git and GitHub
- Wireshark

## 6. Ethics and Safe Practices
- Use only authorized lab environments and sample data.
- Monitor only networks and systems where permission is granted.
- Never collect or upload real passwords, API keys or private data.
- Keep personal network captures private.
- Treat automated anomaly flags as indicators requiring review.

## 7. Project Objective
The objective is to build an initial cybersecurity
monitoring prototype that helps analyze login and
network activity through a simple dashboard.

---
Project: SecureWatch
Organization: Ready Nest Corp
Internship: Winter 2026-27