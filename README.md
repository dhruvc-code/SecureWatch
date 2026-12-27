🛡️ SecureWatch

Cyber Threat Monitoring & Security Analysis Platform

SecureWatch is a Python-based cybersecurity monitoring dashboard designed to analyze login activities, identify suspicious login patterns, and visualize DNS network traffic.

🚀 Features

Login Security

* Synthetic login log generation
* Login activity monitoring
* Failed login detection
* Suspicious IP identification
* User-wise login analysis
* Daily login activity charts

Network Monitoring

* DNS traffic analysis
* DNS query type identification (A, AAAA, HTTPS)
* Source and destination IP analysis
* Network traffic statistics
* Top DNS domain visualization

Reports

* Suspicious IP reports
* Login activity reports
* Network monitoring reports

🛠️ Technologies Used

* Python
* Pandas
* Streamlit
* Matplotlib
* SQLite
* Git & GitHub
* Wireshark

📂 Project Structure

SecureWatch/
├── app.py
├── database.py
├── login_analyzer.py
├── network_analyzer.py
├── analyze_logs.py
├── generate_logs.py
├── login_logs.csv
├── README.md
└── .gitignore

⚙️ Run Locally

Install dependencies:

pip install pandas streamlit matplotlib

Start the dashboard:

streamlit run app.py

📊 Data Sources

This project uses synthetic login records and locally exported DNS traffic data for educational and defensive security analysis.

⚠️ Disclaimer

SecureWatch is an educational project. Network analysis should only be performed on networks and data you are authorized to inspect.

👨‍💻 Developer

Dhruv Vansh
