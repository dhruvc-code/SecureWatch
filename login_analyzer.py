import pandas as pd


def analyze_login_logs(file_path):

    try:
        df = pd.read_csv(file_path)

        required_columns = [
            "timestamp", "username", "ip_address", "status"
        ]

        for column in required_columns:
            if column not in df.columns:
                print(f"Missing column: {column}")
                return

        df["status"] = df["status"].astype(str).str.strip().str.lower()

        print("\n===== SECUREWATCH LOGIN ANALYSIS =====")

        print("Total Login Attempts:", len(df))

        failed_logins = df[df["status"] == "failed"]
        successful_logins = df[df["status"] == "success"]

        print("Failed Login Attempts:", len(failed_logins))
        print("Successful Login Attempts:", len(successful_logins))

        suspicious_ips = (
            failed_logins.groupby("ip_address")
            .size()
            .reset_index(name="failed_attempts")
        )

        suspicious_ips = suspicious_ips[
            suspicious_ips["failed_attempts"] >= 3
        ]

        print("\n===== SECURITY ALERTS =====")

        if not suspicious_ips.empty:

            suspicious_ips["severity"] = "HIGH"
            suspicious_ips["alert"] = "Multiple failed login attempts"

            print(suspicious_ips.to_string(index=False))

            suspicious_ips["timestamp"] = pd.Timestamp.now()
            suspicious_ips.to_csv(
                "security_alerts.csv",
                index=False
            )

            print("\nSecurity report saved successfully!")

        else:
            print("No suspicious activity detected.")

            pd.DataFrame(
                columns=[
                    "ip_address",
                    "failed_attempts",
                    "severity",
                    "alert",
                    "timestamp"
                ]
            ).to_csv("security_alerts.csv", index=False)

    except FileNotFoundError:
        print("Login log file not found.")

    except Exception as error:
        print("Error:", error)


if __name__ == "__main__":
    analyze_login_logs("login_logs.csv")