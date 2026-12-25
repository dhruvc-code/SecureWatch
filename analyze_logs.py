import pandas as pd

df = pd.read_csv("login_logs.csv")

df["timestamp"] = pd.to_datetime(df["timestamp"])

print("\n========== SECUREWATCH ==========")

# 1. Overall statistics
print("\n--- LOGIN SUMMARY ---")
print("Total attempts:", len(df))
print("Successful:", (df["status"] == "SUCCESS").sum())
print("Failed:", (df["status"] == "FAILED").sum())

# 2. Failed attempts by username
failed = df[df["status"] == "FAILED"]

print("\n--- FAILED ATTEMPTS BY USER ---")
print(failed.groupby("username").size())

# 3. Failed attempts by IP
print("\n--- FAILED ATTEMPTS BY IP ---")
ip_counts = failed.groupby("ip_address").size()
print(ip_counts)

# 4. Suspicious IP detection
print("\n--- SECURITY ALERTS ---")

suspicious = ip_counts[ip_counts >= 5]

if not suspicious.empty:
    for ip, count in suspicious.items():
        print(f"WARNING: {ip} - {count} failed attempts")
else:
    print("No suspicious IP detected.")

# 5. Login activity by date
print("\n--- DAILY LOGIN ACTIVITY ---")
print(df.groupby(df["timestamp"].dt.date).size())

print("\n========== ANALYSIS COMPLETE ==========")