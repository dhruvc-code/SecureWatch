import csv
import random
from datetime import datetime, timedelta

users = ["dhruv", "admin", "student", "manager", "guest"]

ips = [
    "192.168.1.10",
    "192.168.1.11",
    "192.168.1.12",
    "10.0.0.5",
    "203.0.113.10"
]

with open("login_logs.csv", "w", newline="") as file:

    writer = csv.writer(file)

    writer.writerow([
        "timestamp",
        "username",
        "ip_address",
        "status"
    ])

    for i in range(150):

        timestamp = datetime.now() - timedelta(
            minutes=random.randint(0, 1000)
        )

        username = random.choice(users)
        ip = random.choice(ips)
        status = random.choice(["SUCCESS", "FAILED"])

        writer.writerow([
            timestamp,
            username,
            ip,
            status
        ])

print("150 sample login records generated!")