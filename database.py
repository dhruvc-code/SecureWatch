import sqlite3
import pandas as pd
from pathlib import Path

DB_NAME = "securewatch.db"


# Create database and table
def create_database():

    conn = sqlite3.connect(DB_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            username TEXT,
            ip_address TEXT,
            status TEXT
        )
    """)

    conn.commit()
    conn.close()

    print("Database created successfully!")


# Import CSV records into database
def import_csv_data():

    csv_file = Path("login_logs.csv")

    if not csv_file.exists():
        print("login_logs.csv file not found!")
        return

    df = pd.read_csv(csv_file)

    required = [
        "timestamp",
        "username",
        "ip_address",
        "status"
    ]

    if not all(column in df.columns for column in required):
        print("Required CSV columns are missing!")
        return

    conn = sqlite3.connect(DB_NAME)

    df[required].to_sql(
        "login_logs",
        conn,
        if_exists="replace",
        index=False
    )

    conn.close()

    print("Login records imported successfully!")


# Read records from database
def get_login_records():

    conn = sqlite3.connect(DB_NAME)

    df = pd.read_sql_query(
        "SELECT * FROM login_logs",
        conn
    )

    conn.close()

    return df


# Main execution
if __name__ == "__main__":

    create_database()

    import_csv_data()

    records = get_login_records()

    print("Total database records:", len(records))

    print(records.head())