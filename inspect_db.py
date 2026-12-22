import sqlite3
from pathlib import Path

db_path = Path("instance/app.db")

with sqlite3.connect(db_path) as conn:
    cursor = conn.cursor()

    print("TABLE STRUCTURE:")

    cursor.execute("PRAGMA table_info(operations)")
    columns = cursor.fetchall()

    for column in columns:
        print(column)

    print("\nDATABASE RECORDS:")

    cursor.execute("SELECT * FROM operations LIMIT 20")

    records = cursor.fetchall()

    if records:
        for record in records:
            print(record)
    else:
        print("No records found.")