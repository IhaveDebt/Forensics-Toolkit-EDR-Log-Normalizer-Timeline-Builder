"""
Forensics Toolkit: EDR Log Normalizer + Timeline Builder
Single-file program demonstrating ingestion, normalization, and timeline analysis.
"""

import psycopg
import pandas as pd
from datetime import datetime

DB_URL = "postgresql://postgres:postgres@localhost:5432/forensics_db"

SAMPLE_LOGS = [
    {"timestamp": "2025-09-01T10:00:00", "source": "Sysmon", "event_id": 1, "details": "Process created: cmd.exe"},
    {"timestamp": "2025-09-01T10:05:00", "source": "Sysmon", "event_id": 2, "details": "File created: test.txt"},
    {"timestamp": "2025-09-01T10:10:00", "source": "Suricata", "event_id": 3, "details": "Suspicious HTTP request"},
]

def init_db():
    with psycopg.connect(DB_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id SERIAL PRIMARY KEY,
                timestamp TIMESTAMP,
                source TEXT,
                event_id INT,
                details TEXT
            );
            """)

def ingest_logs(logs):
    with psycopg.connect(DB_URL, autocommit=True) as conn:
        with conn.cursor() as cur:
            for log in logs:
                cur.execute("""
                INSERT INTO logs (timestamp, source, event_id, details)
                VALUES (%s,%s,%s,%s)
                """, (log["timestamp"], log["source"], log["event_id"], log["details"]))
    print(f"Ingested {len(logs)} logs.")

def query_timeline(start=None, end=None):
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            sql = "SELECT timestamp, source, event_id, details FROM logs"
            params = []
            if start:
                sql += " WHERE timestamp >= %s"
                params.append(start)
            if end:
                sql += " AND timestamp <= %s" if start else " WHERE timestamp <= %s"
                params.append(end)
            sql += " ORDER BY timestamp ASC"
            cur.execute(sql, params)
            rows = cur.fetchall()
            df = pd.DataFrame(rows, columns=["timestamp","source","event_id","details"])
            print(df)

INVESTIGATION_TEMPLATES = {
    "recent_processes": "SELECT * FROM logs WHERE event_id=1 ORDER BY timestamp DESC LIMIT 5",
    "recent_files": "SELECT * FROM logs WHERE event_id=2 ORDER BY timestamp DESC LIMIT 5"
}

def run_template(template_name):
    sql = INVESTIGATION_TEMPLATES.get(template_name)
    if not sql:
        print("Template not found.")
        return
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()
            for r in rows:
                print(r)

if __name__ == "__main__":
    init_db()
    ingest_logs(SAMPLE_LOGS)
    print("\nTimeline of all events:")
    query_timeline()
    print("\nRun investigation template: recent_processes")
    run_template("recent_processes")
