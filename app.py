import os
import streamlit as st
import mysql.connector
import requests
import pandas as pd
from collections import defaultdict

st.set_page_config(page_title="Threat Detection System", layout="wide")

def connect_db():
    try:
        db = mysql.connector.connect(
            host="localhost",
            user="root",
            password="1113",
            database="threatintel"
        )
        return db
    except Exception as e:
        st.error(f"DB Connection Failed: {e}")
        return None

db = connect_db()

def load_local_threats():
    try:
        base_path = os.path.dirname(os.path.abspath(__file__))
        file_path = os.path.join(base_path, "threats.txt")
        with open(file_path, "r") as f:
            return set(line.strip() for line in f if line.strip())
    except:
        return set()

def load_emerging_threats():
    threats = set()
    try:
        url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
        response = requests.get(url, timeout=10)
        for line in response.text.splitlines():
            ip = line.strip()
            if ip:
                threats.add(ip)
    except:
        pass
    return threats

def insert_threats(db, threats, source):
    cursor = db.cursor()
    for t in threats:
        try:
            cursor.execute(
                "INSERT IGNORE INTO threats(type, value, source_name) VALUES(%s,%s,%s)",
                ("IP/DOMAIN", t, source)
            )
        except:
            pass
    db.commit()

def get_all_threats(db):
    cursor = db.cursor()
    cursor.execute("SELECT value FROM threats")
    rows = cursor.fetchall()
    return set(r[0] for r in rows)

def insert_alert(db, message, matched):
    cursor = db.cursor()
    cursor.execute(
        "SELECT COUNT(*) FROM alerts WHERE message=%s AND matched_value=%s",
        (message, matched)
    )
    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT INTO alerts(message, matched_value) VALUES(%s,%s)",
            (message, matched)
        )
        db.commit()

def get_alerts(db):
    cursor = db.cursor()
    cursor.execute("""
        SELECT message, matched_value, created_at
        FROM alerts
        ORDER BY created_at DESC
        LIMIT 10
    """)
    return cursor.fetchall()

st.title("Automated Threat Intelligence Detection System")
st.markdown("### Real-time Threat Monitoring Dashboard")

if db:
    st.success("Database connected successfully")

local_threats = load_local_threats()
emerging_threats = load_emerging_threats()

if db:
    insert_threats(db, local_threats, "LocalFeed")
    insert_threats(db, emerging_threats, "EmergingThreats")

col1, col2, col3 = st.columns(3)
col1.metric("Local Threats", len(local_threats))
col2.metric("Emerging Threats", len(emerging_threats))
col3.metric("Total Threat Indicators", len(local_threats) + len(emerging_threats))

st.markdown("---")

uploaded_file = st.file_uploader("Upload Log File", type=["txt"])

if uploaded_file and db:
    logs = uploaded_file.read().decode("utf-8").splitlines()
    threats = get_all_threats(db)

    failed_attempts = defaultdict(int)
    suspicious_keywords = ["failed", "error", "unauthorized", "attack"]

    total_logs = len(logs)
    detected_set = set()

    for line in logs:
        line_lower = line.lower()
        alert_added = False

        for threat in threats:
            if threat in line:
                key = (line, threat)
                if key not in detected_set:
                    insert_alert(db, line, threat)
                    detected_set.add(key)
                    alert_added = True
                break

        if not alert_added:
            if "failed login" in line_lower:
                words = line.split()
                for word in words:
                    if "." in word:
                        ip = word
                        failed_attempts[ip] += 1
                        if failed_attempts[ip] >= 3:
                            key = (line, f"BruteForce:{ip}")
                            if key not in detected_set:
                                insert_alert(db, line, f"BruteForce:{ip}")
                                detected_set.add(key)
                                alert_added = True
                            break

        if not alert_added:
            for keyword in suspicious_keywords:
                if keyword in line_lower:
                    key = (line, f"Keyword:{keyword}")
                    if key not in detected_set:
                        insert_alert(db, line, f"Keyword:{keyword}")
                        detected_set.add(key)
                    break

    st.markdown("## Analysis Summary")

    col1, col2 = st.columns(2)
    col1.metric("Total Logs Scanned", total_logs)
    col2.metric("Threats Detected", len(detected_set))

    st.markdown("---")

    st.markdown("## Detected Alerts")

    alerts = get_alerts(db)

    if alerts:
        df = pd.DataFrame(alerts, columns=["Log", "Threat", "Time"])
        st.dataframe(df, use_container_width=True)
    else:
        st.success("No threats detected")