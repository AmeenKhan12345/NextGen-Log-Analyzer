import json
import random
import re
import time
from datetime import datetime
import win32evtlog
import requests
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

# Elasticsearch Configuration
ELASTICSEARCH_URL = "http://localhost:9200"
INDEX_NAME = "system_logs"
HEADERS = {'Content-Type': 'application/json'}

# Anomaly Injection Probability (for testing)
ANOMALY_PROB = 0.10  # 10% chance to inject an anomaly

# ------------- Log Ingestion -------------
def fetch_windows_logs():
    """
    Fetch real-time Windows system logs.
    """
    server = 'localhost'
    log_type = 'System'
    hand = win32evtlog.OpenEventLog(server, log_type)

    flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)

    logs = []
    for event in events:
        log = {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),  # Ingestion time
            "event_time": event.TimeGenerated.Format(),  # Event creation time
            "provider": event.SourceName,
            "event_id": event.EventID,
            "message": " ".join(event.StringInserts) if event.StringInserts else "N/A",
            "anomaly": "no"
        }
        logs.append(log)
    return logs

# ------------- Artificial Anomaly Injection -------------
def inject_anomalies(logs):
    for log in logs:
        if random.random() < ANOMALY_PROB:
            log["message"] = "[ERROR] Critical system failure! Code: {}".format(random.randint(1000, 9999))
            log["event_id"] = 9999
    return logs

# ------------- Feature Extraction -------------
def count_error_keywords(message):
    keywords = ["error", "fail", "critical", "exception", "panic"]
    return sum(message.lower().count(word) for word in keywords)

def extract_features(logs):
    keywords = ['error', 'fail', 'critical', 'exception', 'warning']
    
    features = []
    last_timestamp = None

    for log in logs:
        message = log.get("message", "").lower()
        timestamp_str = log.get("event_time", "")
        
        # Message length
        msg_length = len(message)

        # Keyword matches
        keyword_count = sum(1 for word in keywords if word in message)

        # Log level score
        level_score = 3 if "error" in message else 2 if "warning" in message else 1

        # Time difference from last log (seconds)
        time_diff = 0
        try:
            ts = datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%S")
            if last_timestamp:
                time_diff = (ts - last_timestamp).total_seconds()
            last_timestamp = ts
        except:
            pass

        features.append([msg_length, keyword_count, level_score, time_diff])

    return np.array(features)

# ------------- Anomaly Detection -------------
def detect_anomalies(logs):
    features = extract_features(logs)
    clf = IsolationForest(contamination=0.03, random_state=42)
    clf.fit(features)
    predictions = clf.predict(features)
    
    for i, log in enumerate(logs):
        log["anomaly"] = "yes" if predictions[i] == -1 else "no"
    return logs

# ------------- Log Structuring -------------
def structure_log(log):
    original_time = log.get("event_time", "")
    iso_time = original_time

    try:
        normalized_time = re.sub(r'\s+', ' ', original_time.strip())
        dt = datetime.strptime(normalized_time, "%a %b %d %H:%M:%S %Y")
        iso_time = dt.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        print("⚠️ Error parsing timestamp:", e)

    structured = {
        "timestamp": log.get("timestamp", ""),
        "event_time": iso_time,
        "provider": log.get("provider", ""),
        "event_id": log.get("event_id", 0),
        "message": log.get("message", ""),
        "anomaly": log.get("anomaly", "no")
    }
    return structured

# ------------- Send Logs to Elasticsearch -------------
def send_to_elasticsearch(logs):
    for log in logs:
        structured_log = structure_log(log)
        response = requests.post(f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_doc", headers=HEADERS, data=json.dumps(structured_log))
        if response.status_code not in [200, 201]:
            print("❌ Error sending log:", response.text)
    print("📤 Logs sent to Elasticsearch")

# ------------- Main Loop -------------
def main():
    while True:
        logs = fetch_windows_logs()
        print(f"Fetched {len(logs)} logs at {datetime.now()}")
        logs = inject_anomalies(logs)
        logs = detect_anomalies(logs)
        send_to_elasticsearch(logs)
        time.sleep(5)

if __name__ == "__main__":
    main()
