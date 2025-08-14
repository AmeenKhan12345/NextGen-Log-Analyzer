import json
import random
import time
from datetime import datetime
import win32evtlog
import requests
from sklearn.ensemble import IsolationForest
import numpy as np

# Elasticsearch Configuration
ELASTICSEARCH_URL = "http://localhost:9200"
INDEX_NAME = "system_logs"
HEADERS = {'Content-Type': 'application/json'}

# Anomaly Injection Probability
ANOMALY_PROB = 0.10  # 10% chance of injecting an anomaly

# Function to fetch real-time system logs
def fetch_windows_logs():
    server = 'localhost'
    log_type = 'System'
    hand = win32evtlog.OpenEventLog(server, log_type)
    total = win32evtlog.GetNumberOfEventLogRecords(hand)
    logs = []
    
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)
    
    for event in events:
        log = {
            "TimeCreated": event.TimeGenerated.Format(),
            "ProviderName": event.SourceName,
            "EventID": event.EventID,
            "Message": event.StringInserts if event.StringInserts else "N/A"
        }
        logs.append(log)
    return logs

# Function to introduce artificial anomalies
def inject_anomalies(logs):
    for log in logs:
        if random.random() < ANOMALY_PROB:
            log["Message"] = "[ERROR] System failure detected! Code: {}".format(random.randint(1000, 9999))
            log["EventID"] = 9999  # Mark as anomalous EventID
    return logs

# Function to extract numerical features for anomaly detection
def extract_features(logs):
    feature_vector = []
    for log in logs:
        features = [
            len(log["Message"]),  # Message Length
            log["EventID"] / 1000  # Normalize EventID
        ]
        feature_vector.append(features)
    return np.array(feature_vector)

# Function to detect anomalies using Isolation Forest
def detect_anomalies(logs):
    features = extract_features(logs)
    clf = IsolationForest(contamination=0.1, random_state=42)
    clf.fit(features)
    anomaly_preds = clf.predict(features)
    
    for i, log in enumerate(logs):
        log["Anomaly"] = "YES" if anomaly_preds[i] == -1 else "NO"
    return logs

# Function to send logs to Elasticsearch
def send_to_elasticsearch(logs):
    for log in logs:
        es_log = {
            "timestamp": log["TimeCreated"],
            "provider": log["ProviderName"],
            "event_id": log["EventID"],
            "message": log["Message"],
            "anomaly": log["Anomaly"]
        }
        requests.post(f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_doc", headers=HEADERS, data=json.dumps(es_log))
    print("📤 Logs sent to Elasticsearch")

# Main execution loop
def main():
    while True:
        logs = fetch_windows_logs()
        logs = inject_anomalies(logs)
        logs = detect_anomalies(logs)
        send_to_elasticsearch(logs)
        time.sleep(5)  # Stream logs every 5 seconds

if __name__ == "__main__":
    main()
