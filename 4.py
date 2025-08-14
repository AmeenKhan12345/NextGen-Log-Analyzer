import json
import random
import re
import time
from datetime import datetime
import win32evtlog
import requests
import numpy as np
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
    (For a multi-source system, you can later add additional functions to fetch logs
    from application servers, JSON files, XML sources, etc.)
    """
    server = 'localhost'
    log_type = 'System'
    hand = win32evtlog.OpenEventLog(server, log_type)
    
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)
    
    logs = []
    for event in events:
        log = {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),  # Current ingestion time
            "event_time": event.TimeGenerated.Format(),  # Actual time the event occurred
            "provider": event.SourceName,
            "event_id": event.EventID,
            "message": " ".join(event.StringInserts) if event.StringInserts else "N/A",
            "anomaly": "NO"
        }
        logs.append(log)
    
    return logs

# ------------- Artificial Anomaly Injection -------------
def inject_anomalies(logs):
    """
    Inject artificial anomalies with a 10% probability into the logs.
    For testing purposes only.
    """
    for log in logs:
        if random.random() < ANOMALY_PROB:
            # Inject a fake error message and override the EventID
            log["message"] = "[ERROR] Critical system failure! Code: {}".format(random.randint(1000, 9999))
            log["eventid"] = 9999  # Mark this log as anomalous
    return logs

# ------------- Feature Extraction for Improved Anomaly Detection -------------
def count_error_keywords(message):
    """
    Count common error keywords in the log message.
    """
    keywords = ["error", "fail", "critical", "exception", "panic"]
    return sum(message.lower().count(word) for word in keywords)

def extract_features(logs):
    """
    Extract a richer set of numerical features for each log entry.
    Features include:
      - Length of the message.
      - Word count of the message.
      - Normalized EventID.
      - Count of error-related keywords.
    """
    features = []
    for log in logs:
        msg = log["message"]
        feature_vector = [
            len(msg),                          # Message length
            len(msg.split()),                  # Word count
            log["eventid"] / 1000.0,             # Normalized EventID
            count_error_keywords(msg)          # Error keyword count
        ]
        features.append(feature_vector)
    return np.array(features)

# ------------- Enhanced Anomaly Detection -------------
def detect_anomalies(logs):
    """
    Use IsolationForest on an enhanced feature set to detect anomalies.
    Updates each log with an "Anomaly" field.
    """
    features = extract_features(logs)
    # Use a lower contamination rate if you expect very few anomalies in real logs.
    clf = IsolationForest(contamination=0.05, random_state=42)
    clf.fit(features)
    predictions = clf.predict(features)  # -1 indicates an anomaly
    for i, log in enumerate(logs):
        log["anomaly"] = "YES" if predictions[i] == -1 else "NO"
    return logs

# ------------- Structured Log Formatting -------------

def structure_log(log):
    """
    Convert log's TimeCreated field to ISO format and structure the log.
    """
    # Original TimeCreated example: 'Thu Apr  3 20:07:39 2025'
    original_time = log.get("timecreated", "")
    iso_time = original_time  # fallback to original if parsing fails

    try:
        # Parse the original timestamp; note: %d expects zero-padded days.
        # The log might have a space for single-digit days, so we can use %-d on Unix,
        # but Windows doesn't support %-d. Instead, we can use '%d' after stripping extra spaces.
        # First, normalize the day field by replacing double spaces with a single space.
        normalized_time = re.sub(r'\s+', ' ', original_time.strip())
        dt = datetime.strptime(normalized_time, "%a %b %d %H:%M:%S %Y")
        iso_time = dt.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        print("Error parsing timestamp:", e)
    
    structured = {
        "timestamp": iso_time,
        "provider": log.get("ProviderName", ""),
        "event_id": log.get("EventID", 0),
        "message": log.get("Message", ""),
        "anomaly": log.get("Anomaly", "NO")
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

# ------------- Main Execution Loop -------------
def main():
    while True:
        logs = fetch_windows_logs()        # Ingest logs from Windows system log
        logs = inject_anomalies(logs)        # Inject artificial anomalies (for testing)
        logs = detect_anomalies(logs)        # Detect anomalies using enhanced model
        send_to_elasticsearch(logs)          # Send structured logs to Elasticsearch
        time.sleep(5)                        # Wait for 5 seconds before the next batch

if __name__ == "__main__":
    main()
