import json
import random
import re
import time
import threading
from datetime import datetime, timedelta
import win32evtlog
import requests
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timezone

#############################
# Elasticsearch Configuration
#############################
ELASTICSEARCH_URL = "http://localhost:9200"
INDEX_NAME = "system_logs"
HEADERS = {'Content-Type': 'application/json'}
FASTAPI_URL = "http://localhost:8000/receive-log"  # Adjust if hosted elsewhere
FASTAPI_HEADERS = {'Content-Type': 'application/json'}

#############################
# Anomaly Injection Probability (for testing)
#############################
ANOMALY_PROB = 0.10  # 10% chance to inject an anomaly

#############################
# Email Alert Configuration
#############################
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465
SENDER_EMAIL = "ameenkhan2014yo@gmail.com"           # Replace with your sender email
SENDER_PASSWORD = "ntjn vpcy imov vyou"         # Replace with your email app password
RECEIVER_EMAIL = [
    "rugwedyawalkar01@gmail.com",
    "pawanhete1@gmail.com",
    "himanshusayankar230@gmail.com",
    "ameenkhan2016yo@gmail.com"
]     # Replace with recipient email

# Global set to track alerted anomaly IDs (to avoid duplicate alerts)
alerted_ids = set()

#############################
# Log Ingestion Functions
#############################

def send_to_fastapi(logs, app_name="SystemLogger"):
    payload = {
        "app_name": app_name,
        "logs": logs
    }
    try:
        response = requests.post(FASTAPI_URL, headers=FASTAPI_HEADERS, json=payload)
        if response.status_code == 200:
            print("🚀 Logs sent to FastAPI successfully!")
            print("📊 Response:", response.json())
        else:
            print("❌ Failed to send logs to FastAPI:", response.text)
    except Exception as e:
        print("🔥 Exception while sending to FastAPI:", e)


def fetch_windows_logs():
    """
    Fetch real-time Windows system logs.
    """
    server = 'localhost'
    log_type = 'System'
    hand = win32evtlog.OpenEventLog(server, log_type)
    
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)
    
    logs = []
    for event in events:
        log = {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),  # Ingestion time
            "event_time": event.TimeGenerated.Format(),                 # Original event time
            "provider": event.SourceName,
            "event_id": event.EventID,
            "message": " ".join(event.StringInserts) if event.StringInserts else "N/A",
            "anomaly": "no"
        }
        logs.append(log)
    return logs

def inject_anomalies(logs):
    """
    Inject artificial anomalies into the logs (for testing).
    """
    for log in logs:
        if random.random() < ANOMALY_PROB:
            log["message"] = "[ERROR] Critical system failure! Code: {}".format(random.randint(1000, 9999))
            log["event_id"] = 9999  # Mark as anomalous
    return logs

def count_error_keywords(message):
    keywords = ["error", "fail", "critical", "exception", "panic"]
    return sum(message.lower().count(word) for word in keywords)

def extract_features(logs):
    features = []
    for log in logs:
        msg = log["message"]
        feature_vector = [
            len(msg),                         # Message length
            len(msg.split()),                 # Word count
            log["event_id"] / 1000.0,         # Normalized EventID
            count_error_keywords(msg)         # Count of error keywords
        ]
        features.append(feature_vector)
    return np.array(features)

def detect_anomalies(logs):
    features = extract_features(logs)
    clf = IsolationForest(contamination=0.05, random_state=42)
    clf.fit(features)
    predictions = clf.predict(features)  # -1 indicates anomaly
    for i, log in enumerate(logs):
        log["anomaly"] = "yes" if predictions[i] == -1 else "no"
    return logs

def structure_log(log):
    """
    Structure the log for Elasticsearch.
    Converts event_time into ISO format if possible.
    """
    original_time = log.get("event_time", "")
    iso_event_time = original_time
    try:
        normalized_time = re.sub(r'\s+', ' ', original_time.strip())
        dt = datetime.strptime(normalized_time, "%a %b %d %H:%M:%S %Y")
        iso_event_time = dt.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        print("⚠️ Error parsing event_time:", e)
    
    structured = {
        "timestamp": log.get("timestamp", ""),
        "event_time": iso_event_time,
        "provider": log.get("provider", ""),
        "event_id": log.get("event_id", 0),
        "message": log.get("message", ""),
        "anomaly": log.get("anomaly", "no")
    }
    return structured

def send_to_elasticsearch(logs):
    for log in logs:
        structured_log = structure_log(log)
        response = requests.post(f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_doc", headers=HEADERS, data=json.dumps(structured_log))
        if response.status_code not in [200, 201]:
            print("❌ Error sending log:", response.text)
    print("📤 Logs sent to Elasticsearch")

#############################
# Alerting Functions
#############################

def get_anomalies():
    """
    Query Elasticsearch for recent logs with anomaly = "yes".
    Here, we search for logs in the last 30 minutes.
    """
    now = datetime.now(timezone.utc).replace(microsecond=0)
    five_min_ago = (now - timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%S')  # formatted cleanly
    query = {
        "query": {
            "bool": {
                "must": [
                    { "match": { "anomaly": "yes" } },
                    { "range": { "timestamp": { "gte": five_min_ago } } }
                ]
            }
        },
        "sort": [ { "timestamp": "desc" } ],
        "size": 5
    }
    res = requests.get(f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_search", headers=HEADERS, json=query)
    if res.status_code == 200:
        return res.json()["hits"]["hits"]
    else:
        print("❌ Error querying anomalies:", res.text)
        return []

def send_email_alert(anomalies):
    """
    Send an email alert with details of anomalies.
    """
    body = "\n\n".join([f"{hit['_source']['timestamp']} - {hit['_source']['message']}" for hit in anomalies])
    msg = MIMEText(body)
    msg['Subject'] = '🚨 System Log Anomalies Detected'
    msg['From'] = SENDER_EMAIL
    msg['To'] = ", ".join(RECEIVER_EMAIL)  # Join multiple recipients

    try:
        with smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT) as smtp:
            smtp.login(SENDER_EMAIL, SENDER_PASSWORD)
            smtp.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())  # Send to multiple emails
        print("📧 Alert email sent to the TEAM ALPHA!")
    except Exception as e:
        print("❌ Error sending email:", e)

def alert_loop():
    global alerted_ids
    while True:
        anomalies = get_anomalies()
        new_anomalies = [a for a in anomalies if a['_id'] not in alerted_ids]
        if new_anomalies:
            print("🚨 New anomalies found, sending alert!")
            send_email_alert(new_anomalies)
            for a in new_anomalies:
                alerted_ids.add(a['_id'])
        else:
            print("✅ No new anomalies")
        time.sleep(30)

#############################
# Main Loop
#############################

def main():
    while True:
        logs = fetch_windows_logs()
        print(f"Fetched {len(logs)} logs at {datetime.now()}")
        logs = inject_anomalies(logs)
        logs = detect_anomalies(logs)

        structured_logs = [structure_log(log) for log in logs]
        send_to_fastapi(structured_logs)
        send_to_elasticsearch(logs)
        
        time.sleep(5)

if __name__ == "__main__":
    # Start alerting in a separate thread
    alert_thread = threading.Thread(target=alert_loop, daemon=True)
    alert_thread.start()
    
    # Run the main log ingestion loop
    main()
