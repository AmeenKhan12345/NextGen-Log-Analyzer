import subprocess
import json
import re
import time
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from elasticsearch import Elasticsearch

# ✅ Step 1: Stream Real-Time System Logs (Windows Event Logs)
def stream_logs():
    command = ["powershell", "-Command", "Get-WinEvent -LogName System -MaxEvents 5 | Format-List"]
    
    while True:
        try:
            result = subprocess.run(command, capture_output=True, text=True)
            logs = result.stdout.strip().split("\n\n")

            if logs and logs[0]:  # Ensure logs are not empty
                print(f"🔍 Retrieved Logs: {logs}")  # Debug print
                for log in logs:
                    log = clean_log(log)
                    if log:
                        print(f"✅ Processed Log: {log}")  # Debug print
                        yield log
            else:
                print("⚠ No logs retrieved. Retrying...")

        except Exception as e:
            print(f"❌ Error streaming logs: {e}")

        time.sleep(2)  # Adjust polling frequency

# ✅ Clean log text
def clean_log(log):
    log = re.sub(r'\s+', ' ', log).strip()
    return log if log else None

# ✅ Step 2: Process & Extract Features
vectorizer = TfidfVectorizer()
model = IsolationForest(contamination=0.05, random_state=42)

# Train on past normal logs
past_logs = ["System started successfully", "User login successful", "Network connection established", "Windows update completed"]
features = vectorizer.fit_transform(past_logs)
model.fit(features.toarray())

# ✅ Step 3: Detect Anomalies
def detect_anomalies(log):
    log_vector = vectorizer.transform([log]).toarray()
    prediction = model.predict(log_vector)
    return -1 if prediction == -1 else 1  # -1 means anomaly, 1 means normal

def extract_log_details(log_message):
    """
    Extract structured details from log messages.
    """
    pattern = r"TimeCreated\s*:\s*(.*?)\s*ProviderName\s*:\s*(.*?)\s*Id\s*:\s*(\d+)\s*Message\s*:\s*(.*?)\s*Client PID\s*(\d+)"
    match = re.search(pattern, log_message)

    if match:
        return {
            "timestamp": match.group(1),
            "provider_name": match.group(2),
            "log_id": match.group(3),
            "message": match.group(4),
            "client_pid": match.group(5),
        }
    return None


# ✅ Step 4: Store & Visualize Logs in Elasticsearch
es = Elasticsearch(["http://localhost:9200"])

def send_to_elasticsearch(log_message, anomaly):
    """
    Send logs to Elasticsearch with structured format.
    """
    log_details = extract_log_details(log_message)

    if log_details:
        log_entry = {
            "timestamp": log_details["timestamp"],
            "provider_name": log_details["provider_name"],
            "log_id": log_details["log_id"],
            "message": log_details["message"],
            "client_pid": log_details["client_pid"],
            "anomaly": anomaly
        }
    else:
        log_entry = {"log_message": log_message, "anomaly": anomaly}  # Fallback

    es.index(index="sys", body=log_entry)

# ✅ Process Logs in Real-Time
for log in stream_logs():
    anomaly_status = detect_anomalies(log)
    print(f"{log} -> {'🚨 Anomaly' if anomaly_status == -1 else '✅ Normal'}")

    # Send to Elasticsearch for Visualization
    send_to_elasticsearch(log, anomaly_status)
