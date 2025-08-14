import json
import time
import numpy as np
from google.cloud import pubsub_v1
from elasticsearch import Elasticsearch
from sklearn.ensemble import IsolationForest
import re

# Initialize Elasticsearch client
es = Elasticsearch(["http://localhost:9200"])

# GCP settings
project_id = "nextgen-log-analyzer"  # Replace with your project ID
subscription_id = "log-subscription"
subscriber = pubsub_v1.SubscriberClient()
subscription_path = subscriber.subscription_path(project_id, subscription_id)

# Batch settings
BATCH_SIZE = 5
MIN_ANOMALIES_TO_FLAG = 1  # Reduce threshold for flagging anomalies
CONTAMINATION_RATE = 0.05  # Lower contamination rate

# Accumulate logs for batch processing
log_batch = []
previous_timestamp = None  # Track timestamps for time difference feature

def encode_log_features(log, prev_time):
    """
    Create a feature vector for a log entry:
    - Encode 'level': INFO=0, WARNING=1, ERROR=2
    - Use message length
    - Calculate time difference from previous log
    - Add binary flag if message contains keywords like 'error', 'failed'
    """
    level_mapping = {"INFO": 0, "WARNING": 1, "ERROR": 2}
    log_id = log.get("id", 0)
    level_encoded = level_mapping.get(log.get("level", "INFO"), 0)
    message_length = len(log.get("message", ""))

    # Calculate time difference from previous log (if available)
    time_diff = log["timestamp"] - prev_time if prev_time else 0

    # Check if message contains error-related keywords
    error_keywords = ["error", "fail", "crash", "exception", "critical"]
    message_text = log.get("message", "").lower()
    contains_error = int(any(re.search(word, message_text) for word in error_keywords))

    return [log_id, level_encoded, message_length, time_diff, contains_error]

def process_batch(batch):
    """Run anomaly detection on the batch and apply hybrid rules."""
    global previous_timestamp

    features = np.array([encode_log_features(log, previous_timestamp) for log in batch])
    previous_timestamp = batch[-1]["timestamp"]  # Update last timestamp

    # If batch is too small, skip anomaly detection
    if len(features) < 3:
        return []

    # Train IsolationForest with optimized contamination
    model = IsolationForest(contamination=CONTAMINATION_RATE, random_state=42)
    model.fit(features)
    preds = model.predict(features)  # -1 for anomaly, 1 for normal

    anomalies = []
    for log, pred in zip(batch, preds):
        # Hybrid rule: Flag if model detects an anomaly OR log level is ERROR
        if pred == -1 or log.get("level") == "ERROR":
            anomalies.append(log)

    # Apply smoothing: Only flag anomalies if at least MIN_ANOMALIES_TO_FLAG are detected
    return anomalies if len(anomalies) >= MIN_ANOMALIES_TO_FLAG else []

def callback(message):
    global log_batch
    try:
        raw_data = message.data.decode("utf-8")
        log_entry = json.loads(raw_data)
        print("Received log:", log_entry)

        # Append log to batch and index in Elasticsearch
        log_batch.append(log_entry)
        es.index(index="logs", document=log_entry)

        # When batch size is reached, process the batch
        if len(log_batch) >= BATCH_SIZE:
            anomalies = process_batch(log_batch)
            if anomalies:
                print("🔥 Anomalies detected:")
                for anomaly in anomalies:
                    print("   ", anomaly)
            else:
                print("Batch processed - no significant anomalies detected.")

            # Clear the batch after processing
            log_batch = []
    except Exception as e:
        print("Error processing message:", e)
        print("Raw message data:", message.data)
    finally:
        message.ack()

if __name__ == "__main__":
    streaming_pull_future = subscriber.subscribe(subscription_path, callback=callback)
    print("Listening for messages on", subscription_path)
    try:
        streaming_pull_future.result()  # Blocks indefinitely
    except KeyboardInterrupt:
        streaming_pull_future.cancel()
