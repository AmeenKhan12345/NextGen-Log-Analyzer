import re
import json
from elasticsearch import Elasticsearch

# Connect to Elasticsearch
es = Elasticsearch("http://localhost:9200")

def process_log(log_message):
    """
    Extract structured fields from raw log messages.
    """
    log_pattern = re.search(
        r"TimeCreated\s*:\s*([\d\-:\s]+)\s*ProviderName\s*:\s*([\w\-.]+)\s*Id\s*:\s*(\d+)\s*Message\s*:\s*(.*)", 
        log_message
    )
    
    if log_pattern:
        log_entry = {
            "TimeCreated": log_pattern.group(1).strip(),
            "ProviderName": log_pattern.group(2).strip(),
            "Id": int(log_pattern.group(3).strip()),
            "Message": log_pattern.group(4).strip(),
            "Anomaly": "NO"  # Update this based on anomaly detection logic
        }
    else:
        log_entry = {
            "RawLog": log_message,  # If parsing fails, store the raw log
            "Anomaly": "UNKNOWN"
        }

    return log_entry

# Example Log Message (Replace with real logs from your Windows system)
log_message = """TimeCreated : 03-04-2025 12:39:03 ProviderName : CHUNIL Id : 1014 Message : Name resolution for the name v10.events.data.microsoft.com timed out after none of the configured DNS servers responded. Client PID 5288."""

# Process log and send to Elasticsearch
structured_log = process_log(log_message)
es.index(index="sys", body=structured_log)

print("📤 Sent structured log:", json.dumps(structured_log, indent=2))
