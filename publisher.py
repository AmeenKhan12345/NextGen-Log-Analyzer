from google.cloud import pubsub_v1
import json
import time
import random

# Set your project ID and topic name
project_id = "nextgen-log-analyzer"  # Replace with your actual project ID
topic_id = "log-ingestion"

# Create a Publisher client
publisher = pubsub_v1.PublisherClient()
topic_path = publisher.topic_path(project_id, topic_id)

def generate_log():
    # Here we generate a simple log entry
    log_entry = {
        "timestamp": time.time(),
        "level": random.choice(["INFO", "WARNING", "ERROR"]),
        "message": "This is a simulated log entry",
        "id": random.randint(1000, 9999)
    }
    return json.dumps(log_entry)

if __name__ == "__main__":
    while True:
        log = generate_log()
        # Publish the log entry to the topic
        future = publisher.publish(topic_path, log.encode("utf-8"))
        print("Published log:", log)
        time.sleep(2)  # Adjust the sleep time as needed
