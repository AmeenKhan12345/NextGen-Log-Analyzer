import numpy as np
from sklearn.ensemble import IsolationForest

def detect_anomalies(logs):
    """
    Detect anomalies in the list of log entries.
    For demonstration, we'll use the 'id' field as a numeric feature.
    """
    # Extract the 'id' field; if missing, use 0 as a fallback.
    data = np.array([[log.get("id", 0)] for log in logs])
    
    # Require a minimum number of data points
    if len(data) < 10:
        return []  # Not enough data to build a robust model
    
    # Build and fit the IsolationForest model
    model = IsolationForest(contamination=0.1, random_state=42)
    model.fit(data)
    
    # Predict anomalies: -1 indicates an anomaly
    preds = model.predict(data)
    
    anomalies = [log for log, pred in zip(logs, preds) if pred == -1]
    return anomalies

# Example usage (for testing):
if __name__ == "__main__":
    sample_logs = [
        {"timestamp": 1743658364.936801, "level": "INFO", "message": "Normal log", "id": 1000},
        {"timestamp": 1743658365.936801, "level": "ERROR", "message": "Problem occurred", "id": 5000},
        # Add more sample logs...
    ]
    anoms = detect_anomalies(sample_logs)
    print("Detected anomalies:", anoms)
