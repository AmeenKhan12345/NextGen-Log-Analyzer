# log_analyzer_backend/main.py
from fastapi import FastAPI, UploadFile, File, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi import BackgroundTasks
from fastapi.responses import StreamingResponse
from typing import AsyncGenerator
from datetime import datetime, timedelta
from pydantic import BaseModel
from email.mime.text import MIMEText
from fastapi.responses import FileResponse
from typing import List, Dict
from fastapi.responses import JSONResponse
import uvicorn
import smtplib
from fpdf import FPDF
import os
import requests
import re
import httpx
import pandas as pd
import json
import csv
import openai
import io

# Elasticsearch Configuration
#############################
ELASTICSEARCH_URL = "http://localhost:9200"
INDEX_NAME = "system_logs"
HEADERS = {'Content-Type': 'application/json'}

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465
SENDER_EMAIL = "ameenkhan2014yo@gmail.com"           # Replace with your sender email
SENDER_PASSWORD = "ntjn vpcy imov vyou"         # Replace with your email app password
RECEIVER_EMAIL = "rugwedyawalkar01@gmail.com"     # Replace with recipient email

analyzed_logs = {}

app = FastAPI()

# CORS (to allow frontend to talk to backend)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- MODELS ----------
class LogPayload(BaseModel):
    app_name: str
    logs: List[Dict]

openai.api_key = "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"  # Set your API key here

# --- Helpers ---

CHUNK_SIZE = 10  # Number of lines per chunk

async def read_lines(file: UploadFile) -> list[str]:
    content = await file.read()
    text = content.decode("utf-8")
    return text.splitlines()

def chunk_data(data, size):
    for i in range(0, len(data), size):
        yield data[i:i + size]

async def call_gpt(log_chunk: str) -> str:
    prompt = f"""
    You are a professional log analyzer. Here is a chunk of logs:

    {log_chunk}

Analyze it and return a JSON in brief with:
- anomaly (True/False)
- explanation in brief(in simple English, avoid using special characters)
- predicted_root_cause(brief text, avoid using special characters)
- suggested_fix in short points with commands if any(avoid using special characters)
- cluster similar logs (if any) and recognize patterns
- severity_level (Low/Medium/High)
Return ONLY valid JSON without any additional text or explanation.
"""

    try:
        response = openai.ChatCompletion.create(
            model="gpt-4",
            messages=[
                {"role": "system", "content": "You are a log analyzer that returns only valid JSON."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.2,
            max_tokens=600
        )
        return response.choices[0].message.content
    except Exception as e:
        return json.dumps({"error": str(e)})

def structure_log(log: Dict) -> Dict:
    """
    Structure the log for Elasticsearch.
    Converts event_time and timestamp into ISO format if possible.
    """
    # Handle event_time
    original_time = log.get("event_time", "")
    iso_event_time = original_time
    try:
        if not original_time:
            # If event_time is missing, use the current time
            iso_event_time = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        else:
            # Try to parse event_time if it's provided
            normalized_time = re.sub(r'\s+', ' ', original_time.strip())
            dt = datetime.strptime(normalized_time, "%a %b %d %H:%M:%S %Y")
            iso_event_time = dt.strftime("%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        print("⚠️ Error parsing event_time:", e)
        iso_event_time = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")  # Default to current time if error occurs
    
    # Handle timestamp
    timestamp = log.get("timestamp", "")
    try:
        if not timestamp:
            # If timestamp is missing, use the current time
            timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        else:
            # Try to parse timestamp if provided
            if " " in timestamp:  # This indicates it's in format 'yyyy-MM-dd HH:mm:ss'
                timestamp = timestamp.replace(" ", "T")
            # Try parsing it in ISO 8601 format if it’s not already in that format
            datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        print("⚠️ Error parsing timestamp:", e)
        timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")  # Use current time if parsing fails
    
    # Now structure the log as expected for Elasticsearch
    structured = {
        "timestamp": timestamp,
        "event_time": iso_event_time,
        "provider": log.get("provider", "Unknown"),
        "event_id": log.get("event_id", 0),
        "message": log.get("message", ""),
        "anomaly": log.get("anomaly", "no")
    }
    return structured

async def index_structured_logs(logs: List[Dict]) -> None:
    """
    Convert logs using structure_log and index each into Elasticsearch.
    Uses httpx for asynchronous requests.
    """
    async with httpx.AsyncClient() as client:
        for log in logs:
            structured_log = structure_log(log)
            response = await client.post(
                f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_doc",
                headers=HEADERS,
                json=structured_log
            )
            if response.status_code not in (200, 201):
                print("❌ Error sending log:", response.text)
    print("📤 Logs sent to Elasticsearch")



# Function to fetch data from Elasticsearch
def fetch_logs_from_elasticsearch():
    try:
        response = requests.get(f"{ELASTICSEARCH_URL}/{INDEX_NAME}/_search", headers={"Content-Type": "application/json"})
        response.raise_for_status()  # Raise error if request fails
        data = response.json()
        # Extract hits from Elasticsearch response
        logs = [hit["_source"] for hit in data.get("hits", {}).get("hits", [])]
        return logs
    except requests.exceptions.RequestException as e:
        print(f"❌ Error fetching logs: {e}")
        return []


# Placeholder function for sending email alerts
def send_email_alert(anomalies: List[Dict]):
    """
    Send an email alert with details of anomalies.
    """
    body = "\n\n".join([  # Building the email body
        f"Timestamp: {anomaly.get('timestamp')}, Message: {anomaly.get('message')}\n"
        f"Explanation: {anomaly.get('explanation')}\n"
        f"Root Cause: {anomaly.get('predicted_root_cause')}\n"
        f"Suggested Fix: {anomaly.get('suggested_fix')}\n"
        f"Severity Level: {anomaly.get('severity_level')}\n"
        for anomaly in anomalies
    ])
    
    msg = MIMEText(body)
    msg['Subject'] = '🚨 System Log Anomalies Detected'
    msg['From'] = SENDER_EMAIL
    msg['To'] = RECEIVER_EMAIL

    try:
        # Connect to Gmail's SMTP server securely
        with smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT) as smtp:
            smtp.login(SENDER_EMAIL, SENDER_PASSWORD)  # Use the correct app password here
            smtp.send_message(msg)
        print("📧 Alert email sent!")
    except Exception as e:
        # Improved error handling for email sending failure
        print(f"❌ Error sending email: {e}")
        # You can also return the exception message here for further analysis
        return {"error": f"Failed to send email: {str(e)}"}


# 📌 **Generate PDF Report for a Specific File**
def generate_pdf_report(filename):
    global analyzed_logs  # ✅ Ensure global variable is used
    report_path = f"{filename}Report.pdf"
    print(f"DEBUG: Generating PDF at {report_path}")  # Debugging output
        
    if not analyzed_logs:  # Ensure we have logs
        print("DEBUG: No logs available to generate PDF!")
        return None
    
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Arial", "B", 16)
    pdf.cell(200, 10, f"Log Analysis Report - {filename}", ln=True, align="C")
    pdf.ln(10)

    pdf.set_font("Arial", "", 12)
    
    # Use all available logs if the specific filename isn't found
    logs_to_use = []
    for file_key, logs in analyzed_logs.items():
        logs_to_use.extend(logs)
    
    if not logs_to_use:
        pdf.cell(200, 10, "No logs analyzed yet.", ln=True)
    else:
        for i, log in enumerate(logs_to_use):
            if isinstance(log, dict):
                pdf.set_font("Arial", "B", 12)
                pdf.cell(200, 10, f"Log Analysis #{i+1}", ln=True)
                pdf.set_font("Arial", "", 12)
                
                # Check if anomaly exists and is boolean
                anomaly = log.get('anomaly')
                if isinstance(anomaly, bool):
                    pdf.cell(200, 10, f"Anomaly: {'Yes' if anomaly else 'No'}", ln=True)
                
                # Add other fields if they exist
                for field in ['severity_level', 'explanation', 'predicted_root_cause', 'suggested_fix']:
                    if field in log and log[field]:
                        pdf.multi_cell(0, 10, f"{field.replace('_', ' ').title()}: {log[field]}")
                
                pdf.ln(5)
    
    # Save the report
    pdf.output(report_path)
    print(f"DEBUG: Report generated at {report_path}")
    return report_path


async def analyze_logs_stream(filename: str, content: bytes) -> AsyncGenerator[str, None]:
    global analyzed_logs  # Use the global dictionary


    # ✅ Initialize storage for this file
    if filename not in analyzed_logs:
        analyzed_logs[filename] = []

    ext = filename.split(".")[-1].lower()

    try:
        logs = []

        if ext == "json":
            decoded = content.decode("utf-8", errors="ignore").splitlines()
            logs = [json.loads(line) for line in decoded if line.strip()]

        elif ext == "csv":
            decoded = content.decode("utf-8", errors="ignore")
            reader = csv.DictReader(io.StringIO(decoded))
            logs = [row for row in reader]

        elif ext in ["xls", "xlsx"]:
            df = pd.read_excel(io.BytesIO(content))
            logs = df.to_dict(orient="records")
            for log in logs:
                for key, value in log.items():
                    if isinstance(value, pd.Timestamp):
                        log[key] = value.isoformat()  # Convert to ISO format

        else:  # txt
            decoded = content.decode("utf-8", errors="ignore").splitlines()
            logs = [{"log": line} for line in decoded if line.strip()]

        if not logs:
            yield "No logs found in the uploaded file.\n"
            return
        
        print(f"DEBUG: {len(analyzed_logs)} logs stored for reporting")  # Debugging

        

        # ✅ Chunk and stream
        for chunk in chunk_data(logs, CHUNK_SIZE):
            try:
                chunk_text = json.dumps(chunk, indent=2)
                gpt_response = await call_gpt(chunk_text)

                try:
                    gpt_data = json.loads(gpt_response)

                    # ✅ Store analyzed logs in dictionary
                    analyzed_logs[filename].append(gpt_data)
                    
                    # Check if 'anomaly' is detected
                    if isinstance(gpt_data, dict) and gpt_data.get("anomaly") == True:
                        anomaly_details = {
                            'timestamp': chunk[0].get('timestamp'),
                            'message': chunk[0].get('message', 'No message available'),
                            'explanation': gpt_data.get("explanation"),
                            'predicted_root_cause': gpt_data.get("predicted_root_cause"),
                            'suggested_fix': gpt_data.get("suggested_fix"),
                            'severity_level': gpt_data.get("severity_level")
                        }
                        print("🚨 Anomaly detected, sending alert!")
                        send_email_alert([anomaly_details])  

                    yield gpt_response + "\n\n"
                except json.JSONDecodeError as e:
                    # Safely handle the JSON parse error
                    print(f"JSON Parse Error: {str(e)}")
                    print(f"Response causing error: {gpt_response}")

                    # Create a fallback response
                    gpt_data = {
                        "anomaly": False,
                        "explanation": "Error parsing AI response",
                        "predicted_root_cause": "The AI response contained invalid JSON",
                        "suggested_fix": "Check the log format and ensure it doesn't contain unescaped characters",
                        "severity_level": "Medium"
                    }
                    yield json.dumps({"error": "Invalid JSON response from GPT", "details": str(e)}) + "\n\n"
                    # Continue with the fallback data
                    analyzed_logs[filename].append(gpt_data)
                    yield json.dumps(gpt_data) + "\n\n"
            except Exception as e:
                yield json.dumps({"chunk_error": str(e)}) + "\n\n"

        # After processing, index all processed logs into Elasticsearch.
        await index_structured_logs(logs)

    except Exception as e:
        yield json.dumps({"error": f"Failed to process file: {str(e)}"}) + "\n"



# ---------- ROUTES ----------
@app.get("/")
def root():
    return {"message": "Log Analyzer Backend Running!"}

@app.post("/upload_logs")
async def upload_logs(file: UploadFile = File(...)):
    filename = file.filename
    content = await file.read()
    logs = []

    if filename.endswith(".csv"):
        decoded = content.decode("utf-8").splitlines()
        reader = csv.DictReader(decoded)
        logs = [row for row in reader]

    elif filename.endswith(".json"):
        logs = json.loads(content)

    elif filename.endswith(".txt"):
        decoded = content.decode("utf-8").splitlines()
        logs = [{"message": line.strip()} for line in decoded if line.strip()]

    else:
        return {"error": "Unsupported file format"}
    

    # Structure logs using the common structure_log function
    structured_logs = [structure_log(log) for log in logs]

    # Send structured logs to Elasticsearch
    index_structured_logs(structured_logs)
    # Index the uploaded logs into Elasticsearch after processing.
    await index_structured_logs(logs)

    return {
        "filename": filename,
        "num_logs": len(logs),
        "sample": logs[:5]  # Just a few logs to test
    }

@app.post("/receive-log")
async def receive_log(payload: LogPayload):
    logs = payload.logs

    chunks = list(chunk_data(logs, CHUNK_SIZE)) if len(logs) > CHUNK_SIZE else [logs]

    gpt_results = []

    for chunk in chunks:
        chunk_text = json.dumps(chunk, indent=2)
        gpt_response = await call_gpt(chunk_text)

        try:
            result = json.loads(gpt_response)
            # Only include if anomaly is True
            if isinstance(result, dict) and result.get("anomaly") is True:
                gpt_results.append(result)
            # In case GPT returns a list of results (one per log in chunk)
            elif isinstance(result, list):
                for r in result:
                    if r.get("anomaly") is True:
                        gpt_results.append(r)
        except Exception as e:
            gpt_results.append({"error": "Failed to parse response", "details": str(e)})

    return {
        "message": "Logs analyzed (only anomalies returned)",
        "app": payload.app_name,
        "anomalies": gpt_results
    }

@app.post("/analyze_logs")
async def analyze_logs(file: UploadFile = File(...)):
    file_content = await file.read()
    return StreamingResponse(
        analyze_logs_stream(file.filename, file_content),
        media_type="text/plain"
    )

@app.get("/dashboard-data")
async def get_dashboard_data():
    logs = fetch_logs_from_elasticsearch()
    if logs:
        return {"logs": logs}
    else:
        return {"error": "No logs found or failed to fetch logs."}

@app.post("/alerts")
async def send_alert():
    # Placeholder: Trigger email or Slack alert
    return {"alert": "sent"}

# 📌 **Download Report for a Specific File**
@app.get("/report/{filename}")
async def download_report(filename: str):
    # Always use log_report as the base filename
    print(f"DEBUG: Request for report with filename: {filename}")
    print(f"DEBUG: Current analyzed_logs: {analyzed_logs.keys()}")

    report_path = generate_pdf_report("log_report")
    if not report_path or not os.path.exists(report_path):
        print(f"DEBUG: PDF file not found at {report_path}")  
        return JSONResponse(content={"error": "Failed to generate report."}, status_code=400)
    
    print(f"DEBUG: Returning PDF file {report_path}")
    return FileResponse(
        path=report_path, 
        filename=f"{filename}_analysis_report.pdf", 
        media_type="application/pdf"
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
