from fastapi import FastAPI, File, UploadFile, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from pydantic import BaseModel
import json
import time
import os
import logging
import subprocess
import re
import psutil
import platform
from datetime import datetime
from typing import Optional, List, Dict, Any, Union
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import asyncio

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("log_analyzer.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("log_analyzer")

app = FastAPI()

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For production, replace with your frontend domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AlertConfig(BaseModel):
    email: Optional[str] = None

# Store the last analysis results for report generation
last_analysis_results = {}

async def generate_system_log_stream():
    """Generate a stream of system log analysis results"""
    
    # Function to get system logs based on the OS
    def get_system_logs():
        logs = []
        
        if platform.system() == "Windows":
            # Get Windows event logs
            try:
                # PowerShell command to get recent System logs
                cmd = ["powershell", "-Command", 
                       "Get-EventLog -LogName System -Newest 50 | Select-Object TimeGenerated, EntryType, Source, Message | ConvertTo-Json"]
                output = subprocess.check_output(cmd, text=True)
                windows_logs = json.loads(output)
                for log in windows_logs:
                    logs.append({
                        "timestamp": log["TimeGenerated"],
                        "level": log["EntryType"],
                        "source": log["Source"],
                        "message": log["Message"]
                    })
            except Exception as e:
                logs.append({
                    "timestamp": datetime.now().isoformat(),
                    "level": "ERROR",
                    "source": "log_analyzer",
                    "message": f"Failed to get Windows event logs: {str(e)}"
                })
                
        elif platform.system() == "Linux":
            # Get Linux system logs
            try:
                # Using journalctl for systemd-based systems
                cmd = ["journalctl", "-n", "50", "--no-pager"]
                output = subprocess.check_output(cmd, text=True)
                
                # Parse journalctl output
                for line in output.strip().split('\n'):
                    if line:
                        # Simple parsing, can be improved
                        parts = line.split(" ", 3)
                        if len(parts) >= 4:
                            date = " ".join(parts[0:2])
                            host_service = parts[2]
                            message = parts[3]
                            logs.append({
                                "timestamp": date,
                                "level": "INFO",  # Default, can be improved
                                "source": host_service,
                                "message": message
                            })
            except Exception as e:
                # Try /var/log/syslog as fallback
                try:
                    with open("/var/log/syslog", "r") as f:
                        lines = f.readlines()[-50:]  # Last 50 lines
                        for line in lines:
                            parts = line.split(" ", 5)
                            if len(parts) >= 6:
                                date = " ".join(parts[0:3])
                                host = parts[3]
                                service = parts[4]
                                message = parts[5]
                                logs.append({
                                    "timestamp": date,
                                    "level": "INFO",  # Default
                                    "source": f"{host}/{service}",
                                    "message": message.strip()
                                })
                except Exception as inner_e:
                    logs.append({
                        "timestamp": datetime.now().isoformat(),
                        "level": "ERROR",
                        "source": "log_analyzer",
                        "message": f"Failed to get Linux system logs: {str(e)}, {str(inner_e)}"
                    })
                    
        elif platform.system() == "Darwin":  # macOS
            try:
                cmd = ["log", "show", "--last", "1h"]
                output = subprocess.check_output(cmd, text=True)
                for line in output.strip().split('\n'):
                    if line:
                        logs.append({
                            "timestamp": datetime.now().isoformat(),  # Simplified
                            "level": "INFO",  # Default
                            "source": "system",
                            "message": line.strip()
                        })
            except Exception as e:
                logs.append({
                    "timestamp": datetime.now().isoformat(),
                    "level": "ERROR",
                    "source": "log_analyzer",
                    "message": f"Failed to get macOS system logs: {str(e)}"
                })
        
        # If no logs were collected, add a message
        if not logs:
            logs.append({
                "timestamp": datetime.now().isoformat(),
                "level": "INFO",
                "source": "log_analyzer",
                "message": "No system logs could be collected."
            })
            
        return logs

    # Function to detect anomalies in logs
    def detect_anomalies(logs):
        anomalies = []
        
        # Pattern-based anomaly detection
        error_patterns = [
            r"error", r"failed", r"failure", r"critical", r"severe",
            r"exception", r"crash", r"hang", r"timeout", r"denied",
            r"cannot", r"unable", r"unauthorized"
        ]
        
        # Regular expression for finding patterns (case insensitive)
        combined_pattern = re.compile("|".join(error_patterns), re.IGNORECASE)
        
        for log in logs:
            if combined_pattern.search(log["message"]):
                anomalies.append({
                    "log": log,
                    "severity": "high" if any(term in log["message"].lower() for term in ["critical", "severe", "crash"]) else "medium",
                    "reason": "Pattern match for potential error condition"
                })
                
        # Check for system resource-related issues
        cpu_percent = psutil.cpu_percent()
        if cpu_percent > 90:
            anomalies.append({
                "log": {
                    "timestamp": datetime.now().isoformat(),
                    "level": "WARNING",
                    "source": "system_monitor",
                    "message": f"High CPU usage detected: {cpu_percent}%"
                },
                "severity": "high",
                "reason": "System resource issue"
            })
            
        memory = psutil.virtual_memory()
        if memory.percent > 90:
            anomalies.append({
                "log": {
                    "timestamp": datetime.now().isoformat(),
                    "level": "WARNING",
                    "source": "system_monitor",
                    "message": f"High memory usage detected: {memory.percent}%"
                },
                "severity": "high",
                "reason": "System resource issue"
            })
            
        return anomalies

    # Get system logs
    yield "Collecting system logs...\n"
    await asyncio.sleep(0.5)  # Simulate processing time
    
    system_logs = get_system_logs()
    yield f"Collected {len(system_logs)} system log entries.\n\n"
    
    # Analyze logs for anomalies
    yield "Analyzing logs for anomalies...\n"
    await asyncio.sleep(1)  # Simulate processing time
    
    anomalies = detect_anomalies(system_logs)
    
    # Store results for report generation
    global last_analysis_results
    last_analysis_results = {
        "timestamp": datetime.now().isoformat(),
        "logs": system_logs,
        "anomalies": anomalies,
        "summary": {
            "total_logs": len(system_logs),
            "anomalies_found": len(anomalies),
            "high_severity": sum(1 for a in anomalies if a["severity"] == "high"),
            "medium_severity": sum(1 for a in anomalies if a["severity"] == "medium"),
            "low_severity": sum(1 for a in anomalies if a["severity"] == "low")
        }
    }
    
    # Generate analysis summary
    if anomalies:
        yield f"Found {len(anomalies)} potential issues:\n\n"
        for i, anomaly in enumerate(anomalies, 1):
            log = anomaly["log"]
            yield f"Issue #{i} - {anomaly['severity'].upper()} severity\n"
            yield f"Timestamp: {log['timestamp']}\n"
            yield f"Source: {log['source']}\n"
            yield f"Message: {log['message']}\n"
            yield f"Reason: {anomaly['reason']}\n\n"
    else:
        yield "No anomalies detected in system logs.\n"
    
    # Generate system health information
    yield "\nSystem Health Information:\n"
    yield f"CPU Usage: {psutil.cpu_percent()}%\n"
    memory = psutil.virtual_memory()
    yield f"Memory Usage: {memory.percent}% (Used: {memory.used / (1024**3):.2f} GB, Total: {memory.total / (1024**3):.2f} GB)\n"
    
    # Disk information
    yield "\nDisk Information:\n"
    for disk in psutil.disk_partitions():
        try:
            usage = psutil.disk_usage(disk.mountpoint)
            yield f"Disk {disk.device} ({disk.mountpoint}): {usage.percent}% used ({usage.used / (1024**3):.2f} GB / {usage.total / (1024**3):.2f} GB)\n"
        except:
            pass
    
    # Network information
    yield "\nNetwork Information:\n"
    net_counters = psutil.net_io_counters()
    yield f"Bytes Sent: {net_counters.bytes_sent / (1024**2):.2f} MB\n"
    yield f"Bytes Received: {net_counters.bytes_recv / (1024**2):.2f} MB\n"
    
    yield "\nAnalysis complete.\n"

async def send_alert_email(email: str, anomalies: List[Dict[str, Any]]):
    """Send an email alert about detected anomalies"""
    if not email or not anomalies:
        return
    
    try:
        # This is a placeholder. In a real application, you would configure your SMTP server
        # Example with Gmail:
        # server = smtplib.SMTP('smtp.gmail.com', 587)
        # server.starttls()
        # server.login("your_email@gmail.com", "your_app_password")
        
        # For now, we'll just log it
        logger.info(f"Would send alert email to {email} about {len(anomalies)} anomalies")
        
        # Build email content
        subject = f"ALERT: {len(anomalies)} system log anomalies detected"
        
        body = f"The system log analyzer detected {len(anomalies)} potential issues:\n\n"
        for i, anomaly in enumerate(anomalies, 1):
            log = anomaly["log"]
            body += f"Issue #{i} - {anomaly['severity'].upper()} severity\n"
            body += f"Timestamp: {log['timestamp']}\n"
            body += f"Source: {log['source']}\n"
            body += f"Message: {log['message']}\n"
            body += f"Reason: {anomaly['reason']}\n\n"
            
        # In a real implementation, you would send the email here:
        # msg = MIMEMultipart()
        # msg['From'] = "your_email@gmail.com"
        # msg['To'] = email
        # msg['Subject'] = subject
        # msg.attach(MIMEText(body, 'plain'))
        # server.send_message(msg)
        # server.quit()
        
        logger.info(f"Alert email content: {subject}\n{body}")
        
    except Exception as e:
        logger.error(f"Failed to send alert email: {str(e)}")

@app.post("/analyze_system_logs")
async def analyze_system_logs(config: AlertConfig, background_tasks: BackgroundTasks):
    """Analyze system logs and return results as a stream"""
    return StreamingResponse(
        generate_system_log_stream(),
        media_type="text/plain",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        }
    )

# Your existing routes for file upload analysis can go here...

@app.post("/analyze_logs")
async def analyze_logs(file: UploadFile = File(...)):
    # Implementation for file upload analysis
    # This would be your existing log file analysis code
    pass

@app.get("/report/log_report")
async def get_log_report():
    """Generate a PDF report of the last analysis"""
    # In a real implementation, you would generate a PDF here
    # For now, we'll just return a text file with the results
    report_file = "log_report.txt"
    with open(report_file, "w") as f:
        # Write report header
        f.write("System Log Analysis Report\n")
        f.write("========================\n\n")
        
        # Write report timestamp
        if "timestamp" in last_analysis_results:
            f.write(f"Generated: {last_analysis_results['timestamp']}\n\n")
        
        # Write summary
        if "summary" in last_analysis_results:
            summary = last_analysis_results["summary"]
            f.write("Summary:\n")
            f.write(f"Total logs analyzed: {summary.get('total_logs', 0)}\n")
            f.write(f"Anomalies found: {summary.get('anomalies_found', 0)}\n")
            f.write(f"High severity issues: {summary.get('high_severity', 0)}\n")
            f.write(f"Medium severity issues: {summary.get('medium_severity', 0)}\n")
            f.write(f"Low severity issues: {summary.get('low_severity', 0)}\n\n")
        
        # Write anomalies
        if "anomalies" in last_analysis_results and last_analysis_results["anomalies"]:
            f.write("Detected Issues:\n")
            f.write("===============\n\n")
            
            for i, anomaly in enumerate(last_analysis_results["anomalies"], 1):
                log = anomaly["log"]
                f.write(f"Issue #{i} - {anomaly['severity'].upper()} severity\n")
                f.write(f"Timestamp: {log['timestamp']}\n")
                f.write(f"Source: {log['source']}\n")
                f.write(f"Message: {log['message']}\n")
                f.write(f"Reason: {anomaly['reason']}\n\n")
        else:
            f.write("No anomalies detected.\n\n")
        
        # Write system information
        f.write("System Information:\n")
        f.write("==================\n\n")
        f.write(f"OS: {platform.system()} {platform.version()}\n")
        f.write(f"CPU Usage: {psutil.cpu_percent()}%\n")
        memory = psutil.virtual_memory()
        f.write(f"Memory Usage: {memory.percent}% (Used: {memory.used / (1024**3):.2f} GB, Total: {memory.total / (1024**3):.2f} GB)\n\n")
        
        # Write disk information
        f.write("Disk Information:\n")
        for disk in psutil.disk_partitions():
            try:
                usage = psutil.disk_usage(disk.mountpoint)
                f.write(f"Disk {disk.device} ({disk.mountpoint}): {usage.percent}% used ({usage.used / (1024**3):.2f} GB / {usage.total / (1024**3):.2f} GB)\n")
            except:
                pass
    
    return FileResponse(
        path=report_file,
        filename="system_log_analysis_report.txt",
        media_type="text/plain"
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)