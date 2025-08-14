from flask import Flask, request, Response, jsonify, send_file
from flask_cors import CORS
import json
import time
import os
import threading
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("server.log"),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# In-memory storage for logs (in production, use a database)
app_logs = []
web_logs = []
system_logs = []

# Simulate system logs
def generate_system_logs():
    return [
        {"timestamp": "2025-04-06T12:00:00", "level": "INFO", "message": "System started successfully"},
        {"timestamp": "2025-04-06T12:05:10", "level": "WARNING", "message": "High CPU usage detected: 85%"},
        {"timestamp": "2025-04-06T12:10:15", "level": "ERROR", "message": "Failed to connect to database: timeout"},
        {"timestamp": "2025-04-06T12:15:20", "level": "INFO", "message": "Backup completed successfully"},
        {"timestamp": "2025-04-06T12:20:25", "level": "WARNING", "message": "Low disk space: 15% remaining"}
    ]

# Simulate app logs
def generate_app_logs():
    return [
        {"timestamp": "2025-04-06T13:00:00", "level": "INFO", "service": "authentication", "message": "User login successful"},
        {"timestamp": "2025-04-06T13:05:10", "level": "ERROR", "service": "payment", "message": "Payment processing failed: Invalid card"},
        {"timestamp": "2025-04-06T13:10:15", "level": "INFO", "service": "order", "message": "New order created: #12345"},
        {"timestamp": "2025-04-06T13:15:20", "level": "WARNING", "service": "inventory", "message": "Low stock alert: Item #789"},
        {"timestamp": "2025-04-06T13:20:25", "level": "ERROR", "service": "shipping", "message": "Address validation failed"}
    ]

# Simulate web logs
def generate_web_logs():
    return [
        {"timestamp": "2025-04-06T14:00:00", "method": "GET", "path": "/products", "status": 200, "ip": "192.168.1.1", "user_agent": "Mozilla/5.0"},
        {"timestamp": "2025-04-06T14:05:10", "method": "POST", "path": "/login", "status": 401, "ip": "192.168.1.2", "user_agent": "Chrome/98.0"},
        {"timestamp": "2025-04-06T14:10:15", "method": "GET", "path": "/checkout", "status": 200, "ip": "192.168.1.3", "user_agent": "Safari/15.0"},
        {"timestamp": "2025-04-06T14:15:20", "method": "POST", "path": "/api/order", "status": 500, "ip": "192.168.1.4", "user_agent": "PostmanRuntime/7.28.4"},
        {"timestamp": "2025-04-06T14:20:25", "method": "GET", "path": "/404", "status": 404, "ip": "192.168.1.5", "user_agent": "Firefox/97.0"}
    ]

# Utility function for streaming responses
def generate_analysis(logs, log_type):
    analysis_results = []
    
    yield f"Starting analysis of {log_type} logs...\n"
    time.sleep(1)
    
    # Basic statistics
    yield f"Found {len(logs)} log entries.\n"
    time.sleep(0.5)
    
    # Error analysis
    if log_type in ["system", "app"]:
        errors = [log for log in logs if log.get("level") == "ERROR"]
        yield f"Detected {len(errors)} errors.\n"
        
        if errors:
            yield "\nError details:\n"
            for error in errors:
                yield f"- {error.get('timestamp')}: {error.get('message')}\n"
                time.sleep(0.2)
    
    # Web specific analysis
    if log_type == "web":
        status_errors = [log for log in logs if log.get("status") >= 400]
        yield f"Detected {len(status_errors)} HTTP errors.\n"
        
        if status_errors:
            yield "\nHTTP error details:\n"
            for error in status_errors:
                yield f"- {error.get('timestamp')}: {error.get('path')} returned {error.get('status')}\n"
                time.sleep(0.2)
    
    # Add recommendations
    yield "\nRecommendations:\n"
    
    if log_type == "system":
        yield "- Monitor CPU usage trends\n"
        yield "- Investigate database connection timeouts\n"
        yield "- Consider increasing disk space\n"
    elif log_type == "app":
        yield "- Review payment processing errors\n"
        yield "- Address inventory stock levels\n"
        yield "- Check shipping address validation logic\n"
    elif log_type == "web":
        yield "- Investigate 500 errors in API endpoints\n"
        yield "- Review authentication failures\n"
        yield "- Add redirects for common 404 pages\n"
    
    yield "\nAnalysis complete!\n"

@app.route('/analyze_logs', methods=['POST'])
def analyze_logs():
    try:
        if 'file' not in request.files:
            return Response("No file part", status=400)
            
        file = request.files['file']
        
        if file.filename == '':
            return Response("No selected file", status=400)
            
        # Read and parse the log file
        log_content = file.read().decode('utf-8')
        
        # Simple check to determine log format
        if log_content.startswith('{'):
            try:
                logs = json.loads(log_content)
                if not isinstance(logs, list):
                    logs = [logs]
            except json.JSONDecodeError:
                logs = [{"timestamp": datetime.now().isoformat(), "message": line} 
                       for line in log_content.splitlines() if line.strip()]
        else:
            # Simple line-by-line parsing for text logs
            logs = [{"timestamp": datetime.now().isoformat(), "message": line} 
                   for line in log_content.splitlines() if line.strip()]
        
        # Return streaming response
        return Response(generate_analysis(logs, "uploaded"), mimetype='text/plain')
        
    except Exception as e:
        logger.error(f"Error analyzing logs: {str(e)}")
        return Response(f"Error: {str(e)}", status=500)

@app.route('/analyze_system_logs', methods=['POST'])
def analyze_system_logs():
    try:
        # Get email for alerts if provided
        data = request.json or {}
        email = data.get('email')
        
        if email:
            logger.info(f"Alert email configured: {email}")
        
        # Generate some sample system logs
        logs = generate_system_logs()
        
        # Store logs for report generation
        global system_logs
        system_logs = logs
        
        # Return streaming response
        return Response(generate_analysis(logs, "system"), mimetype='text/plain')
        
    except Exception as e:
        logger.error(f"Error analyzing system logs: {str(e)}")
        return Response(f"Error: {str(e)}", status=500)

@app.route('/analyze_app_logs', methods=['POST'])
def analyze_app_logs():
    try:
        # Get email for alerts if provided
        data = request.json or {}
        email = data.get('email')
        
        if email:
            logger.info(f"Alert email configured: {email}")
        
        # Use stored app logs or generate sample ones if empty
        global app_logs
        logs = app_logs if app_logs else generate_app_logs()
        
        # Store logs for report generation
        app_logs = logs
        
        # Return streaming response
        return Response(generate_analysis(logs, "app"), mimetype='text/plain')
        
    except Exception as e:
        logger.error(f"Error analyzing app logs: {str(e)}")
        return Response(f"Error: {str(e)}", status=500)

@app.route('/analyze_web_logs', methods=['POST'])
def analyze_web_logs():
    try:
        # Get email for alerts if provided
        data = request.json or {}
        email = data.get('email')
        
        if email:
            logger.info(f"Alert email configured: {email}")
        
        # Use stored web logs or generate sample ones if empty
        global web_logs
        logs = web_logs if web_logs else generate_web_logs()
        
        # Store logs for report generation
        web_logs = logs
        
        # Return streaming response
        return Response(generate_analysis(logs, "web"), mimetype='text/plain')
        
    except Exception as e:
        logger.error(f"Error analyzing web logs: {str(e)}")
        return Response(f"Error: {str(e)}", status=500)

@app.route('/api/log', methods=['POST'])
def receive_log():
    try:
        log_data = request.json
        
        if not log_data:
            return jsonify({"status": "error", "message": "No log data provided"}), 400
            
        # Add timestamp if not present
        if 'timestamp' not in log_data:
            log_data['timestamp'] = datetime.now().isoformat()
            
        # Store log based on source
        source = log_data.get('source')
        if source == 'app':
            app_logs.append(log_data)
            logger.info(f"Received app log: {log_data}")
        elif source == 'web':
            web_logs.append(log_data)
            logger.info(f"Received web log: {log_data}")
        else:
            return jsonify({"status": "error", "message": "Invalid log source"}), 400
            
        return jsonify({"status": "success", "message": f"{source} log received"})
        
    except Exception as e:
        logger.error(f"Error receiving log: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/report/log_report', methods=['GET'])
def generate_report():
    try:
        # In a real application, you would generate a PDF here
        # For this example, we'll just create a simple text report
        
        report_content = "# Log Analysis Report\n\n"
        report_content += f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        
        # Add system logs summary if available
        if system_logs:
            report_content += "## System Logs\n\n"
            report_content += f"Total entries: {len(system_logs)}\n"
            errors = [log for log in system_logs if log.get("level") == "ERROR"]
            report_content += f"Error count: {len(errors)}\n\n"
            
        # Add app logs summary if available
        if app_logs:
            report_content += "## Application Logs\n\n"
            report_content += f"Total entries: {len(app_logs)}\n"
            errors = [log for log in app_logs if log.get("level") == "ERROR"]
            report_content += f"Error count: {len(errors)}\n\n"
            
        # Add web logs summary if available
        if web_logs:
            report_content += "## Web Logs\n\n"
            report_content += f"Total entries: {len(web_logs)}\n"
            errors = [log for log in web_logs if log.get("status", 0) >= 400]
            report_content += f"HTTP error count: {len(errors)}\n\n"
            
        # Write report to temporary file
        report_file = "temp_report.txt"
        with open(report_file, "w") as f:
            f.write(report_content)
            
        # Send file as attachment
        return send_file(report_file, as_attachment=True, download_name="log_analysis_report.txt")
        
    except Exception as e:
        logger.error(f"Error generating report: {str(e)}")
        return Response(f"Error generating report: {str(e)}", status=500)

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=8000, debug=True)