# Enhanced Email Alert System with Templates and Scheduling
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
import json
from datetime import datetime
import threading
import sqlite3
import time

class EmailAlertSystem:
    """Advanced email alert system with templates and scheduling"""
    
    def __init__(self, sender_email, sender_password, smtp_server="smtp.gmail.com", smtp_port=587):
        self.sender_email = sender_email
        self.sender_password = sender_password
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.alert_queue = []
        self.is_sending = False
    
    def send_email(self, recipient, subject, html_body, attachments=None):
        """Send email with HTML formatting and optional attachments"""
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = self.sender_email
            msg['To'] = recipient
            
            # Attach HTML content
            msg.attach(MIMEText(html_body, 'html'))
            
            # Attach files if provided
            if attachments:
                for file_path in attachments:
                    try:
                        with open(file_path, 'rb') as attachment:
                            part = MIMEBase('application', 'octet-stream')
                            part.set_payload(attachment.read())
                            encoders.encode_base64(part)
                            part.add_header('Content-Disposition', f'attachment; filename= {file_path}')
                            msg.attach(part)
                    except Exception as e:
                        print(f"Error attaching file {file_path}: {e}")
            
            # Connect and send
            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.sender_email, self.sender_password)
            server.send_message(msg)
            server.quit()
            
            print(f"✓ Email sent to {recipient}: {subject}")
            self._log_alert(recipient, subject, 'SENT')
            return True
            
        except Exception as e:
            print(f"✗ Failed to send email: {e}")
            self._log_alert(recipient, subject, 'FAILED', str(e))
            return False
    
    def send_security_alert(self, recipient, alert_data):
        """Send formatted security alert"""
        html_body = self._generate_security_alert_html(alert_data)
        subject = f"🚨 SECURITY ALERT - {alert_data.get('alert_type', 'Unknown')}"
        
        return self.send_email(recipient, subject, html_body)
    
    def send_incident_report(self, recipient, incidents):
        """Send incident summary report"""
        html_body = self._generate_incident_report_html(incidents)
        subject = f"📋 Daily Security Incident Report - {datetime.now().strftime('%Y-%m-%d')}"
        
        return self.send_email(recipient, subject, html_body)
    
    def send_threat_analysis(self, recipient, threat_analysis):
        """Send threat analysis report"""
        html_body = self._generate_threat_analysis_html(threat_analysis)
        subject = f"🔍 Threat Analysis Report - {datetime.now().strftime('%Y-%m-%d')}"
        
        return self.send_email(recipient, subject, html_body)
    
    def send_anomaly_alert(self, recipient, anomaly_data):
        """Send anomaly detection alert"""
        html_body = self._generate_anomaly_alert_html(anomaly_data)
        subject = f"⚠️ ANOMALY DETECTED - {anomaly_data.get('anomaly_type', 'Unknown')}"
        
        return self.send_email(recipient, subject, html_body)
    
    def _generate_security_alert_html(self, alert_data):
        """Generate HTML for security alert"""
        severity = alert_data.get('severity', 'MEDIUM')
        severity_color = {'CRITICAL': '#ff4757', 'HIGH': '#ffa502', 'MEDIUM': '#ffd700', 'LOW': '#2ed573'}.get(severity, '#2ed573')
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; background-color: #f4f4f4; }}
                .container {{ max-width: 600px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
                .header {{ background-color: {severity_color}; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
                .content {{ line-height: 1.6; color: #333; }}
                .details {{ background-color: #f9f9f9; padding: 15px; border-left: 4px solid {severity_color}; margin: 15px 0; }}
                .footer {{ margin-top: 20px; padding-top: 10px; border-top: 1px solid #ddd; font-size: 12px; color: #666; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2>🚨 Security Alert - {severity}</h2>
                    <p>{alert_data.get('alert_type', 'Unknown Alert')}</p>
                </div>
                <div class="content">
                    <h3>Alert Details</h3>
                    <div class="details">
                        <p><strong>Type:</strong> {alert_data.get('alert_type')}</p>
                        <p><strong>Timestamp:</strong> {alert_data.get('timestamp', datetime.now().isoformat())}</p>
                        <p><strong>Source IP:</strong> {alert_data.get('source_ip', 'N/A')}</p>
                        <p><strong>Description:</strong> {alert_data.get('description', 'N/A')}</p>
                        <p><strong>Impact:</strong> {alert_data.get('impact', 'N/A')}</p>
                    </div>
                    <h3>Recommended Actions</h3>
                    <ul>
        """
        
        for action in alert_data.get('recommended_actions', []):
            html += f"<li>{action}</li>"
        
        html += """
                    </ul>
                </div>
                <div class="footer">
                    <p>This is an automated security alert. Do not reply to this email.</p>
                    <p>For more information, visit your security dashboard.</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html
    
    def _generate_incident_report_html(self, incidents):
        """Generate HTML for incident report"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; background-color: #f4f4f4; }}
                .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
                .header {{ background-color: #0f3460; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
                table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
                th {{ background-color: #34495e; color: white; padding: 10px; text-align: left; }}
                td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
                tr:nth-child(even) {{ background-color: #f9f9f9; }}
                .summary {{ background-color: #ecf0f1; padding: 15px; border-radius: 5px; margin: 15px 0; }}
                .footer {{ margin-top: 20px; padding-top: 10px; border-top: 1px solid #ddd; font-size: 12px; color: #666; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2>📋 Daily Security Incident Report</h2>
                    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                </div>
                <div class="summary">
                    <h3>Summary</h3>
                    <p><strong>Total Incidents:</strong> {len(incidents)}</p>
                    <p><strong>Critical:</strong> {len([i for i in incidents if i.get('severity') == 'CRITICAL'])}</p>
                    <p><strong>High:</strong> {len([i for i in incidents if i.get('severity') == 'HIGH'])}</p>
                </div>
                <h3>Incident Details</h3>
                <table>
                    <tr>
                        <th>Timestamp</th>
                        <th>Type</th>
                        <th>Severity</th>
                        <th>Source IP</th>
                        <th>Status</th>
                    </tr>
        """
        
        for incident in incidents[:20]:  # Limit to 20 incidents
            html += f"""
                    <tr>
                        <td>{incident.get('timestamp', 'N/A')}</td>
                        <td>{incident.get('type', 'N/A')}</td>
                        <td>{incident.get('severity', 'N/A')}</td>
                        <td>{incident.get('source_ip', 'N/A')}</td>
                        <td>{incident.get('status', 'N/A')}</td>
                    </tr>
            """
        
        html += """
                </table>
                <div class="footer">
                    <p>This is an automated report. Do not reply to this email.</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html
    
    def _generate_threat_analysis_html(self, threat_analysis):
        """Generate HTML for threat analysis"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; background-color: #f4f4f4; }}
                .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
                .header {{ background-color: #0f3460; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
                .threat {{ background-color: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 10px 0; }}
                .footer {{ margin-top: 20px; padding-top: 10px; border-top: 1px solid #ddd; font-size: 12px; color: #666; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2>🔍 Threat Analysis Report</h2>
                    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                </div>
                <h3>Identified Threats</h3>
        """
        
        for threat in threat_analysis.get('threats', []):
            html += f"""
                <div class="threat">
                    <strong>{threat.get('name')}</strong><br/>
                    Risk Score: {threat.get('risk_score', 'N/A')}/100<br/>
                    Details: {threat.get('details', 'N/A')}<br/>
                    Recommendation: {threat.get('recommendation', 'N/A')}
                </div>
            """
        
        html += f"""
                <h3>Overall Risk Level</h3>
                <p><strong>{threat_analysis.get('overall_risk_level', 'UNKNOWN')}</strong></p>
                <div class="footer">
                    <p>This is an automated analysis. Do not reply to this email.</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html
    
    def _generate_anomaly_alert_html(self, anomaly_data):
        """Generate HTML for anomaly alert"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; background-color: #f4f4f4; }}
                .container {{ max-width: 600px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
                .header {{ background-color: #e74c3c; color: white; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
                .details {{ background-color: #fadbd8; padding: 15px; border-left: 4px solid #e74c3c; margin: 15px 0; }}
                .footer {{ margin-top: 20px; padding-top: 10px; border-top: 1px solid #ddd; font-size: 12px; color: #666; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h2>⚠️ Anomaly Detected</h2>
                    <p>Confidence: {anomaly_data.get('confidence', 0):.1%}</p>
                </div>
                <div class="details">
                    <p><strong>Anomaly Type:</strong> {anomaly_data.get('anomaly_type', 'Unknown')}</p>
                    <p><strong>Description:</strong> {anomaly_data.get('description', 'N/A')}</p>
                    <p><strong>Affected Resource:</strong> {anomaly_data.get('affected_resource', 'N/A')}</p>
                    <p><strong>Risk Level:</strong> {anomaly_data.get('risk_level', 'MEDIUM')}</p>
                </div>
                <h3>Recommended Actions</h3>
                <ul>
        """
        
        for action in anomaly_data.get('recommended_actions', []):
            html += f"<li>{action}</li>"
        
        html += """
                </ul>
                <div class="footer">
                    <p>This is an automated alert. Do not reply to this email.</p>
                </div>
            </div>
        </body>
        </html>
        """
        return html
    
    def _log_alert(self, recipient, subject, status, error_msg=""):
        """Log alert sending activity"""
        try:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS email_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient TEXT,
                    subject TEXT,
                    status TEXT,
                    timestamp TEXT,
                    error_message TEXT
                )
            """)
            
            cursor.execute("""
                INSERT INTO email_alerts (recipient, subject, status, timestamp, error_message)
                VALUES (?, ?, ?, ?, ?)
            """, (recipient, subject, status, datetime.now().isoformat(), error_msg))
            
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error logging alert: {e}")
    
    def queue_alert(self, alert_type, recipient, data):
        """Queue alert for sending"""
        self.alert_queue.append({
            'type': alert_type,
            'recipient': recipient,
            'data': data,
            'timestamp': datetime.now().isoformat()
        })
    
    def start_alert_sender(self, interval=30):
        """Start background thread to send queued alerts"""
        def sender_thread():
            while True:
                if self.alert_queue and not self.is_sending:
                    self.is_sending = True
                    alert = self.alert_queue.pop(0)
                    
                    try:
                        if alert['type'] == 'security':
                            self.send_security_alert(alert['recipient'], alert['data'])
                        elif alert['type'] == 'incident_report':
                            self.send_incident_report(alert['recipient'], alert['data'])
                        elif alert['type'] == 'threat_analysis':
                            self.send_threat_analysis(alert['recipient'], alert['data'])
                        elif alert['type'] == 'anomaly':
                            self.send_anomaly_alert(alert['recipient'], alert['data'])
                    except Exception as e:
                        print(f"Error sending alert: {e}")
                    
                    self.is_sending = False
                
                time.sleep(interval)
        
        thread = threading.Thread(target=sender_thread, daemon=True)
        thread.start()
        print("✓ Email alert sender started")


# Example usage
if __name__ == "__main__":
    # Initialize email system
    email_system = EmailAlertSystem(
        sender_email="your_email@gmail.com",
        sender_password="your_app_password"
    )
    
    # Example security alert
    security_alert = {
        'alert_type': 'Brute Force Attack',
        'severity': 'CRITICAL',
        'timestamp': datetime.now().isoformat(),
        'source_ip': '192.168.1.100',
        'description': 'Multiple failed login attempts detected from 192.168.1.100',
        'impact': 'Potential unauthorized access attempt',
        'recommended_actions': [
            'Block IP address immediately',
            'Review recent login logs',
            'Consider enabling 2FA',
            'Update firewall rules'
        ]
    }
    
    # Send alert (requires valid SMTP credentials)
    # email_system.send_security_alert("admin@example.com", security_alert)
    print("✓ Email alert system initialized")
