# Grafana Integration and Metrics Export
import json
import sqlite3
from datetime import datetime, timedelta
import requests

class GrafanaMetricsExporter:
    """Export metrics for Grafana visualization"""
    
    def __init__(self, grafana_url="http://localhost:3000", api_key=""):
        self.grafana_url = grafana_url
        self.api_key = api_key
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
    
    def get_metrics_data(self):
        """Fetch all metrics from database"""
        try:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            
            metrics = {
                'timestamp': datetime.now().isoformat(),
                'audit_logs': self._get_audit_metrics(cursor),
                'anomaly_detection': self._get_anomaly_metrics(cursor),
                'log_analysis': self._get_log_analysis_metrics(cursor),
                'system_health': self._get_system_health(cursor)
            }
            
            conn.close()
            return metrics
        except Exception as e:
            print(f"Error fetching metrics: {e}")
            return {}
    
    def _get_audit_metrics(self, cursor):
        """Get audit log metrics"""
        try:
            cursor.execute("""
                SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN status='SUCCESS' THEN 1 ELSE 0 END) as successful,
                    SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) as failed,
                    SUM(CASE WHEN risk_level='HIGH' THEN 1 ELSE 0 END) as high_risk,
                    SUM(CASE WHEN risk_level='MEDIUM' THEN 1 ELSE 0 END) as medium_risk,
                    SUM(CASE WHEN risk_level='LOW' THEN 1 ELSE 0 END) as low_risk
                FROM audit_logs
                WHERE time >= datetime('now', '-24 hours')
            """)
            
            row = cursor.fetchone()
            return {
                'total_logs_24h': row[0] or 0,
                'successful_logins': row[1] or 0,
                'failed_logins': row[2] or 0,
                'high_risk_24h': row[3] or 0,
                'medium_risk_24h': row[4] or 0,
                'low_risk_24h': row[5] or 0,
                'success_rate': (row[1] / row[0] * 100) if row[0] else 0
            }
        except Exception as e:
            print(f"Error getting audit metrics: {e}")
            return {}
    
    def _get_anomaly_metrics(self, cursor):
        """Get anomaly detection metrics"""
        try:
            cursor.execute("""
                SELECT 
                    COUNT(*) as total,
                    SUM(anomalies_count) as total_anomalies,
                    SUM(critical_count) as critical_threats,
                    AVG(anomaly_percentage) as avg_anomaly_rate
                FROM anomaly_detection
                WHERE timestamp >= datetime('now', '-24 hours')
            """)
            
            row = cursor.fetchone()
            return {
                'analyses_24h': row[0] or 0,
                'total_anomalies': row[1] or 0,
                'critical_threats': row[2] or 0,
                'avg_anomaly_rate': row[3] or 0
            }
        except Exception as e:
            print(f"Error getting anomaly metrics: {e}")
            return {}
    
    def _get_log_analysis_metrics(self, cursor):
        """Get log analysis metrics"""
        try:
            cursor.execute("""
                SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN threat_level='CRITICAL' THEN 1 ELSE 0 END) as critical,
                    SUM(CASE WHEN threat_level='HIGH' THEN 1 ELSE 0 END) as high,
                    AVG(threat_score) as avg_threat_score
                FROM log_analysis
                WHERE timestamp >= datetime('now', '-24 hours')
            """)
            
            row = cursor.fetchone()
            return {
                'analyses_24h': row[0] or 0,
                'critical_detections': row[1] or 0,
                'high_detections': row[2] or 0,
                'avg_threat_score': row[3] or 0
            }
        except Exception as e:
            print(f"Error getting log analysis metrics: {e}")
            return {}
    
    def _get_system_health(self, cursor):
        """Get overall system health metrics"""
        try:
            cursor.execute("""
                SELECT 
                    COUNT(DISTINCT country) as unique_countries,
                    COUNT(DISTINCT ip_address) as unique_ips,
                    COUNT(*) as total_events
                FROM audit_logs
                WHERE time >= datetime('now', '-1 hours')
            """)
            
            row = cursor.fetchone()
            return {
                'unique_countries_1h': row[0] or 0,
                'unique_ips_1h': row[1] or 0,
                'events_1h': row[2] or 0,
                'health_status': 'NORMAL' if row[2] < 100 else 'WARNING' if row[2] < 500 else 'CRITICAL'
            }
        except Exception as e:
            print(f"Error getting system health: {e}")
            return {}
    
    def export_prometheus_format(self):
        """Export metrics in Prometheus format for Grafana"""
        metrics = self.get_metrics_data()
        
        prometheus_lines = []
        prometheus_lines.append('# HELP audit_total_logs Total audit logs in last 24h')
        prometheus_lines.append('# TYPE audit_total_logs gauge')
        prometheus_lines.append(f"audit_total_logs {metrics['audit_logs'].get('total_logs_24h', 0)}")
        
        prometheus_lines.append('# HELP audit_successful_logins Successful login attempts')
        prometheus_lines.append('# TYPE audit_successful_logins gauge')
        prometheus_lines.append(f"audit_successful_logins {metrics['audit_logs'].get('successful_logins', 0)}")
        
        prometheus_lines.append('# HELP audit_failed_logins Failed login attempts')
        prometheus_lines.append('# TYPE audit_failed_logins gauge')
        prometheus_lines.append(f"audit_failed_logins {metrics['audit_logs'].get('failed_logins', 0)}")
        
        prometheus_lines.append('# HELP audit_high_risk High risk events')
        prometheus_lines.append('# TYPE audit_high_risk gauge')
        prometheus_lines.append(f"audit_high_risk {{location=\"24h\"}} {metrics['audit_logs'].get('high_risk_24h', 0)}")
        
        prometheus_lines.append('# HELP anomaly_total_detected Total anomalies detected')
        prometheus_lines.append('# TYPE anomaly_total_detected gauge')
        prometheus_lines.append(f"anomaly_total_detected {metrics['anomaly_detection'].get('total_anomalies', 0)}")
        
        prometheus_lines.append('# HELP anomaly_critical Critical anomalies')
        prometheus_lines.append('# TYPE anomaly_critical gauge')
        prometheus_lines.append(f"anomaly_critical {metrics['anomaly_detection'].get('critical_threats', 0)}")
        
        prometheus_lines.append('# HELP system_health System health status')
        prometheus_lines.append('# TYPE system_health gauge')
        health_value = {'NORMAL': 1, 'WARNING': 2, 'CRITICAL': 3}.get(
            metrics['system_health'].get('health_status', 'NORMAL'), 1
        )
        prometheus_lines.append(f"system_health {health_value}")
        
        return '\n'.join(prometheus_lines)
    
    def export_json_format(self):
        """Export metrics in JSON format"""
        metrics = self.get_metrics_data()
        return json.dumps(metrics, indent=2, default=str)
    
    def create_grafana_dashboard(self):
        """Create Grafana dashboard configuration"""
        dashboard = {
            "dashboard": {
                "title": "Security Audit Dashboard",
                "description": "Real-time security audit and anomaly detection dashboard",
                "tags": ["security", "audit", "anomaly-detection"],
                "timezone": "browser",
                "panels": [
                    {
                        "title": "Total Incidents (24h)",
                        "type": "stat",
                        "targets": [{"expr": "audit_total_logs"}],
                        "gridPos": {"h": 8, "w": 6, "x": 0, "y": 0}
                    },
                    {
                        "title": "Failed Logins",
                        "type": "stat",
                        "targets": [{"expr": "audit_failed_logins"}],
                        "gridPos": {"h": 8, "w": 6, "x": 6, "y": 0}
                    },
                    {
                        "title": "Critical Threats",
                        "type": "stat",
                        "targets": [{"expr": "anomaly_critical"}],
                        "gridPos": {"h": 8, "w": 6, "x": 12, "y": 0}
                    },
                    {
                        "title": "Login Success Rate",
                        "type": "gauge",
                        "targets": [{"expr": "audit_success_rate"}],
                        "gridPos": {"h": 8, "w": 6, "x": 18, "y": 0}
                    },
                    {
                        "title": "Incident Trend",
                        "type": "timeseries",
                        "targets": [{"expr": "audit_total_logs"}],
                        "gridPos": {"h": 8, "w": 12, "x": 0, "y": 8}
                    },
                    {
                        "title": "Risk Distribution",
                        "type": "piechart",
                        "targets": [
                            {"expr": "audit_high_risk", "legendFormat": "High"},
                            {"expr": "audit_medium_risk", "legendFormat": "Medium"},
                            {"expr": "audit_low_risk", "legendFormat": "Low"}
                        ],
                        "gridPos": {"h": 8, "w": 12, "x": 12, "y": 8}
                    }
                ]
            }
        }
        return dashboard
    
    def export_to_grafana(self):
        """Push dashboard to Grafana API"""
        if not self.api_key:
            print("⚠️ No Grafana API key configured")
            return False
        
        try:
            dashboard_config = self.create_grafana_dashboard()
            
            url = f"{self.grafana_url}/api/dashboards/db"
            response = requests.post(url, json=dashboard_config, headers=self.headers)
            
            if response.status_code in [200, 201]:
                print("✓ Dashboard exported to Grafana")
                return True
            else:
                print(f"✗ Failed to export to Grafana: {response.status_code}")
                return False
        except Exception as e:
            print(f"✗ Error exporting to Grafana: {e}")
            return False


class MetricsCollector:
    """Collect and aggregate metrics over time"""
    
    def __init__(self):
        self.metrics_history = []
    
    def collect_metrics(self):
        """Collect current metrics"""
        exporter = GrafanaMetricsExporter()
        metrics = exporter.get_metrics_data()
        self.metrics_history.append(metrics)
        return metrics
    
    def get_trend_analysis(self, hours=24):
        """Analyze metrics trends"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent_metrics = [m for m in self.metrics_history 
                         if datetime.fromisoformat(m['timestamp']) >= cutoff_time]
        
        if not recent_metrics:
            return {}
        
        # Calculate trends
        failed_logins = [m['audit_logs'].get('failed_logins', 0) for m in recent_metrics]
        anomalies = [m['anomaly_detection'].get('total_anomalies', 0) for m in recent_metrics]
        
        return {
            'failed_login_trend': 'increasing' if (failed_logins[-1] > sum(failed_logins[:-1])) else 'decreasing',
            'anomaly_trend': 'increasing' if (anomalies[-1] > sum(anomalies[:-1])) else 'decreasing',
            'avg_failed_logins': sum(failed_logins) / len(failed_logins) if failed_logins else 0,
            'avg_anomalies': sum(anomalies) / len(anomalies) if anomalies else 0
        }


# Example usage
if __name__ == "__main__":
    exporter = GrafanaMetricsExporter()
    
    # Export in different formats
    print("=== JSON Format ===")
    print(exporter.export_json_format())
    
    print("\n=== Prometheus Format ===")
    print(exporter.export_prometheus_format())
    
    # Collect metrics
    collector = MetricsCollector()
    collector.collect_metrics()
    print("\n✓ Metrics collected")
