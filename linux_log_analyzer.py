# Linux Log Analyzer - Parse and analyze system logs
import re
import json
from datetime import datetime, timedelta
from collections import defaultdict
import sqlite3
import os

class LinuxLogAnalyzer:
    """Analyzer for Linux system logs (syslog, auth.log, etc.)"""
    
    def __init__(self):
        self.log_patterns = {
            'ssh': r'(?P<timestamp>\w+ +\d+ \d+:\d+:\d+).*sshd\[(?P<pid>\d+)\].*(?P<message>.*)',
            'sudo': r'(?P<timestamp>\w+ +\d+ \d+:\d+:\d+).*sudo.*user=(?P<user>\w+).*command=(?P<command>.*)',
            'failed_login': r'Failed password for (?P<user>\w+) from (?P<ip>[\d\.]+).*port (?P<port>\d+)',
            'invalid_user': r'Invalid user (?P<user>\w+) from (?P<ip>[\d\.]+)',
            'accepted_password': r'Accepted password for (?P<user>\w+) from (?P<ip>[\d\.]+)',
            'su': r'(?P<timestamp>\w+ +\d+ \d+:\d+:\d+).*su\[(?P<pid>\d+)\].*(?P<message>.*)',
            'kernel': r'\[(?P<timestamp>[^\]]+)\].*kernel:.*(?P<message>.*)',
            'firewall': r'(?P<timestamp>\w+ +\d+ \d+:\d+:\d+).*(?P<action>ACCEPT|DROP|REJECT).*SRC=(?P<src_ip>[\d\.]+).*DST=(?P<dst_ip>[\d\.]+)',
        }
        
        self.results = defaultdict(list)
        self.anomalies = []
        self.threat_scores = {}
        
    def parse_syslog_line(self, line):
        """Parse a single syslog line"""
        parsed = {
            'raw': line,
            'timestamp': None,
            'service': None,
            'level': None,
            'message': None,
            'type': 'unknown'
        }
        
        # Try to match known patterns
        for log_type, pattern in self.log_patterns.items():
            match = re.search(pattern, line)
            if match:
                parsed['type'] = log_type
                parsed.update(match.groupdict())
                break
        
        # Extract timestamp if not already found
        if not parsed['timestamp']:
            ts_match = re.search(r'\w+ +\d+ \d+:\d+:\d+', line)
            if ts_match:
                parsed['timestamp'] = ts_match.group()
        
        # Extract log level
        level_match = re.search(r'\b(DEBUG|INFO|WARNING|ERROR|CRITICAL)\b', line)
        if level_match:
            parsed['level'] = level_match.group()
        
        return parsed
    
    def analyze_auth_log(self, log_content):
        """Analyze authentication logs for suspicious activities"""
        threats = {
            'brute_force_attempts': [],
            'unusual_access_times': [],
            'failed_sudo': [],
            'permission_denied': [],
            'root_access_attempts': []
        }
        
        lines = log_content.split('\n')
        failed_attempts = defaultdict(int)
        
        for line in lines:
            # Failed login detection
            if 'Failed password' in line or 'failed' in line.lower():
                match = re.search(r'from ([\d\.]+)', line)
                if match:
                    ip = match.group(1)
                    failed_attempts[ip] += 1
                    threats['brute_force_attempts'].append({
                        'ip': ip,
                        'line': line,
                        'timestamp': datetime.now().isoformat()
                    })
            
            # Invalid user attempts
            if 'Invalid user' in line:
                match = re.search(r'Invalid user (\w+) from ([\d\.]+)', line)
                if match:
                    threats['root_access_attempts'].append({
                        'user': match.group(1),
                        'ip': match.group(2),
                        'line': line
                    })
            
            # Permission denied
            if 'permission denied' in line.lower():
                threats['permission_denied'].append({
                    'line': line,
                    'timestamp': datetime.now().isoformat()
                })
        
        # Identify brute force patterns (>3 failures from same IP in short time)
        for ip, count in failed_attempts.items():
            if count >= 3:
                threats['brute_force_attempts'] = [t for t in threats['brute_force_attempts'] if t.get('ip') == ip]
        
        self.anomalies.extend(threats['brute_force_attempts'])
        return threats
    
    def analyze_kernel_logs(self, log_content):
        """Analyze kernel logs for system issues"""
        issues = {
            'oom_killer': [],
            'segmentation_faults': [],
            'disk_errors': [],
            'network_issues': []
        }
        
        lines = log_content.split('\n')
        
        for line in lines:
            if 'Out of memory' in line or 'Killed process' in line:
                issues['oom_killer'].append(line)
            elif 'Segmentation fault' in line:
                issues['segmentation_faults'].append(line)
            elif 'I/O error' in line or 'disk error' in line.lower():
                issues['disk_errors'].append(line)
            elif 'Network is unreachable' in line or 'Connection timed out' in line:
                issues['network_issues'].append(line)
        
        return issues
    
    def analyze_firewall_logs(self, log_content):
        """Analyze firewall logs for network threats"""
        threats = {
            'suspicious_ports': [],
            'port_scanning': [],
            'ddos_patterns': [],
            'blocked_ips': []
        }
        
        lines = log_content.split('\n')
        port_hits = defaultdict(int)
        src_ips = defaultdict(int)
        
        for line in lines:
            # Extract drop/reject events
            if 'DROP' in line or 'REJECT' in line:
                match = re.search(r'SRC=([\d\.]+).*DST=([\d\.]+).*DPT=(\d+)', line)
                if match:
                    src_ip, dst_ip, port = match.groups()
                    port_hits[port] += 1
                    src_ips[src_ip] += 1
                    threats['blocked_ips'].append({
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'port': port,
                        'line': line
                    })
        
        # Detect port scanning (many ports from single IP)
        for ip, count in src_ips.items():
            if count > 10:
                threats['port_scanning'].append({
                    'source_ip': ip,
                    'attempt_count': count,
                    'threat_level': 'HIGH'
                })
        
        # Detect DDoS patterns (many hits on single port)
        for port, count in port_hits.items():
            if count > 50:
                threats['ddos_patterns'].append({
                    'target_port': port,
                    'hit_count': count,
                    'threat_level': 'CRITICAL'
                })
        
        return threats
    
    def calculate_threat_score(self, log_analysis):
        """Calculate overall threat score 0-100"""
        score = 0
        
        # Brute force detection (up to 30 points)
        brute_force = log_analysis.get('brute_force_attempts', [])
        score += min(len(brute_force) * 3, 30)
        
        # Port scanning (up to 25 points)
        port_scanning = log_analysis.get('port_scanning', [])
        score += min(len(port_scanning) * 5, 25)
        
        # DDoS patterns (up to 25 points)
        ddos = log_analysis.get('ddos_patterns', [])
        score += min(len(ddos) * 10, 25)
        
        # Invalid users (up to 15 points)
        invalid_users = log_analysis.get('root_access_attempts', [])
        score += min(len(invalid_users) * 2, 15)
        
        # System errors (up to 5 points)
        kernel_issues = log_analysis.get('segmentation_faults', [])
        score += min(len(kernel_issues), 5)
        
        return min(score, 100)
    
    def generate_report(self, log_data):
        """Generate comprehensive log analysis report"""
        auth_analysis = self.analyze_auth_log(log_data.get('auth_log', ''))
        kernel_analysis = self.analyze_kernel_logs(log_data.get('kernel_log', ''))
        firewall_analysis = self.analyze_firewall_logs(log_data.get('firewall_log', ''))
        
        combined_analysis = {**auth_analysis, **kernel_analysis, **firewall_analysis}
        threat_score = self.calculate_threat_score(combined_analysis)
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'threat_score': threat_score,
            'threat_level': 'CRITICAL' if threat_score > 70 else 'HIGH' if threat_score > 40 else 'MEDIUM' if threat_score > 20 else 'LOW',
            'analysis': combined_analysis,
            'recommendations': self._generate_recommendations(threat_score, combined_analysis)
        }
        
        return report
    
    def _generate_recommendations(self, threat_score, analysis):
        """Generate security recommendations"""
        recommendations = []
        
        if analysis.get('brute_force_attempts'):
            recommendations.append('Enable IP-based rate limiting and fail2ban')
            recommendations.append('Implement two-factor authentication (2FA)')
            recommendations.append('Change SSH port and disable root login')
        
        if analysis.get('port_scanning'):
            recommendations.append('Block suspicious ports with firewall rules')
            recommendations.append('Enable connection tracking and SYN cookies')
        
        if analysis.get('ddos_patterns'):
            recommendations.append('Deploy DDoS protection (UFW, fail2ban, or CDN)')
            recommendations.append('Implement rate limiting and traffic throttling')
        
        if threat_score > 70:
            recommendations.append('⚠️ CRITICAL: Perform immediate security audit')
            recommendations.append('⚠️ Review and update all access credentials')
            recommendations.append('⚠️ Monitor system for active intrusions')
        
        return recommendations
    
    def save_to_database(self, report):
        """Save analysis results to database"""
        try:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            
            # Create table if not exists
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS log_analysis (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    threat_score INTEGER,
                    threat_level TEXT,
                    analysis_data TEXT,
                    recommendations TEXT
                )
            """)
            
            cursor.execute("""
                INSERT INTO log_analysis (timestamp, threat_score, threat_level, analysis_data, recommendations)
                VALUES (?, ?, ?, ?, ?)
            """, (
                report['timestamp'],
                report['threat_score'],
                report['threat_level'],
                json.dumps(report['analysis']),
                json.dumps(report['recommendations'])
            ))
            
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"Error saving to database: {e}")
            return False


def _read_log_file(path):
    """Safely read a log file if it exists (returns empty string if missing)."""
    try:
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
    except Exception as e:
        print(f"Error reading log file {path}: {e}")
    return ""


def analyze_linux_logs(
    auth_log_path="/var/log/auth.log",
    kernel_log_path="/var/log/kern.log",
    firewall_log_path="/var/log/ufw.log",
):
    """
    High-level helper to analyze real Linux log files.

    - Reads auth, kernel and firewall logs from the given paths
    - Runs LinuxLogAnalyzer
    - Persists the result into the local SQLite database
    - Returns the generated report dictionary
    """
    analyzer = LinuxLogAnalyzer()

    auth_log = _read_log_file(auth_log_path)
    kernel_log = _read_log_file(kernel_log_path)
    firewall_log = _read_log_file(firewall_log_path)

    log_data = {
        "auth_log": auth_log,
        "kernel_log": kernel_log,
        "firewall_log": firewall_log,
    }

    report = analyzer.generate_report(log_data)
    analyzer.save_to_database(report)
    return report

# Example usage
if __name__ == "__main__":
    analyzer = LinuxLogAnalyzer()
    
    # Sample logs for testing
    sample_auth_log = """Feb 17 10:15:23 server sshd[1234]: Failed password for admin from 192.168.1.100 port 54321
Feb 17 10:15:45 server sshd[1235]: Failed password for admin from 192.168.1.100 port 54322
Feb 17 10:16:01 server sshd[1236]: Failed password for admin from 192.168.1.100 port 54323
Feb 17 10:16:18 server sshd[1237]: Invalid user root from 192.168.1.101 port 54324
Feb 17 10:16:35 server sshd[1238]: Accepted password for admin from 192.168.1.200 port 54325"""
    
    report = analyzer.generate_report({'auth_log': sample_auth_log})
    print(json.dumps(report, indent=2))
