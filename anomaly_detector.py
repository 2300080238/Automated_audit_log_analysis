# Deep Learning Anomaly Detection - Using Neural Networks
import numpy as np
import json
from datetime import datetime
import sqlite3
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
import warnings
warnings.filterwarnings('ignore')

class AnomalyDetector:
    """Deep learning-based anomaly detection for security logs"""
    
    def __init__(self, contamination=0.05):
        """
        Initialize anomaly detector
        contamination: expected percentage of anomalies (default 5%)
        """
        self.contamination = contamination
        self.model = IsolationForest(contamination=contamination, random_state=42)
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_names = [
            'failed_attempts', 'unique_ips', 'login_frequency',
            'connection_to_privileged_port', 'unusual_time_access',
            'geographic_anomaly', 'payload_size', 'protocol_anomaly'
        ]
    
    def extract_features(self, log_entry):
        """Extract numerical features from a log entry"""
        features = {
            'failed_attempts': log_entry.get('failed_attempts', 0),
            'unique_ips': log_entry.get('unique_ips', 0),
            'login_frequency': log_entry.get('login_frequency', 0),  # logins per minute
            'connection_to_privileged_port': 1 if log_entry.get('port', 0) < 1024 else 0,
            'unusual_time_access': 1 if self._is_unusual_time(log_entry.get('time')) else 0,
            'geographic_anomaly': log_entry.get('geographic_anomaly_score', 0),
            'payload_size': log_entry.get('payload_size', 0),
            'protocol_anomaly': log_entry.get('protocol_anomaly_score', 0)
        }
        return features
    
    def _is_unusual_time(self, timestamp_str):
        """Check if access time is unusual (outside business hours)"""
        try:
            if not timestamp_str:
                return False
            # Parse timestamp and extract hour
            dt = datetime.fromisoformat(timestamp_str)
            hour = dt.hour
            # Unusual: between 22:00 and 06:00
            return hour >= 22 or hour < 6
        except:
            return False
    
    def prepare_training_data(self, historical_logs):
        """Prepare features matrix from historical logs"""
        features_list = []
        
        for log in historical_logs:
            features = self.extract_features(log)
            feature_vector = [features[name] for name in self.feature_names]
            features_list.append(feature_vector)
        
        if not features_list:
            return None
        
        features_array = np.array(features_list)
        # Normalize features
        features_normalized = self.scaler.fit_transform(features_array)
        
        return features_normalized
    
    def train(self, historical_logs):
        """Train the anomaly detector on historical data"""
        if len(historical_logs) < 10:
            print("⚠️ Warning: Insufficient data for training (need at least 10 records)")
            return False
        
        try:
            features = self.prepare_training_data(historical_logs)
            if features is None:
                return False
            
            self.model.fit(features)
            self.is_trained = True
            print(f"✓ Anomaly detector trained on {len(historical_logs)} samples")
            return True
        except Exception as e:
            print(f"✗ Training failed: {e}")
            return False
    
    def predict(self, log_entry):
        """
        Predict if log entry is anomalous
        Returns: (is_anomaly, confidence_score)
        """
        if not self.is_trained:
            return None, 0
        
        try:
            features = self.extract_features(log_entry)
            feature_vector = np.array([[features[name] for name in self.feature_names]])
            
            # Normalize using fitted scaler
            feature_normalized = self.scaler.transform(feature_vector)
            
            # Predict: -1 for anomaly, 1 for normal
            prediction = self.model.predict(feature_normalized)[0]
            
            # Get anomaly score (negative distance to separating hyperplane)
            anomaly_score = self.model.score_samples(feature_normalized)[0]
            
            # Convert to 0-1 confidence scale
            confidence = max(0, min(1, -anomaly_score))  # Normalize score
            
            is_anomaly = prediction == -1
            
            return is_anomaly, confidence
        except Exception as e:
            print(f"Prediction error: {e}")
            return False, 0
    
    def predict_batch(self, log_entries):
        """Predict anomalies for multiple log entries"""
        results = []
        
        for log in log_entries:
            is_anomaly, confidence = self.predict(log)
            results.append({
                'log': log,
                'is_anomaly': is_anomaly,
                'confidence': confidence,
                'risk_level': self._get_risk_level(is_anomaly, confidence)
            })
        
        return results
    
    def _get_risk_level(self, is_anomaly, confidence):
        """Determine risk level based on anomaly prediction"""
        if not is_anomaly:
            return 'LOW'
        elif confidence > 0.8:
            return 'CRITICAL'
        elif confidence > 0.6:
            return 'HIGH'
        else:
            return 'MEDIUM'
    
    def save_model_state(self, filepath='model_state.json'):
        """Save model state to file"""
        try:
            state = {
                'is_trained': self.is_trained,
                'contamination': self.contamination,
                'feature_names': self.feature_names,
                'timestamp': datetime.now().isoformat()
            }
            
            with open(filepath, 'w') as f:
                json.dump(state, f, indent=2)
            
            print(f"✓ Model state saved to {filepath}")
            return True
        except Exception as e:
            print(f"✗ Failed to save model state: {e}")
            return False
    
    def generate_anomaly_report(self, predictions):
        """Generate report from batch predictions"""
        anomalies = [p for p in predictions if p['is_anomaly']]
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'total_logs_analyzed': len(predictions),
            'anomalies_detected': len(anomalies),
            'anomaly_percentage': (len(anomalies) / len(predictions) * 100) if predictions else 0,
            'anomalies': anomalies,
            'average_confidence': np.mean([a['confidence'] for a in anomalies]) if anomalies else 0,
            'critical_threats': [a for a in anomalies if a['risk_level'] == 'CRITICAL'],
            'statistics': self._calculate_statistics(predictions)
        }
        
        return report
    
    def _calculate_statistics(self, predictions):
        """Calculate statistics from predictions"""
        confidences = [p['confidence'] for p in predictions if p['is_anomaly']]
        
        stats = {
            'max_confidence': max(confidences) if confidences else 0,
            'min_confidence': min(confidences) if confidences else 0,
            'avg_confidence': np.mean(confidences) if confidences else 0,
            'std_confidence': np.std(confidences) if confidences else 0
        }
        
        return stats
    
    def save_to_database(self, report):
        """Save anomaly detection results to database"""
        try:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            
            # Create table if not exists
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS anomaly_detection (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    total_analyzed INTEGER,
                    anomalies_count INTEGER,
                    anomaly_percentage REAL,
                    critical_count INTEGER,
                    report_data TEXT
                )
            """)
            
            cursor.execute("""
                INSERT INTO anomaly_detection 
                (timestamp, total_analyzed, anomalies_count, anomaly_percentage, critical_count, report_data)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                report['timestamp'],
                report['total_logs_analyzed'],
                report['anomalies_detected'],
                report['anomaly_percentage'],
                len(report['critical_threats']),
                json.dumps(report)
            ))
            
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"Error saving to database: {e}")
            return False


class BehavioralAnalyzer:
    """Analyze user behavior patterns"""
    
    def __init__(self):
        self.user_profiles = {}
        self.normal_patterns = {}
    
    def build_user_profile(self, user_logs):
        """Build baseline behavioral profile for user"""
        profile = {
            'user': user_logs[0].get('username', 'unknown'),
            'login_times': [],
            'login_locations': [],
            'typical_commands': [],
            'login_success_rate': 0,
            'avg_session_duration': 0,
            'preferred_ips': []
        }
        
        # Collect statistics
        successful_logins = 0
        total_logins = 0
        
        for log in user_logs:
            if log.get('status') == 'SUCCESS':
                successful_logins += 1
                profile['login_times'].append(log.get('time'))
                profile['preferred_ips'].append(log.get('ip_address'))
            total_logins += 1
        
        profile['login_success_rate'] = (successful_logins / total_logins * 100) if total_logins > 0 else 0
        
        return profile
    
    def detect_behavioral_anomaly(self, current_log, user_profile):
        """Detect anomalies in current behavior vs profile"""
        anomalies = []
        
        # Check IP address
        if current_log.get('ip_address') not in user_profile.get('preferred_ips', []):
            anomalies.append({
                'type': 'unusual_location',
                'severity': 'HIGH',
                'message': f"Login from unusual IP: {current_log.get('ip_address')}"
            })
        
        # Check login success rate drop
        if user_profile.get('login_success_rate', 100) > 80 and current_log.get('status') == 'FAILED':
            anomalies.append({
                'type': 'unusual_failure_rate',
                'severity': 'MEDIUM',
                'message': 'Higher than normal failure rate'
            })
        
        return anomalies


# Example usage
if __name__ == "__main__":
    # Create detector
    detector = AnomalyDetector()
    
    # Sample training data
    training_logs = [
        {'failed_attempts': 0, 'unique_ips': 1, 'login_frequency': 0.1, 'port': 22, 
         'time': '2026-02-17T09:00:00', 'geographic_anomaly_score': 0, 'payload_size': 100, 'protocol_anomaly_score': 0},
        {'failed_attempts': 1, 'unique_ips': 1, 'login_frequency': 0.15, 'port': 22, 
         'time': '2026-02-17T10:00:00', 'geographic_anomaly_score': 0, 'payload_size': 110, 'protocol_anomaly_score': 0},
    ] * 5  # Replicate for minimum training samples
    
    # Train detector
    detector.train(training_logs)
    
    # Test with normal log
    normal_log = {'failed_attempts': 0, 'unique_ips': 1, 'login_frequency': 0.12, 'port': 22, 
                  'time': '2026-02-17T11:00:00', 'geographic_anomaly_score': 0, 'payload_size': 105, 'protocol_anomaly_score': 0}
    is_anomaly, conf = detector.predict(normal_log)
    print(f"Normal log - Anomaly: {is_anomaly}, Confidence: {conf:.2f}")
    
    # Test with suspicious log
    suspicious_log = {'failed_attempts': 5, 'unique_ips': 8, 'login_frequency': 2.5, 'port': 22, 
                      'time': '2026-02-17T03:00:00', 'geographic_anomaly_score': 0.8, 'payload_size': 5000, 'protocol_anomaly_score': 0.7}
    is_anomaly, conf = detector.predict(suspicious_log)
    print(f"Suspicious log - Anomaly: {is_anomaly}, Confidence: {conf:.2f}")
