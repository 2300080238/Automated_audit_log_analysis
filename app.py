# Audit Log Project - Flask Application
from flask import Flask, render_template, request, redirect, session, url_for, flash, Response, jsonify
import sqlite3
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests
import os
import csv
import io

from werkzeug.security import generate_password_hash, check_password_hash

from linux_log_analyzer import analyze_linux_logs
from grafana_integration import GrafanaMetricsExporter
from anomaly_detector import AnomalyDetector
from email_alerts import EmailAlertSystem
import secrets
from urllib.parse import urljoin

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(minutes=20)

@app.before_request
def _ensure_db_initialized():
    try:
        init_db()
    except Exception as _e:
        pass

# Helper to convert 2-letter country code to flag emoji
def country_flag(code):
    try:
        if not code:
            return ''
        c = code.upper()
        if len(c) != 2:
            return ''
        return chr(ord(c[0]) - ord('A') + 0x1F1E6) + chr(ord(c[1]) - ord('A') + 0x1F1E6)
    except Exception:
        return ''

# Make helper available in templates
app.jinja_env.globals['country_flag'] = country_flag

# Admin Credentials (configurable via environment)
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "khaseem_khan")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Klu@1234")

# Email Configuration (configurable via environment)
EMAIL_ADDRESS = os.environ.get("EMAIL_ADDRESS", "patankhaseem309@gmail.com")
# Some providers show app passwords with spaces for readability; strip them
_default_email_pw = "vjgv vvkq yqip vfvr".replace(" ", "")
EMAIL_PASSWORD = os.environ.get("EMAIL_PASSWORD", _default_email_pw)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", EMAIL_ADDRESS)
ADMIN_PHONE = os.environ.get("ADMIN_PHONE", "+18341485673")
PHONE_EMAIL = os.environ.get("PHONE_EMAIL", "8341485673@txt.att.com")

# Optional Grafana configuration (for dashboard export)
GRAFANA_URL = os.environ.get("GRAFANA_URL", "http://localhost:3000")
GRAFANA_API_KEY = os.environ.get("GRAFANA_API_KEY", "")

# Optional VPN/Proxy detection (vpnapi.io - 1000 free requests/day with key)
VPNAPI_KEY = os.environ.get("VPNAPI_KEY", "")
ALLOWED_COUNTRY_CODE = (os.environ.get("ALLOWED_COUNTRY_CODE") or "").upper()

# Initialize advanced subsystems
grafana_exporter = GrafanaMetricsExporter(grafana_url=GRAFANA_URL, api_key=GRAFANA_API_KEY)
anomaly_detector = AnomalyDetector()
email_system = EmailAlertSystem(sender_email=EMAIL_ADDRESS, sender_password=EMAIL_PASSWORD)

def _public_base_url():
    base = os.environ.get("PUBLIC_BASE_URL") or os.environ.get("RENDER_EXTERNAL_URL")
    if base:
        if not base.endswith("/"):
            base = base + "/"
        return base
    proto = request.headers.get("X-Forwarded-Proto")
    host = request.headers.get("X-Forwarded-Host")
    if proto and host:
        return f"{proto}://{host}/"
    return request.url_root

def external_url_for(endpoint, **values):
    base = _public_base_url()
    path = url_for(endpoint, _external=False, **values)
    return urljoin(base, path.lstrip("/"))

def get_client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        ip = fwd.split(",")[0].strip()
    else:
        ip = request.headers.get("X-Real-IP") or request.headers.get("CF-Connecting-IP") or request.remote_addr
    if ip and ":" in ip and "." in ip:
        ip = ip.split(":")[0]
    if ip == "::1":
        ip = "127.0.0.1"
    return ip or ""

RESET_TOKEN_EXPIRY_MINUTES = 30
WORKING_HOURS_START = int(os.environ.get("WORKING_HOURS_START", 8))   # 24h clock
WORKING_HOURS_END = int(os.environ.get("WORKING_HOURS_END", 18))     # exclusive
WORKING_DAYS = set(int(x) for x in os.environ.get("WORKING_DAYS", "0,1,2,3,4").split(","))  # Mon=0..Sun=6
OFFHOURS_APPROVAL_ENABLED = os.environ.get("OFFHOURS_APPROVAL_ENABLED", "false").lower() == "true"

# Database setup
def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip_address TEXT,
            status TEXT,
            time TEXT,
            risk_level TEXT,
            country TEXT,
            region TEXT,
            country_code TEXT,
            latitude REAL,
            longitude REAL,
            connection_type TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            blocked_until TEXT,
            scope TEXT
        )
    """)

    conn.commit()
    conn.close()

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(audit_logs)")
    cols = [row[1] for row in cursor.fetchall()]
    if 'country' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN country TEXT")
    if 'region' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN region TEXT")
    if 'country_code' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN country_code TEXT")
    if 'latitude' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN latitude REAL")
    if 'longitude' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN longitude REAL")
    if 'connection_type' not in cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN connection_type TEXT")
    cursor.execute("PRAGMA table_info(blocked_ips)")
    bcols = [row[1] for row in cursor.fetchall()]
    if 'scope' not in bcols:
        try:
            cursor.execute("ALTER TABLE blocked_ips ADD COLUMN scope TEXT")
        except Exception:
            pass
    conn.commit()
    conn.close()

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            password_hash TEXT NOT NULL,
            created_at TEXT,
            reset_token TEXT,
            reset_token_expires TEXT
        )
    """)

    cursor.execute("PRAGMA table_info(users)")
    user_cols = [row[1] for row in cursor.fetchall()]
    if "email" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN email TEXT")
    if "reset_token" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN reset_token TEXT")
    if "reset_token_expires" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN reset_token_expires TEXT")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            page_url TEXT,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS password_reset_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            user_email TEXT,
            token TEXT UNIQUE NOT NULL,
            admin_token TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT,
            expires_at TEXT,
            approved_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE,
            full_name TEXT,
            department TEXT,
            year INTEGER,
            section TEXT,
            created_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Attendance records (P = Present, A = Absent)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS attendance_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            date TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Marks by subject and semester
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS marks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            semester INTEGER NOT NULL,
            subject TEXT NOT NULL,
            marks INTEGER NOT NULL,
            max_marks INTEGER NOT NULL,
            created_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Results release status per semester
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            semester INTEGER NOT NULL,
            status TEXT NOT NULL,
            published_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Admin credentials table for password reset and overrides
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_credentials (
            username TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            password_hash TEXT,
            reset_token TEXT,
            reset_token_expires TEXT
        )
        """
    )

    # Ensure a row exists for the configured admin
    cursor.execute("SELECT username FROM admin_credentials WHERE username = ?", (ADMIN_USERNAME,))
    if cursor.fetchone() is None:
        cursor.execute(
            "INSERT INTO admin_credentials (username, email, password_hash) VALUES (?, ?, ?)",
            (ADMIN_USERNAME, ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD, method="pbkdf2:sha256")),
        )

    # Off-hours login approvals
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS login_approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            email TEXT,
            token TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL, -- PENDING | APPROVED | DENIED | EXPIRED
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT,
            expires_at TEXT,
            approved_at TEXT,
            reason TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Course catalog
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            credits INTEGER NOT NULL
        )
        """
    )

    # Course registrations
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS course_registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            semester INTEGER NOT NULL,
            registered_at TEXT,
            UNIQUE(user_id, course_id, semester),
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (course_id) REFERENCES courses(id)
        )
        """
    )

    # Fee payments
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS fee_payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            semester INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            status TEXT NOT NULL,
            paid_at TEXT,
            UNIQUE(user_id, semester),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.commit()

    # Seed users bharath and chandru if not present
    for username, password in [("bharath", "Bharath@123"), ("chandru", "Chandru@1234")]:
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cursor.fetchone() is None:
            cursor.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, generate_password_hash(password, method="pbkdf2:sha256"), datetime.now().isoformat()),
            )
    conn.commit()

    # Seed basic student info for all users (if missing)
    cursor.execute(
        """
        INSERT OR IGNORE INTO students (user_id, full_name, department, year, section, created_at)
        SELECT id, 
               CASE username 
                    WHEN 'bharath' THEN 'Bharath Kumar' 
                    WHEN 'chandru' THEN 'Chandru S' 
                    ELSE username END as full_name,
               'CSE' as department,
               3 as year,
               'A' as section,
               ? as created_at
        FROM users
        """,
        (datetime.now().isoformat(),)
    )
    conn.commit()

    # Seed some sample courses
    for code, name, credits in [
        ("CS301", "Operating Systems", 4),
        ("CS302", "Database Management Systems", 4),
        ("CS303", "Computer Networks", 3),
        ("MA201", "Discrete Mathematics", 3),
    ]:
        try:
            cursor.execute(
                "INSERT INTO courses (code, name, credits) VALUES (?, ?, ?)",
                (code, name, credits),
            )
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()


@app.route("/portal")
def portal():
    return render_template("index.html")


@app.before_request
def refresh_session_timeout():
    """
    Enforce an absolute inactivity timeout so that admin/users are logged out
    if they leave the site open in a tab or lose connectivity for a while.
    """
    session.permanent = True
    now = datetime.utcnow()
    last_active = session.get("last_active")
    if last_active:
        try:
            last_dt = datetime.fromisoformat(last_active)
            if now - last_dt > timedelta(minutes=20):
                session.clear()
                flash("Your session has expired. Please log in again.")
                return redirect(url_for("login"))
        except Exception:
            session.clear()
            return redirect(url_for("login"))
    session["last_active"] = now.isoformat()

# Function to send email alert
def send_email_alert(subject, message):
    try:
        if EMAIL_PASSWORD == "your_16_char_app_password":
            print("⚠️  WARNING: Gmail App Password not configured. Skipping email alert.")
            return False
        
        msg = MIMEMultipart()
        msg['From'] = EMAIL_ADDRESS
        msg['To'] = ADMIN_EMAIL
        msg['Subject'] = subject

        msg.attach(MIMEText(message, 'plain'))

        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()
        print(f"✓ Email alert sent: {subject}")
        return True
    except Exception as e:
        print(f"✗ Email alert failed: {str(e)}")
        return False

# Function to send SMS alert (via email gateway)
def send_sms_alert(message):
    try:
        if not PHONE_EMAIL or EMAIL_PASSWORD == "your_16_char_app_password":
            print("⚠️  WARNING: SMS gateway not configured or password missing. Skipping SMS alert.")
            return False
        
        msg = MIMEText(message, 'plain')
        msg['From'] = EMAIL_ADDRESS
        msg['To'] = PHONE_EMAIL
        msg['Subject'] = "Security Alert"

        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()
        print(f"✓ SMS alert sent to {ADMIN_PHONE}")
        return True
    except Exception as e:
        print(f"✗ SMS alert failed: {str(e)}")
        return False


# Get geolocation for an IP address
def get_geo_info(ip):
    try:
        # Local addresses won't have geo info
        if ip.startswith('127.') or ip.startswith('192.') or ip == '::1':
            return {'country': 'Local', 'region': 'Local', 'country_code': None, 'latitude': None, 'longitude': None}

        resp = requests.get(f"https://ipapi.co/{ip}/json/", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            country = data.get('country_name') or data.get('country') or 'Unknown'
            region = data.get('region') or data.get('subdivision') or 'Unknown'
            country_code = data.get('country_code') or data.get('country') or None
            latitude = data.get('latitude') or data.get('lat') or None
            longitude = data.get('longitude') or data.get('lon') or None
            return {
                'country': country,
                'region': region,
                'country_code': country_code,
                'latitude': latitude,
                'longitude': longitude,
            }
    except Exception:
        pass
    return {'country': 'Unknown', 'region': 'Unknown', 'country_code': None, 'latitude': None, 'longitude': None}


def get_connection_type(ip):
    """
    Detect if the IP is VPN, proxy, Tor, or relay using vpnapi.io.
    Returns: 'vpn' | 'proxy' | 'tor' | 'relay' | None (residential/normal).
    """
    try:
        if not ip or ip.startswith('127.') or ip.startswith('192.168.') or ip == '::1':
            return None
        url = f"https://vpnapi.io/api/{ip}"
        if VPNAPI_KEY:
            url += f"?key={VPNAPI_KEY}"
        resp = requests.get(url, timeout=5)
        if resp.status_code != 200:
            return None
        data = resp.json()
        security = data.get("security") or {}
        if security.get("vpn"):
            return "vpn"
        if security.get("proxy"):
            return "proxy"
        if security.get("tor"):
            return "tor"
        if security.get("relay"):
            return "relay"
        return None
    except Exception:
        return None

# Function to send alert for suspicious activity
def send_suspicious_alert(ip_address, username, failed_count):
    """
    Send alerts for suspicious login activity using both the basic email helper
    and the advanced EmailAlertSystem HTML templates.
    """
    # Plain-text email + SMS (backwards compatible)
    alert_subject = "⚠️ SECURITY ALERT: Suspicious Login Activity Detected"
    alert_message = f"""
    SUSPICIOUS ACTIVITY ALERT
    
    Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    IP Address: {ip_address}
    Username: {username}
    Failed Attempts (2 min): {failed_count}
    
    Action Taken: IP has been BLOCKED for 2 minutes
    
    Please review the audit logs immediately.
    """
    send_email_alert(alert_subject, alert_message)
    send_sms_alert(f"SECURITY ALERT: {failed_count} failed login attempts from {ip_address}. IP BLOCKED.")

    # Rich HTML security alert via EmailAlertSystem
    try:
        security_alert = {
            "alert_type": "Suspicious Login Activity",
            "severity": "CRITICAL" if failed_count >= 5 else "HIGH",
            "timestamp": datetime.now().isoformat(),
            "source_ip": ip_address,
            "description": f"{failed_count} failed login attempts detected for user '{username}'",
            "impact": "IP temporarily blocked by audit_log_project",
            "recommended_actions": [
                "Verify the legitimacy of the login attempts",
                "Consider blocking the IP at firewall level",
                "Review related audit log entries in the dashboard",
            ],
        }
        email_system.send_security_alert(ADMIN_EMAIL, security_alert)
    except Exception as e:
        print(f"Error sending HTML security alert: {e}")


def log_user_activity(user_id, username, action, page_url=None, details=None, req=None):
    """Record a user action for admin to see (bharath, chandru, etc.)."""
    req = req or request
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO user_activity_log (user_id, username, action, page_url, details, ip_address, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            username,
            action,
            page_url or req.url if req else None,
            details,
            req.remote_addr if req else None,
            (req.user_agent.string[:500] if req and req.user_agent else None),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    conn.close()


def check_and_alert_suspicious_login(user_id, username, user_email, ip, country, country_code, connection_type):
    """Check for odd-hour or location-change logins and email the user if suspicious.
    Also record a 'suspicious_login' in user activity for admin visibility.
    """
    try:
        reasons = []
        now = datetime.now()
        # Consider odd hours as midnight window
        if now.hour in (0, 1, 2, 3, 4, 5):
            reasons.append("Login at unusual time")

        # Last successful login meta for this user
        conn = sqlite3.connect("database.db")
        cur = conn.cursor()
        cur.execute(
            """
            SELECT ip_address, country_code, country, time
            FROM audit_logs
            WHERE username = ? AND status = 'SUCCESS'
            ORDER BY id DESC
            LIMIT 1
            """,
            (username,)
        )
        last = cur.fetchone()
        conn.close()

        last_ip = last_cc = last_country = last_time = None
        if last:
            last_ip, last_cc, last_country, last_time = last
            if last_ip and ip and last_ip != ip:
                reasons.append(f"Different IP: {last_ip} → {ip}")
            if last_cc and country_code and last_cc != country_code:
                reasons.append(f"Different country: {last_cc} → {country_code}")

        if connection_type in ("vpn", "proxy", "tor", "relay"):
            reasons.append(f"Suspicious connection: {connection_type}")

        if not reasons:
            return

        # Compose email to the user
        subject = "Security Notice: Unusual Login Activity Detected"
        html = f"""
        <h2>Unusual Login Activity</h2>
        <p>Hello {username},</p>
        <p>We noticed a login that looks unusual for your account:</p>
        <ul>
            <li><strong>Time:</strong> {now.strftime('%Y-%m-%d %H:%M:%S')}</li>
            <li><strong>IP:</strong> {ip}</li>
            <li><strong>Location:</strong> {country or 'Unknown'} ({country_code or '-'})</li>
            <li><strong>Connection:</strong> {connection_type or 'normal'}</li>
        </ul>
        <p>Reasons flagged:</p>
        <ul>
            {''.join(f'<li>{r}</li>' for r in reasons)}
        </ul>
        <p>If this was you, you can ignore this message. If not, please reset your password and contact support.</p>
        <hr />
        <p style="color:#666; font-size:12px;">Previous login: {last_time or 'N/A'} from {last_ip or 'N/A'} ({last_cc or '-'})</p>
        """
        try:
            if user_email:
                email_system.send_email(user_email, subject, html)
        except Exception as exc:
            print(f"Error sending suspicious login email to {user_email}: {exc}")

        # Log to admin-visible activity feed
        detail = "; ".join(reasons)
        log_user_activity(user_id, username, "suspicious_login", None, detail)
    except Exception as e:
        print(f"Suspicious login check failed: {e}")


# Function to check if IP is blocked
def is_ip_blocked_admin(ip):
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("SELECT blocked_until FROM blocked_ips WHERE ip_address = ? AND scope = 'admin'", (ip,))
    result = cursor.fetchone()

    conn.close()

    if result:
        blocked_until = datetime.strptime(result[0], "%Y-%m-%d %H:%M:%S")
        if datetime.now() < blocked_until:
            return True
    return False

# Function to log attempts
def log_attempt(username, ip, status, risk, country=None, region=None, country_code=None, latitude=None, longitude=None, connection_type=None):
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO audit_logs (username, ip_address, status, time, risk_level, country, region, country_code, latitude, longitude, connection_type)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        username,
        ip,
        status,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        risk,
        country,
        region,
        country_code,
        latitude,
        longitude,
        connection_type,
    ))

    conn.commit()
    conn.close()

# Function to detect suspicious attempts
def admin_suspicious_check(ip):
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    time_limit = (datetime.now() - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        SELECT COUNT(*) FROM audit_logs
        WHERE ip_address = ? AND status = 'FAILED' AND time >= ?
    """, (ip, time_limit))

    failed_count = cursor.fetchone()[0]
    conn.close()

    return failed_count >= 3

@app.route("/", methods=["GET", "POST"])
def login():
    ip = get_client_ip()
    geo = get_geo_info(ip)
    country = geo.get('country')
    region = geo.get('region')
    country_code = geo.get('country_code')
    latitude = geo.get('latitude')
    longitude = geo.get('longitude')
    connection_type = get_connection_type(ip)

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")

        if role == "admin" and is_ip_blocked_admin(ip):
            return "🚫 Admin login temporarily locked for 2 minutes due to repeated failures."

        if role == "admin":
            conn = sqlite3.connect("database.db")
            cur = conn.cursor()
            cur.execute("SELECT password_hash FROM admin_credentials WHERE username = ?", (username,))
            row = cur.fetchone()
            conn.close()
            if row and check_password_hash(row[0], password):
                log_attempt(username, ip, "SUCCESS", "LOW", country, region, country_code, latitude, longitude, connection_type)
                session["admin"] = True
                try:
                    display = username.split("_")[0].strip().capitalize() if username else "Admin"
                except Exception:
                    display = "Admin"
                session["admin_name"] = display
                flash("Successfully logged in as admin.", "success")
                return redirect(url_for("dashboard"))
            if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
                log_attempt(username, ip, "SUCCESS", "LOW", country, region, country_code, latitude, longitude, connection_type)
                session["admin"] = True
                try:
                    display = username.split("_")[0].strip().capitalize() if username else "Admin"
                except Exception:
                    display = "Admin"
                session["admin_name"] = display
                flash("Successfully logged in as admin.", "success")
                return redirect(url_for("dashboard"))
            log_attempt(username, ip, "FAILED", "MEDIUM", country, region, country_code, latitude, longitude, connection_type)
            if admin_suspicious_check(ip):
                conn = sqlite3.connect("database.db")
                cursor = conn.cursor()
                blocked_until = (datetime.now() + timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("INSERT INTO blocked_ips (ip_address, blocked_until, scope) VALUES (?, ?, 'admin')", (ip, blocked_until))
                conn.commit()
                conn.close()
                log_attempt(username, ip, "FAILED", "HIGH", country, region, country_code, latitude, longitude, connection_type)
                time_limit = (datetime.now() - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
                conn = sqlite3.connect("database.db")
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT COUNT(*) FROM audit_logs
                    WHERE ip_address = ? AND status = 'FAILED' AND time >= ?
                """, (ip, time_limit))
                failed_count = cursor.fetchone()[0]
                conn.close()
                send_suspicious_alert(ip, username or "admin", failed_count)
                return f"⚠️ Admin login locked. IP {ip} blocked for 2 minutes."
            flash("Invalid admin credentials.", "error")
            return redirect(url_for("login"))
        else:
            conn = sqlite3.connect("database.db")
            cursor = conn.cursor()
            cursor.execute("SELECT id, password_hash, email FROM users WHERE username = ?", (username,))
            row = cursor.fetchone()
            conn.close()
            if row and check_password_hash(row[1], password):
                user_id = row[0]
                user_email = row[2]
                now = datetime.now()
                weekday = now.weekday()
                hour = now.hour
                off_hours = (weekday not in WORKING_DAYS) or not (WORKING_HOURS_START <= hour < WORKING_HOURS_END)

                if off_hours and OFFHOURS_APPROVAL_ENABLED:
                    # Create approval token and send email
                    token = secrets.token_urlsafe(32)
                    expires_at = (now + timedelta(minutes=15)).isoformat()

                    conn = sqlite3.connect("database.db")
                    cur = conn.cursor()
                    cur.execute(
                        "INSERT INTO login_approvals (user_id, username, email, token, status, ip_address, user_agent, created_at, expires_at, reason) VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?)",
                        (
                            user_id,
                            username,
                            user_email,
                            token,
                            ip,
                            request.headers.get("User-Agent", ""),
                            now.isoformat(),
                            expires_at,
                            f"Off-hours login at {now.strftime('%Y-%m-%d %H:%M')}"
                        ),
                    )
                    conn.commit()
                    conn.close()

                    approve_url = external_url_for("login_approve", token=token, action="approve")
                    deny_url = external_url_for("login_approve", token=token, action="deny")

                    subject = "Login Approval Needed (Off-Hours)"
                    html = f"""
                        <p>Hello {username},</p>
                        <p>We noticed a login attempt outside working hours from IP <b>{ip}</b>.</p>
                        <p>If this was you, please approve within 15 minutes:</p>
                        <p><a href='{approve_url}'>Approve Login</a></p>
                        <p>If this wasn't you, you can deny it here:</p>
                        <p><a href='{deny_url}'>Deny Login</a></p>
                        <hr/>
                        <p>Working hours: {WORKING_HOURS_START}:00 - {WORKING_HOURS_END}:00</p>
                    """

                    try:
                        email_system.send_email(user_email, subject, html)
                        fallback_link = None
                    except Exception:
                        # Fallback: show link on the page for testing
                        fallback_link = approve_url

                    return render_template("login_approval_sent.html", email=user_email, fallback_link=fallback_link)

                # In-hours: proceed normally
                session["user_id"] = user_id
                session["user"] = username
                session["login_ip"] = ip
                session["login_country"] = country
                session["login_country_code"] = country_code
                log_attempt(username, ip, "SUCCESS", "LOW", country, region, country_code, latitude, longitude, connection_type)
                log_user_activity(user_id, username, "login", request.url, "User logged in", request)
                # After successful login, check for suspicious patterns and alert user via email
                check_and_alert_suspicious_login(
                    user_id=user_id,
                    username=username,
                    user_email=user_email,
                    ip=ip,
                    country=country,
                    country_code=country_code,
                    connection_type=connection_type,
                )
                if ALLOWED_COUNTRY_CODE and country_code and country_code.upper() != ALLOWED_COUNTRY_CODE:
                    try:
                        flash(f"Login detected from {country or 'Unknown'} ({country_code}).", "info")
                        log_user_activity(user_id, username, "login_country_notice", request.url, f"Login from {country_code}", request)
                    except Exception:
                        pass
                flash("Successfully logged in.", "success")
                return redirect(url_for("user_dashboard"))

            log_attempt(username, ip, "FAILED", "MEDIUM", country, region, country_code, latitude, longitude, connection_type)
            flash("Invalid username or password!", "error")
            return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/login-approve/<token>")
def login_approve(token):
    action = request.args.get("action", "approve").lower()
    now = datetime.now()
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM login_approvals WHERE token = ?", (token,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return "Invalid or expired approval link."

    status = row["status"]
    expires_at = row["expires_at"]
    expired = False
    try:
        expired = now > datetime.fromisoformat(expires_at)
    except Exception:
        pass

    if status != "PENDING" or expired:
        conn.close()
        return "This approval link is no longer valid."

    if action == "deny":
        cur.execute("UPDATE login_approvals SET status='DENIED', approved_at=? WHERE id=?", (now.isoformat(), row["id"]))
        conn.commit()
        conn.close()
        return "Login request denied. If this wasn’t you, consider changing your password."

    # Approve and log the user in
    cur.execute("UPDATE login_approvals SET status='APPROVED', approved_at=? WHERE id=?", (now.isoformat(), row["id"]))
    conn.commit()
    user_id = row["user_id"]
    username = row["username"]
    user_email = row["email"]
    conn.close()

    session["user_id"] = user_id
    session["user"] = username
    log_user_activity(user_id, username, "login", request.url, "Off-hours login approved via email", request)
    check_and_alert_suspicious_login(
        user_id=user_id,
        username=username,
        user_email=user_email,
        ip=request.remote_addr,
        country=None,
        country_code=None,
        connection_type=None,
    )
    return redirect(url_for("user_dashboard"))

@app.route("/dashboard")
def dashboard():
    if "admin" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    current_ip = get_client_ip()
    geo = get_geo_info(current_ip) if current_ip else {'country': None, 'country_code': None}
    current_country = geo.get('country')
    current_country_code = geo.get('country_code')
    current_connection = get_connection_type(current_ip) if current_ip else None

    # Read optional filter parameters from query string
    username = request.args.get("username", "").strip()
    ip_address = request.args.get("ip", "").strip()
    status = request.args.get("status", "").strip().upper()
    risk_level = request.args.get("risk", "").strip().upper()
    connection_type_filter = request.args.get("connection_type", "").strip().lower()

    base_query = """
        SELECT id, username, ip_address, status, time, risk_level, country, region, country_code, latitude, longitude, connection_type
        FROM audit_logs
        WHERE 1=1
    """
    params = []

    if username:
        base_query += " AND username LIKE ?"
        params.append(f"%{username}%")
    if ip_address:
        base_query += " AND ip_address LIKE ?"
        params.append(f"%{ip_address}%")
    if status in ("SUCCESS", "FAILED"):
        base_query += " AND status = ?"
        params.append(status)
    if risk_level in ("HIGH", "MEDIUM", "LOW"):
        base_query += " AND risk_level = ?"
        params.append(risk_level)
    if connection_type_filter in ("vpn", "proxy", "tor", "relay"):
        base_query += " AND connection_type = ?"
        params.append(connection_type_filter)

    base_query += " ORDER BY id DESC"

    cursor.execute(base_query, params)
    logs = cursor.fetchall()

    conn.close()

    admin_name = session.get("admin_name", "Admin")

    return render_template(
        "dashboard.html",
        logs=logs,
        admin_name=admin_name,
        current_ip=current_ip,
        current_country=current_country,
        current_country_code=current_country_code,
        current_connection=current_connection,
    )


def require_user(f):
    """Require logged-in user (bharath/chandru); redirect to login if not."""
    from functools import wraps
    @wraps(f)
    def wrapped(*args, **kwargs):
        if "user" not in session or "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapped


@app.route("/register", methods=["GET", "POST"])
def register():
    """Student registration with email, password, and confirmation."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))
        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (username, email, generate_password_hash(password, method="pbkdf2:sha256"), datetime.now().isoformat()),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            flash("Username already taken. Please choose another.")
            conn.close()
            return redirect(url_for("register"))
        conn.close()
        flash("Successfully registered. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if not email:
            flash("Please enter your registered email.", "error")
            return redirect(url_for("forgot_password"))

        conn = sqlite3.connect("database.db")
        cursor = conn.cursor()

        cursor.execute("SELECT id, username, email FROM users WHERE email = ?", (email,))
        row = cursor.fetchone()
        is_admin_reset = False

        if row:
            user_id, username, user_email = row
            admin_token = secrets.token_urlsafe(32)
            user_token = secrets.token_urlsafe(32)
            expires_at = (datetime.utcnow() + timedelta(minutes=RESET_TOKEN_EXPIRY_MINUTES)).isoformat()
            cursor.execute(
                """
                INSERT INTO password_reset_requests (user_id, username, user_email, token, admin_token, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (user_id, username, user_email, user_token, admin_token, datetime.utcnow().isoformat(), expires_at),
            )
            conn.commit()
            reset_email = ADMIN_EMAIL
            approve_url = external_url_for("admin_reset_approve", admin_token=admin_token, action="approve")
            deny_url = external_url_for("admin_reset_approve", admin_token=admin_token, action="deny")
            html_body = f"""
            <h2>Password Reset Approval</h2>
            <p>User <strong>{username}</strong> requested a password reset.</p>
            <p><a href="{approve_url}">Approve Reset</a></p>
            <p><a href="{deny_url}">Deny Request</a></p>
            """
            sent_ok = False
            try:
                sent_ok = email_system.send_email(reset_email, "Approval Needed: User Password Reset", html_body)
            except Exception as exc:
                print(f"Error sending approval email: {exc}")
                sent_ok = False
            conn.close()
            if not sent_ok:
                flash("Admin approval email could not be sent. Please try again later.", "error")
                return redirect(url_for("forgot_password"))
            flash("Request sent for admin approval. You will receive a reset link if approved.", "info")
            return redirect(url_for("forgot_password"))
        else:
            cursor.execute("SELECT username, email FROM admin_credentials WHERE email = ?", (email,))
            arow = cursor.fetchone()
            if not arow:
                conn.close()
                flash("If this email exists, a reset link has been sent.", "info")
                return redirect(url_for("forgot_password"))
            username, reset_email = arow
            is_admin_reset = True
            token = secrets.token_urlsafe(32)
            expires_at = (datetime.utcnow() + timedelta(minutes=RESET_TOKEN_EXPIRY_MINUTES)).isoformat()
            cursor.execute(
                "UPDATE admin_credentials SET reset_token = ?, reset_token_expires = ? WHERE username = ?",
                (token, expires_at, username),
            )

        conn.commit()
        conn.close()

        if is_admin_reset:
            reset_link = url_for("reset_password", token=token, _external=True)
            html_body = f"""
            <h2>Password Reset Requested</h2>
            <p>Hello {username},</p>
            <p><a href="{reset_link}">Click here to reset your password</a> (valid for {RESET_TOKEN_EXPIRY_MINUTES} minutes).</p>
            """
            sent_ok = False
            try:
                sent_ok = email_system.send_email(reset_email, "Password Reset - College Portal", html_body)
            except Exception as exc:
                print(f"Error sending reset email: {exc}")
                sent_ok = False
            if not sent_ok:
                flash("Email delivery failed or delayed. Try again later.", "error")
                return redirect(url_for("forgot_password"))
            flash("If this email exists, a reset link has been sent.", "info")
            return redirect(url_for("login"))

    return render_template("forgot_password.html")

@app.route("/admin/reset-approve/<admin_token>")
def admin_reset_approve(admin_token):
    action = request.args.get("action", "approve").lower()
    now = datetime.utcnow()
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM password_reset_requests WHERE admin_token = ?", (admin_token,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return "Invalid or expired approval link."
    status = row["status"]
    expires_at = row["expires_at"]
    expired = False
    try:
        expired = now > datetime.fromisoformat(expires_at)
    except Exception:
        pass
    if status != "PENDING" or expired:
        conn.close()
        return "This approval link is no longer valid."
    if action == "deny":
        cur.execute("UPDATE password_reset_requests SET status='DENIED', approved_at=? WHERE id=?", (now.isoformat(), row["id"]))
        conn.commit()
        conn.close()
        return "Password reset request denied."
    user_id = row["user_id"]
    user_email = row["user_email"]
    user_token = row["token"]
    cur.execute("UPDATE password_reset_requests SET status='APPROVED', approved_at=? WHERE id=?", (now.isoformat(), row["id"]))
    expires_user = (now + timedelta(minutes=RESET_TOKEN_EXPIRY_MINUTES)).isoformat()
    cur.execute("UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?", (user_token, expires_user, user_id))
    conn.commit()
    conn.close()
    reset_link = external_url_for("reset_password", token=user_token)
    subject = "Password Reset Approved"
    html = f"""
    <h2>Password Reset Approved</h2>
    <p><a href="{reset_link}">Click here to reset your password</a> (valid for {RESET_TOKEN_EXPIRY_MINUTES} minutes).</p>
    """
    try:
        if user_email:
            email_system.send_email(user_email, subject, html)
    except Exception as exc:
        print(f"Error sending approved reset email: {exc}")
    flash("Password reset approved. Reset link sent to user.", "success")
    return redirect(url_for("login"))

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    """Verify reset token and allow user to set a new password."""
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, reset_token_expires FROM users WHERE reset_token = ?", (token,))
    row = cursor.fetchone()
    is_admin_reset = False
    admin_username = None
    if not row:
        # Try admin token
        cursor.execute("SELECT username, reset_token_expires FROM admin_credentials WHERE reset_token = ?", (token,))
        arow = cursor.fetchone()
        if not arow:
            conn.close()
            flash("Invalid or expired reset link.", "error")
            return redirect(url_for("login"))
        admin_username, expires_str = arow
        is_admin_reset = True
    else:
        user_id, username, expires_str = row
    try:
        expires_at = datetime.fromisoformat(expires_str) if expires_str else None
        if not expires_at or datetime.utcnow() > expires_at:
            conn.close()
            flash("Reset link has expired. Please request a new one.", "error")
            return redirect(url_for("forgot_password"))
    except Exception:
        conn.close()
        flash("Invalid reset link. Please request a new one.")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if not password:
            flash("Password is required.")
            return redirect(url_for("reset_password", token=token))
        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("reset_password", token=token))

        if is_admin_reset:
            cursor.execute(
                "UPDATE admin_credentials SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE username = ?",
                (generate_password_hash(password, method="pbkdf2:sha256"), admin_username),
            )
        else:
            cursor.execute(
                "UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?",
                (generate_password_hash(password, method="pbkdf2:sha256"), user_id),
            )
        conn.commit()
        conn.close()
        flash("Password updated successfully. Please log in.", "success")
        return redirect(url_for("login"))

    conn.close()
    # Use a generic label for admin without exposing username in template
    return render_template("reset_password.html", username=(admin_username if is_admin_reset else username))


@app.route("/user/dashboard")
@require_user
def user_dashboard():
    user_id = session["user_id"]
    username = session["user"]
    log_user_activity(user_id, username, "view_page", request.url, "Viewed user dashboard", request)

    # Student basic info
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT full_name, department, year, section FROM students WHERE user_id = ?", (user_id,))
    student = cur.fetchone()

    # Attendance stats
    cur.execute("SELECT COUNT(*), SUM(CASE WHEN status='P' THEN 1 ELSE 0 END) FROM attendance_records WHERE user_id = ?", (user_id,))
    total, present = cur.fetchone()
    total = total or 0
    present = present or 0
    attendance_pct = round((present/total)*100, 2) if total else 0.0

    # Marks by semester
    cur.execute("SELECT DISTINCT semester FROM marks WHERE user_id = ? ORDER BY semester", (user_id,))
    sem_rows = [r[0] for r in cur.fetchall()]
    current_sem = sem_rows[-1] if sem_rows else None
    last_sem = sem_rows[-2] if len(sem_rows) > 1 else None

    def _fetch_marks(sem):
        if sem is None:
            return []
        cur.execute("SELECT subject, marks, max_marks FROM marks WHERE user_id = ? AND semester = ?", (user_id, sem))
        return [
            {"subject": r[0], "marks": r[1], "max": r[2]} for r in cur.fetchall()
        ]

    marks_current = _fetch_marks(current_sem)
    marks_last = _fetch_marks(last_sem)
    conn.close()

    # Simple sample timetable (static for demo)
    timetable = [
        {"day": "Mon", "slots": ["9-10 Math", "10-11 OS", "11-12 DBMS", "2-4 Lab"]},
        {"day": "Tue", "slots": ["9-10 English", "10-11 CN", "11-12 DBMS", "2-4 Lab"]},
        {"day": "Wed", "slots": ["9-10 Math", "10-11 OS", "11-12 CN", "2-4 Sports"]},
        {"day": "Thu", "slots": ["9-10 DBMS", "10-11 OS", "11-12 Elective", "2-4 Lab"]},
        {"day": "Fri", "slots": ["9-10 CN", "10-11 Math", "11-12 English", "2-3 Seminar"]},
    ]

    return render_template(
        "user_dashboard.html",
        username=username,
        student=student,
        attendance_pct=attendance_pct,
        current_sem=current_sem,
        last_sem=last_sem,
        marks_current=marks_current,
        marks_last=marks_last,
        timetable=timetable,
    )


@app.route("/user/profile")
@require_user
def user_profile():
    user_id = session["user_id"]
    username = session["user"]
    log_user_activity(user_id, username, "view_page", request.url, "Viewed profile page", request)

    current_semester = 6
    credit_limit = 24

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # Fee payment status for current sem
    cur.execute("SELECT status, amount, paid_at FROM fee_payments WHERE user_id = ? AND semester = ?", (user_id, current_semester))
    fee = cur.fetchone()

    # Registered courses and credits
    cur.execute(
        """
        SELECT c.id, c.code, c.name, c.credits, r.registered_at
        FROM course_registrations r
        JOIN courses c ON c.id = r.course_id
        WHERE r.user_id = ? AND r.semester = ?
        ORDER BY c.code
        """,
        (user_id, current_semester),
    )
    registered = cur.fetchall()
    registered_credits = sum([row[3] for row in registered]) if registered else 0

    # Backlogs across all semesters: marks below 40% of max
    cur.execute("SELECT subject, marks, max_marks FROM marks WHERE user_id = ?", (user_id,))
    backlog_rows = [r for r in cur.fetchall() if (r[2] and r[1] is not None and (r[1] / float(r[2])) < 0.4)]
    backlog_count = len(backlog_rows)

    # Subjects whose results are not released for current sem
    cur.execute("SELECT subject FROM marks WHERE user_id = ? AND semester = ?", (user_id, current_semester))
    marks_subjects = {r[0] for r in cur.fetchall()}
    pending_results = []
    for row in registered:
        subj_name = row[2]
        if subj_name not in marks_subjects:
            pending_results.append(subj_name)

    # Earned credits: registered courses with passing marks
    earned_credits = 0
    if registered:
        # Build map subject -> credits
        sub_to_credits = {row[2]: row[3] for row in registered}
        cur.execute("SELECT subject, marks, max_marks FROM marks WHERE user_id = ? AND semester = ?", (user_id, current_semester))
        for subj, marks, max_m in cur.fetchall():
            if subj in sub_to_credits and max_m and marks is not None and (marks/float(max_m)) >= 0.4:
                earned_credits += sub_to_credits[subj]

    available_credits = max(0, credit_limit - registered_credits)
    conn.close()

    return render_template(
        "user_profile.html",
        username=username,
        fee=fee,
        registered=registered,
        backlog_count=backlog_count,
        pending_results=pending_results,
        registered_credits=registered_credits,
        earned_credits=earned_credits,
        available_credits=available_credits,
        semester=current_semester,
        credit_limit=credit_limit,
    )


@app.route("/user/settings")
@require_user
def user_settings():
    log_user_activity(session["user_id"], session["user"], "view_page", request.url, "Viewed settings page", request)
    return render_template("user_settings.html", username=session["user"])


@app.route("/user/courses", methods=["GET", "POST"])
@require_user
def user_courses():
    user_id = session["user_id"]
    username = session["user"]
    current_semester = 6
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if request.method == "POST":
        course_id = int(request.form.get("course_id", 0))
        try:
            cur.execute(
                "INSERT OR IGNORE INTO course_registrations (user_id, course_id, semester, registered_at) VALUES (?, ?, ?, ?)",
                (user_id, course_id, current_semester, datetime.now().isoformat()),
            )
            conn.commit()
            log_user_activity(user_id, username, "course_register", request.url, f"Registered for course_id={course_id}", request)
            flash("Course registered")
        except Exception as exc:
            print(f"Course registration failed: {exc}")
            flash("Could not register course")
    # Fetch registered and available courses
    cur.execute(
        """
        SELECT c.id, c.code, c.name, c.credits
        FROM courses c
        WHERE c.id NOT IN (
            SELECT course_id FROM course_registrations WHERE user_id = ? AND semester = ?
        )
        ORDER BY c.code
        """,
        (user_id, current_semester),
    )
    available = cur.fetchall()
    cur.execute(
        """
        SELECT c.code, c.name, c.credits, r.registered_at
        FROM course_registrations r
        JOIN courses c ON c.id = r.course_id
        WHERE r.user_id = ? AND r.semester = ?
        ORDER BY c.code
        """,
        (user_id, current_semester),
    )
    registered = cur.fetchall()
    conn.close()
    return render_template("user_courses.html", username=username, available=available, registered=registered, semester=current_semester)


@app.route("/user/fees", methods=["GET", "POST"])
@require_user
def user_fees():
    user_id = session["user_id"]
    username = session["user"]
    current_semester = 6
    tuition_amount = 50000
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if request.method == "POST":
        try:
            cur.execute(
                "INSERT OR REPLACE INTO fee_payments (user_id, semester, amount, status, paid_at) VALUES (?, ?, ?, ?, ?)",
                (user_id, current_semester, tuition_amount, "PAID", datetime.now().isoformat()),
            )
            conn.commit()
            log_user_activity(user_id, username, "fee_payment", request.url, f"Paid fees for sem {current_semester}", request)
            flash("Fees marked as paid")
        except Exception as exc:
            print(f"Fee payment update failed: {exc}")
            flash("Could not update fee payment")
    cur.execute("SELECT status, amount, paid_at FROM fee_payments WHERE user_id = ? AND semester = ?", (user_id, current_semester))
    fee = cur.fetchone()
    conn.close()
    return render_template("user_fees.html", username=username, semester=current_semester, tuition_amount=tuition_amount, fee=fee)


@app.route("/user/logout")
def user_logout():
    if "user" in session:
        log_user_activity(session.get("user_id"), session.get("user"), "logout", request.url, "User logged out", request)
    session.pop("user_id", None)
    session.pop("user", None)
    session.pop("last_active", None)
    return redirect(url_for("login"))


@app.route("/admin/user-activity")
def admin_user_activity():
    """Admin-only: view everything bharath and chandru (and other users) have done."""
    if "admin" not in session:
        return redirect(url_for("login"))
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    user_filter = request.args.get("user", "").strip()
    q = """
        SELECT id, user_id, username, action, page_url, details, ip_address, user_agent, created_at
        FROM user_activity_log
        WHERE 1=1
    """
    params = []
    if user_filter:
        q += " AND username = ?"
        params.append(user_filter)
    q += " ORDER BY id DESC LIMIT 500"
    cursor.execute(q, params)
    activities = cursor.fetchall()
    cursor.execute("SELECT DISTINCT username FROM users ORDER BY username")
    user_list = [r[0] for r in cursor.fetchall()]
    conn.close()
    return render_template("admin_user_activity.html", activities=activities, user_list=user_list)


@app.route("/admin/academics", methods=["GET"])
def admin_academics():
    if "admin" not in session:
        return redirect(url_for("login"))
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    # Basic student list
    cur.execute("SELECT s.user_id, u.username, s.full_name, s.department, s.year, s.section FROM students s JOIN users u ON u.id = s.user_id ORDER BY u.username")
    students = cur.fetchall()
    # Recent attendance
    cur.execute("""
        SELECT ar.id, u.username, ar.date, ar.status, ar.created_at
        FROM attendance_records ar
        JOIN users u ON u.id = ar.user_id
        ORDER BY ar.id DESC LIMIT 20
    """)
    attendance = cur.fetchall()
    # Recent marks
    cur.execute("""
        SELECT m.id, u.username, m.semester, m.subject, m.marks, m.max_marks, m.created_at
        FROM marks m
        JOIN users u ON u.id = m.user_id
        ORDER BY m.id DESC LIMIT 20
    """)
    marks_rows = cur.fetchall()
    conn.close()
    return render_template("admin_academics.html", students=students, attendance=attendance, marks_rows=marks_rows)


@app.route("/admin/attendance/add", methods=["POST"])
def admin_add_attendance():
    if "admin" not in session:
        return redirect(url_for("login"))
    username = request.form.get("username", "").strip()
    date_str = request.form.get("date") or datetime.now().strftime("%Y-%m-%d")
    status = (request.form.get("status", "P").strip().upper())
    if status not in ("P", "A"):
        status = "P"
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if not row:
        conn.close()
        flash("User not found")
        return redirect(url_for("admin_academics"))
    user_id = row[0]
    cur.execute(
        "INSERT INTO attendance_records (user_id, date, status, created_at) VALUES (?, ?, ?, ?)",
        (user_id, date_str, status, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    flash("Attendance recorded")
    return redirect(url_for("admin_academics"))


@app.route("/admin/marks/add", methods=["POST"])
def admin_add_marks():
    if "admin" not in session:
        return redirect(url_for("login"))
    username = request.form.get("username", "").strip()
    semester = int(request.form.get("semester", 1))
    subject = request.form.get("subject", "").strip()
    marks = int(request.form.get("marks", 0))
    max_marks = int(request.form.get("max_marks", 100))
    if not subject:
        flash("Subject is required")
        return redirect(url_for("admin_academics"))
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if not row:
        conn.close()
        flash("User not found")
        return redirect(url_for("admin_academics"))
    user_id = row[0]
    cur.execute(
        "INSERT INTO marks (user_id, semester, subject, marks, max_marks, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, semester, subject, marks, max_marks, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    flash("Marks added")
    return redirect(url_for("admin_academics"))


@app.route("/admin/results/release", methods=["POST"])
def admin_release_results():
    if "admin" not in session:
        return redirect(url_for("login"))
    username = request.form.get("username", "").strip()
    semester = int(request.form.get("semester", 1))
    status = request.form.get("status", "PASSED").strip().upper()
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    if not row:
        conn.close()
        flash("User not found")
        return redirect(url_for("admin_academics"))
    user_id = row[0]
    cur.execute(
        "INSERT INTO results (user_id, semester, status, published_at) VALUES (?, ?, ?, ?)",
        (user_id, semester, status, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    flash("Results released for student")
    return redirect(url_for("admin_academics"))


@app.route("/export/audit-logs")
def export_audit_logs():
    """Export all audit logs as a CSV download (admin only)."""
    if "admin" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, username, ip_address, status, time, risk_level, country, region, country_code, latitude, longitude, connection_type
        FROM audit_logs
        ORDER BY id DESC
        """
    )
    rows = cursor.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    # Header row
    writer.writerow(
        [
            "id",
            "username",
            "ip_address",
            "status",
            "time",
            "risk_level",
            "country",
            "region",
            "country_code",
            "latitude",
            "longitude",
            "connection_type",
        ]
    )

    for row in rows:
        writer.writerow(row)

    csv_data = output.getvalue()
    output.close()

    response = Response(csv_data, mimetype="text/csv")
    response.headers["Content-Disposition"] = "attachment; filename=audit_logs.csv"
    return response


@app.route("/blocked-ips", methods=["GET", "POST"])
def blocked_ips():
    """List blocked IPs and allow admin to unblock them."""
    if "admin" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    if request.method == "POST":
        ip_to_unblock = request.form.get("ip_address", "").strip()
        if ip_to_unblock:
            cursor.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip_to_unblock,))
            conn.commit()
            flash(f"IP {ip_to_unblock} has been unblocked.")

    cursor.execute(
        """
        SELECT id, ip_address, blocked_until
        FROM blocked_ips
        ORDER BY id DESC
        """
    )
    blocked = cursor.fetchall()
    conn.close()

    return render_template("blocked_ips.html", blocked_ips=blocked)


def _build_anomaly_features_from_row(row):
    """
    Convert a row from audit_logs into a feature dict compatible with AnomalyDetector.
    Row is expected to be a sqlite3.Row or sequence in the same order as the audit_logs schema.
    """
    # Row mapping based on audit_logs schema:
    # (id, username, ip_address, status, time, risk_level, country, region, country_code, latitude, longitude)
    username = row[1]
    ip_address = row[2]
    status = row[3]
    time_str = row[4]

    # Basic heuristic features derived from a single audit row
    failed_attempts = 1 if status == "FAILED" else 0
    unique_ips = 1  # each row is a single IP observation
    login_frequency = 1.0  # placeholder (per-event basis)

    feature_log = {
        "username": username,
        "ip_address": ip_address,
        "status": status,
        "time": time_str,
        "failed_attempts": failed_attempts,
        "unique_ips": unique_ips,
        "login_frequency": login_frequency,
        "port": 22,
        "geographic_anomaly_score": 0.0,
        "payload_size": 0.0,
        "protocol_anomaly_score": 0.0,
    }
    return feature_log

# API endpoint for dashboard analytics data
@app.route("/api/analytics")
def get_analytics():
    if "admin" not in session:
        return {"error": "Unauthorized"}, 401
    
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    
    # Last 24 hours
    time_24h = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    
    # Total incidents
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE time >= ?", (time_24h,))
    total_incidents = cursor.fetchone()[0]
    
    # New incidents (last 7 days)
    time_7d = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE time >= ? AND status = 'FAILED'", (time_7d,))
    new_incidents = cursor.fetchone()[0]
    
    # High risk incidents
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE risk_level = 'HIGH' AND time >= ?", (time_24h,))
    high_risk = cursor.fetchone()[0]
    
    # Medium risk incidents
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE risk_level = 'MEDIUM' AND time >= ?", (time_24h,))
    medium_risk = cursor.fetchone()[0]
    
    # Low risk incidents
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE risk_level = 'LOW' AND time >= ?", (time_24h,))
    low_risk = cursor.fetchone()[0]
    
    # Unique IPs today
    cursor.execute("SELECT COUNT(DISTINCT ip_address) FROM audit_logs WHERE time >= ?", (time_24h,))
    unique_ips = cursor.fetchone()[0]
    
    # Failed login attempts
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE status = 'FAILED' AND time >= ?", (time_24h,))
    failed_attempts = cursor.fetchone()[0]
    
    # Success login attempts
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE status = 'SUCCESS' AND time >= ?", (time_24h,))
    success_attempts = cursor.fetchone()[0]
    
    # Anomalies detected
    cursor.execute("SELECT COUNT(*) FROM audit_logs WHERE risk_level IN ('HIGH', 'MEDIUM') AND time >= ?", (time_24h,))
    anomalies = cursor.fetchone()[0]
    
    # Risk by country
    cursor.execute("""
        SELECT country, COUNT(*) as count FROM audit_logs 
        WHERE time >= ? AND country != 'Local' AND country != 'Unknown'
        GROUP BY country ORDER BY count DESC LIMIT 5
    """, (time_24h,))
    risky_countries = [{"country": row[0], "incidents": row[1]} for row in cursor.fetchall()]
    
    # Incidents over last 7 days
    cursor.execute("""
        SELECT DATE(time) as day, COUNT(*) as count FROM audit_logs 
        WHERE time >= ? GROUP BY DATE(time) ORDER BY day
    """, (time_7d,))
    daily_incidents = [{"day": row[0], "count": row[1]} for row in cursor.fetchall()]
    
    # Risk level distribution
    risk_dist = {
        "HIGH": high_risk,
        "MEDIUM": medium_risk,
        "LOW": low_risk
    }
    
    conn.close()
    
    return {
        "total_incidents": total_incidents,
        "new_incidents": new_incidents,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,
        "unique_ips": unique_ips,
        "failed_attempts": failed_attempts,
        "success_attempts": success_attempts,
        "anomalies": anomalies,
        "risky_countries": risky_countries,
        "daily_incidents": daily_incidents,
        "risk_distribution": risk_dist
    }


@app.route("/api/analyze-logs", methods=["POST"])
def api_analyze_logs():
    """
    Trigger real Linux log analysis using LinuxLogAnalyzer.

    This reads /var/log/auth.log, /var/log/kern.log and /var/log/ufw.log (if present),
    stores a summarized report in the SQLite database, and returns the report JSON.
    """
    if "admin" not in session:
        return {"error": "Unauthorized"}, 401

    report = analyze_linux_logs()

    # Optional email notification if threat level is high/critical
    threat_level = report.get("threat_level", "LOW")
    if threat_level in ("HIGH", "CRITICAL"):
        try:
            threats = []
            analysis = report.get("analysis", {})
            brute_force = analysis.get("brute_force_attempts", [])
            if brute_force:
                threats.append(
                    {
                        "name": "Brute force attempts",
                        "risk_score": min(len(brute_force) * 5, 100),
                        "details": f"{len(brute_force)} suspicious authentication failures detected.",
                        "recommendation": "Enable IP rate limiting and fail2ban on SSH.",
                    }
                )

            threat_analysis = {
                "overall_risk_level": threat_level,
                "threats": threats,
            }
            email_system.send_threat_analysis(ADMIN_EMAIL, threat_analysis)
        except Exception as e:
            print(f"Error sending threat analysis email: {e}")

    return jsonify(report)


@app.route("/api/run-anomaly-detection", methods=["POST"])
def api_run_anomaly_detection():
    """
    Train and run the deep learning-based anomaly detector on recent audit logs.

    - Fetches recent records from audit_logs
    - Trains AnomalyDetector (IsolationForest-based) on those records
    - Runs batch prediction and saves a summary report in the anomaly_detection table
    - Optionally sends an email alert if critical anomalies are present
    """
    if "admin" not in session:
        return {"error": "Unauthorized"}, 401

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, username, ip_address, status, time, risk_level, country, region, country_code, latitude, longitude
        FROM audit_logs
        ORDER BY id DESC
        LIMIT 500
        """
    )
    rows = cursor.fetchall()
    conn.close()

    if len(rows) < 10:
        return {"error": "Not enough data for anomaly detection (need at least 10 records)."}, 400

    # Build training and prediction dataset
    logs_for_model = [_build_anomaly_features_from_row(r) for r in rows]

    trained = anomaly_detector.train(logs_for_model)
    if not trained:
        return {"error": "Training failed."}, 500

    predictions = anomaly_detector.predict_batch(logs_for_model)
    report = anomaly_detector.generate_anomaly_report(predictions)
    anomaly_detector.save_to_database(report)

    # Fire an email alert if we have critical anomalies
    critical = report.get("critical_threats", [])
    if critical:
        try:
            most_critical = critical[0]
            src_ip = most_critical["log"].get("ip_address", "Unknown")
            anomaly_data = {
                "anomaly_type": "Critical behavioral anomaly",
                "confidence": most_critical.get("confidence", 0.0),
                "description": f"{len(critical)} critical anomalies detected in recent login activity.",
                "affected_resource": src_ip,
                "risk_level": "CRITICAL",
                "recommended_actions": [
                    "Immediately review the affected IP/user activity.",
                    "Consider temporarily disabling the affected account.",
                    "Review firewall and authentication logs for related events.",
                ],
            }
            email_system.send_anomaly_alert(ADMIN_EMAIL, anomaly_data)
        except Exception as e:
            print(f"Error sending anomaly alert email: {e}")

    return jsonify(report)


@app.route("/metrics")
def metrics():
    """
    Prometheus-compatible metrics endpoint for Grafana.

    Point a Prometheus data source at this URL, then build panels using the
    metric names defined in GrafanaMetricsExporter.export_prometheus_format().
    """
    metrics_text = grafana_exporter.export_prometheus_format()
    return Response(metrics_text, mimetype="text/plain; version=0.0.4; charset=utf-8")


@app.route("/metrics/json")
def metrics_json():
    """JSON view of the same metrics used by Prometheus."""
    metrics_data = grafana_exporter.get_metrics_data()
    return jsonify(metrics_data)


@app.route("/grafana/export-dashboard", methods=["POST"])
def grafana_export_dashboard():
    """
    Convenience endpoint to push the predefined dashboard into Grafana
    using the configured GRAFANA_URL and GRAFANA_API_KEY.
    """
    if "admin" not in session:
        return {"error": "Unauthorized"}, 401

    if not GRAFANA_API_KEY:
        return {"error": "Grafana API key not configured on server."}, 400

    ok = grafana_exporter.export_to_grafana()
    if not ok:
        return {"error": "Failed to export dashboard to Grafana."}, 500

    return {"status": "ok"}

@app.route("/logout")
def logout():
    session.pop("admin", None)
    session.pop("last_active", None)
    return redirect(url_for("login"))

if __name__ == "__main__":
    init_db()
    host = os.environ.get("APP_HOST", "0.0.0.0")
    port = int(os.environ.get("APP_PORT", "5000"))
    debug = os.environ.get("APP_DEBUG", "true").lower() == "true"
    app.run(host=host, port=port, debug=debug)
