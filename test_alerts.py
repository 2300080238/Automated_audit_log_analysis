import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

EMAIL_ADDRESS = "patankhaseem309@gmail.com"
EMAIL_PASSWORD = "vjgv vvkq yqip vfvr"
ADMIN_EMAIL = "patankhaseem309@gmail.com"
PHONE_EMAIL = "8341485673@txt.att.com"

# Test email alert
try:
    msg = MIMEMultipart()
    msg['From'] = EMAIL_ADDRESS
    msg['To'] = ADMIN_EMAIL
    msg['Subject'] = "TEST: Security Alert - Suspicious Activity"
    msg.attach(MIMEText("This is a test alert from your audit log system.", 'plain'))
    
    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
    server.send_message(msg)
    server.quit()
    print("✓ Test EMAIL sent successfully to: " + ADMIN_EMAIL)
except Exception as e:
    print(f"✗ Email failed: {str(e)}")

# Test SMS alert
try:
    msg = MIMEText("TEST: Suspicious login activity detected!", 'plain')
    msg['From'] = EMAIL_ADDRESS
    msg['To'] = PHONE_EMAIL
    msg['Subject'] = "Security Alert"
    
    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
    server.send_message(msg)
    server.quit()
    print("✓ Test SMS sent successfully to: " + PHONE_EMAIL)
except Exception as e:
    print(f"✗ SMS failed: {str(e)}")
