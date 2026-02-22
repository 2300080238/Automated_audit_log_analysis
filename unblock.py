import sqlite3

conn = sqlite3.connect('database.db')
cursor = conn.cursor()
cursor.execute('DELETE FROM blocked_ips')
conn.commit()
conn.close()
print('✓ All blocked IPs have been unblocked')
