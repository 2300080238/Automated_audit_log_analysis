import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

# One-time bulk registration script for adding student accounts by email.
# Usage: run from project root with: `python scripts/bulk_register.py`

DB_PATH = "database.db"

EMAILS = [
    "2300031071@kluniversity.in",
    "2300080307@kluniversity.in",
    "2300080238@kluniversity.in",
    "2300080310@kluniversity.in",
    "2300080317@kluniversity.in",
]

# Default initial password for these accounts (communicate to users; they can reset)
DEFAULT_PASSWORD = "Welcome@123"


def ensure_students_for_new_users(conn):
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR IGNORE INTO students (user_id, full_name, department, year, section, created_at)
        SELECT id,
               username as full_name,
               'CSE' as department,
               3 as year,
               'A' as section,
               ? as created_at
        FROM users
        """,
        (datetime.now().isoformat(),)
    )


def main():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    created = []
    skipped = []

    for email in EMAILS:
        email = email.strip()
        if not email:
            continue
        # If email already exists, skip
        cur.execute("SELECT id, username FROM users WHERE email = ?", (email,))
        row = cur.fetchone()
        if row:
            skipped.append((email, row[1]))
            continue

        base_username = email.split("@")[0]
        username = base_username
        # Ensure unique username
        suffix = 1
        while True:
            cur.execute("SELECT 1 FROM users WHERE username = ?", (username,))
            if cur.fetchone() is None:
                break
            suffix += 1
            username = f"{base_username}{suffix}"

        cur.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (
                username,
                email,
                generate_password_hash(DEFAULT_PASSWORD, method="pbkdf2:sha256"),
                datetime.now().isoformat(),
            ),
        )
        created.append((email, username))

    # Ensure student rows exist for all users (including those just created)
    ensure_students_for_new_users(conn)

    conn.commit()
    conn.close()

    print("Created accounts:")
    for email, username in created:
        print(f" - {email} -> username: {username}, password: {DEFAULT_PASSWORD}")
    if skipped:
        print("Already existed and skipped:")
        for email, username in skipped:
            print(f" - {email} (username: {username})")


if __name__ == "__main__":
    main()