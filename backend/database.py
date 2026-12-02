
from werkzeug.security import generate_password_hash, check_password_hash
import os
import sqlite3
import hashlib
import json
import re
from pathlib import Path
from contextlib import contextmanager


# ======================================================
# CYBERSHIELD - SQLITE DATABASE CONFIGURATION
# ======================================================

BASE_DIR = Path(__file__).resolve().parent.parent

# Render persistent disk path; local development uses project database folder.
DATA_DIR = os.environ.get("CYBERSHIELD_DATA_DIR")

if DATA_DIR:
    DATABASE_DIR = Path(DATA_DIR)
else:
    DATABASE_DIR = BASE_DIR / "database"

DATABASE_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = DATABASE_DIR / "cybershield.db"

ALLOWED_ROLES = [
    "Admin",
    "Security Analyst",
    "Viewer"
]


@contextmanager
def database_connection():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ======================================================
# INITIALIZE DATABASE TABLES
# ======================================================

def initialize_database():

    with database_connection() as connection:

        connection.executescript("""

            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_key TEXT UNIQUE NOT NULL,
                ip_address TEXT,
                status TEXT,
                event_type TEXT,
                event_json TEXT NOT NULL,
                event_timestamp TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat_id TEXT UNIQUE NOT NULL,
                ip_address TEXT,
                threat TEXT,
                severity TEXT,
                details TEXT,
                threat_timestamp TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS incidents (
                threat_id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'Open',
                notes TEXT DEFAULT '',
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (threat_id)
                REFERENCES threats(threat_id)
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (
                    role IN ('Admin', 'Security Analyst', 'Viewer')
                ),
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                user_name TEXT,
                user_role TEXT,
                action TEXT NOT NULL,
                details TEXT,
                ip_address TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
        """)

    print("CyberShield SQLite database initialized!")


# ======================================================
# SAVE SECURITY EVENTS
# ======================================================

def save_security_events(events):

    with database_connection() as connection:

        for index, event in enumerate(events):

            event_json = json.dumps(
                event,
                sort_keys=True
            )

            event_key = hashlib.sha256(
                f"{index}:{event_json}".encode("utf-8")
            ).hexdigest()

            connection.execute("""

                INSERT OR IGNORE INTO security_events (
                    event_key,
                    ip_address,
                    status,
                    event_type,
                    event_json,
                    event_timestamp
                )

                VALUES (?, ?, ?, ?, ?, ?)

            """, (
                event_key,
                event.get("ip_address", "Unknown"),
                event.get("status", ""),
                event.get("event_type", event.get("action", "")),
                event_json,
                event.get("timestamp")
            ))


# ======================================================
# SAVE DETECTED THREATS
# ======================================================

def save_threats(alerts):

    with database_connection() as connection:

        for alert in alerts:

            fingerprint = {
                "ip_address": alert.get("ip_address"),
                "threat": alert.get("threat"),
                "severity": alert.get("severity"),
                "details": alert.get("details")
            }

            fingerprint_json = json.dumps(
                fingerprint,
                sort_keys=True
            )

            threat_id = hashlib.sha256(
                fingerprint_json.encode("utf-8")
            ).hexdigest()

            connection.execute("""

                INSERT OR IGNORE INTO threats (
                    threat_id,
                    ip_address,
                    threat,
                    severity,
                    details,
                    threat_timestamp
                )

                VALUES (?, ?, ?, ?, ?, ?)

            """, (
                threat_id,
                alert.get("ip_address"),
                alert.get("threat"),
                alert.get("severity"),
                alert.get("details"),
                alert.get("timestamp")
            ))

            connection.execute("""

                INSERT OR IGNORE INTO incidents (
                    threat_id,
                    status,
                    notes
                )

                VALUES (?, 'Open', '')

            """, (threat_id,))


# ======================================================
# GET INCIDENT RECORDS
# ======================================================

def get_incident_records():

    with database_connection() as connection:

        records = connection.execute("""

            SELECT
                threats.threat_id,
                threats.ip_address,
                threats.threat,
                threats.severity,
                threats.details,
                threats.threat_timestamp AS timestamp,
                incidents.status,
                incidents.notes,
                incidents.updated_at

            FROM incidents

            INNER JOIN threats
            ON incidents.threat_id = threats.threat_id

            ORDER BY threats.id DESC

        """).fetchall()

        return [dict(record) for record in records]


# ======================================================
# UPDATE INCIDENT
# ======================================================

def update_incident(threat_id, status, notes):

    with database_connection() as connection:

        cursor = connection.execute("""

            UPDATE incidents

            SET
                status = ?,
                notes = ?,
                updated_at = CURRENT_TIMESTAMP

            WHERE threat_id = ?

        """, (status, notes, threat_id))

        return cursor.rowcount > 0


# ======================================================
# GET SECURITY EVENTS
# ======================================================

def get_security_events(limit=100):

    with database_connection() as connection:

        records = connection.execute("""

            SELECT
                id,
                ip_address,
                status,
                event_type,
                event_json,
                event_timestamp,
                created_at

            FROM security_events

            ORDER BY id DESC

            LIMIT ?

        """, (limit,)).fetchall()

        return [dict(record) for record in records]


# ======================================================
# DATABASE STATISTICS
# ======================================================

def get_database_statistics():

    with database_connection() as connection:

        events = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        threats = connection.execute(
            "SELECT COUNT(*) FROM threats"
        ).fetchone()[0]

        incidents = connection.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0]

        users = connection.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        return {
            "database": "SQLite",
            "database_file": DATABASE_PATH.name,
            "total_events_stored": events,
            "total_threats_stored": threats,
            "total_incidents_stored": incidents,
            "total_users": users
        }


# ======================================================
# USER AUTHENTICATION
# ======================================================


def create_user(name, email, password, role):

    if not all(isinstance(value, str) for value in
               [name, email, password, role]):
        return False, "Invalid user details."

    name = name.strip()
    email = email.strip().lower()

    # Required fields
    if not name or not email or not password:
        return False, "All fields are required."

    # Maximum input lengths
    if len(name) > 100:
        return False, "Name cannot exceed 100 characters."

    if len(email) > 254:
        return False, "Email cannot exceed 254 characters."

    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."

    # Email format validation
    email_pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

    if not re.fullmatch(email_pattern, email):
        return False, "Invalid email address."

    # Password validation
    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    # Role validation
    if role not in ALLOWED_ROLES:
        return False, "Invalid user role."

    password_hash = generate_password_hash(password)

    try:
        with database_connection() as connection:

            connection.execute("""
                INSERT INTO users (
                    name,
                    email,
                    password_hash,
                    role
                )
                VALUES (?, ?, ?, ?)
            """, (
                name,
                email,
                password_hash,
                role
            ))

        return True, "User created successfully."

    except sqlite3.IntegrityError:
        return False, "An account with this email already exists."


# ======================================================
# AUTHENTICATE USER
# ======================================================

def authenticate_user(email, password):

    if not isinstance(email, str) or not isinstance(password, str):
        return None

    email = email.strip().lower()

    with database_connection() as connection:

        user = connection.execute("""

            SELECT
                id,
                name,
                email,
                password_hash,
                role

            FROM users

            WHERE email = ?

        """, (email,)).fetchone()

    if user is None:
        return None

    if not check_password_hash(user["password_hash"], password):
        return None

    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"]
    }


# ======================================================
# GET USERS - ADMIN USER MANAGEMENT
# ======================================================
# ======================================================
# GET ALL USERS - ADMIN MANAGEMENT
# ======================================================

def get_users():
    """Return all users without exposing password hashes."""

    with database_connection() as conn:
        rows = conn.execute("""
            SELECT id, name, email, role, created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]
def save_audit_log(user, action, details="", ip_address=""):
    with database_connection() as conn:
        conn.execute("""
            INSERT INTO audit_logs
            (user_id, user_name, user_role, action, details, ip_address)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            user.get("id") if user else None,
            user.get("name") if user else "System",
            user.get("role") if user else "System",
            action,
            details,
            ip_address
        ))


def get_audit_logs(limit=200):
    with database_connection() as conn:
        rows = conn.execute("""
            SELECT * FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]



initialize_database()
