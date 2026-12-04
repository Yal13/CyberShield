
from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_file,
    session
)
from network_monitor import network_monitor
from pathlib import Path
from collections import defaultdict
from functools import wraps
from io import BytesIO
from datetime import datetime, timedelta
from xml.sax.saxutils import escape as xml_escape

import json
import os
import secrets

from database import (
    get_database_statistics,
    save_security_events,
    save_threats,
    get_incident_records,
    update_incident,
    get_security_events,
    create_user,
    authenticate_user,
    get_users,
    save_network_packets,
    get_network_packets,
    get_network_packet_statistics,
    save_audit_log,
    get_audit_logs
)

from detector import detect_threats
from ip_analyzer import analyze_ip
from intelligence import lookup_ip

# ReportLab PDF imports
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


# ======================================================
# CYBERSHIELD - FLASK APPLICATION
# ======================================================

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "frontend"),
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static"
)

# ======================================================
# CYBERSHIELD - HTTP SECURITY HEADERS
# ======================================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response

# Use a persistent environment secret in deployment.
# The fallback is for local development only.
app.secret_key = os.environ.get(
    "CYBERSHIELD_SECRET_KEY",
    secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("FLASK_ENV") == "production"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
)
# ======================================================
# CYBERSHIELD - INITIAL ADMIN SETUP FOR DEPLOYMENT
# ======================================================

def initialize_deployment_admin():

    admin_name = os.environ.get("CYBERSHIELD_ADMIN_NAME", "").strip()
    admin_email = os.environ.get("CYBERSHIELD_ADMIN_EMAIL", "").strip()
    admin_password = os.environ.get("CYBERSHIELD_ADMIN_PASSWORD", "")

    # Do not create an account without all required settings.
    if not admin_name or not admin_email or not admin_password:
        print("Deployment Admin setup skipped: credentials not configured.")
        return

    try:
        existing_users = get_users()

        admin_exists = any(
            user.get("role") == "Admin"
            for user in existing_users
        )

        if admin_exists:
            print("CyberShield Admin account already exists.")
            return

        success, message = create_user(
            admin_name,
            admin_email,
            admin_password,
            "Admin"
        )

        if success:
            print("CyberShield deployment Admin created successfully.")
        else:
            print("Deployment Admin setup failed:", message)

    except Exception as error:
        print("Deployment Admin setup error:", error)


initialize_deployment_admin()

# ======================================================
# ROLE-BASED ACCESS CONTROL
# ======================================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user" not in session:
            return jsonify({
                "status": "error",
                "message": "Authentication required. Please log in."
            }), 401

        return function(*args, **kwargs)

    return wrapper


def roles_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            user = session.get("user")

            if not user:
                return jsonify({
                    "status": "error",
                    "message": "Please log in first."
                }), 401

            if user.get("role") not in allowed_roles:
                return jsonify({
                    "status": "error",
                    "message": "You do not have permission to perform this action."
                }), 403

            return function(*args, **kwargs)

        return wrapper

    return decorator

# ======================================================
# REMOTE SENSOR API
# ======================================================

sensor_state = {
    "command": "stop",
    "running": False,
    "last_seen": None
}


def verify_sensor_token():
    expected_token = os.environ.get("CYBERSHIELD_AGENT_TOKEN", "")
    auth_header = request.headers.get("Authorization", "")
    supplied_token = auth_header.replace("Bearer ", "", 1)

    return (
        bool(expected_token)
        and secrets.compare_digest(supplied_token, expected_token)
    )


@app.route("/api/agent/heartbeat", methods=["POST"])
def agent_heartbeat():
    if not verify_sensor_token():
        return jsonify({"success": False, "message": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}

    sensor_state["running"] = bool(data.get("running", False))
    sensor_state["last_seen"] = datetime.now().isoformat()

    return jsonify({"success": True})


@app.route("/api/agent/command", methods=["GET"])
def agent_command():
    if not verify_sensor_token():
        return jsonify({"success": False, "message": "Unauthorized"}), 401

    return jsonify({
        "success": True,
        "command": sensor_state["command"]
    })


@app.route("/api/agent/packets", methods=["POST"])
def agent_packets():
    if not verify_sensor_token():
        return jsonify({"success": False, "message": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    packet_list = data.get("packets", [])

    if not isinstance(packet_list, list):
        return jsonify({"success": False, "message": "Invalid packets"}), 400

    saved = save_network_packets(packet_list)

    return jsonify({
        "success": True,
        "saved": saved
    })

def record_audit(action, details=""):
    user = session.get("user", {})

    save_audit_log(
        user=user,
        action=action,
        details=details,
        ip_address=request.remote_addr or "Unknown"
    )

# ======================================================
# LOAD SECURITY LOGS
# ======================================================

def load_logs():

    log_file = BASE_DIR / "logs" / "sample_logs.json"

    try:
        with open(log_file, "r", encoding="utf-8") as file:
            events = json.load(file)

        if not isinstance(events, list):
            raise ValueError("Security logs must contain a JSON list.")

        return events

    except FileNotFoundError:
        print("ERROR: sample_logs.json not found!")
        return []

    except json.JSONDecodeError:
        print("ERROR: Invalid JSON in sample_logs.json!")
        return []


# ======================================================
# ANALYZE SECURITY EVENTS
# ======================================================

def analyze_events(events):

    alerts = detect_threats(events)

    save_security_events(events)
    save_threats(alerts)

    failed_logins = sum(
        1 for event in events
        if str(event.get("status", "")).lower() == "failed"
    )

    successful_logins = sum(
        1 for event in events
        if str(event.get("status", "")).lower() == "success"
    )

    ip_activity = defaultdict(
        lambda: {
            "total": 0,
            "failed": 0,
            "successful": 0
        }
    )

    for event in events:

        ip = event.get("ip_address", "Unknown")
        status = str(event.get("status", "")).lower()

        ip_activity[ip]["total"] += 1

        if status == "failed":
            ip_activity[ip]["failed"] += 1

        elif status == "success":
            ip_activity[ip]["successful"] += 1

    suspicious_ips = {
        alert["ip_address"] for alert in alerts
    }

    ip_statistics = []

    for ip, stats in ip_activity.items():

        ip_statistics.append({
            "ip_address": ip,
            "total_events": stats["total"],
            "failed_logins": stats["failed"],
            "successful_logins": stats["successful"],
            "suspicious": ip in suspicious_ips
        })

    ip_statistics.sort(
        key=lambda item: item["total_events"],
        reverse=True
    )

    severity_distribution = {
        severity: sum(
            1 for alert in alerts
            if alert.get("severity") == severity
        )
        for severity in ["Critical", "High", "Medium", "Low"]
    }

    return {
        "total_events": len(events),
        "failed_logins": failed_logins,
        "successful_logins": successful_logins,
        "unique_ips": len(ip_activity),
        "threats_detected": len(alerts),
        "alerts": alerts,
        "ip_statistics": ip_statistics,
        "severity_distribution": severity_distribution,
        "login_distribution": {
            "failed": failed_logins,
            "successful": successful_logins
        },
        "data_source": "Simulated security log records"
    }


# ======================================================
# HOME
# ======================================================

@app.route("/")
def home():

    return render_template("index.html")


# ======================================================
# HEALTH API
# ======================================================

@app.route("/api/health", methods=["GET"])
def health():

    return jsonify({
        "project": "CyberShield",
        "status": "Running"
    })


# ======================================================
# AUTHENTICATION - SESSION STATUS
# ======================================================

@app.route("/api/auth/status", methods=["GET"])
def auth_status():

    user = session.get("user")

    if not user:
        return jsonify({
            "authenticated": False
        })

    return jsonify({
        "authenticated": True,
        "user": user
    })


# ======================================================
# AUTHENTICATION - LOGIN
# ======================================================

@app.route("/api/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    email = data.get("email", "")
    password = data.get("password", "")

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({
            "status": "error",
            "message": "Invalid login details."
        }), 400

    if not email.strip() or not password:

        return jsonify({
            "status": "error",
            "message": "Email and password are required."
        }), 400

    user = authenticate_user(email, password)

    if user is None:

        return jsonify({
            "status": "error",
            "message": "Incorrect email or password."
        }), 401

    session.clear()
    session.permanent = True
    session["user"] = user
    record_audit("LOGIN", "User logged in successfully")
    return jsonify({
        "status": "success",
        "message": "Login successful.",
        "user": user
    })


# ======================================================
# AUTHENTICATION - LOGOUT
# ======================================================

@app.route("/api/logout", methods=["POST"])
def logout():
    record_audit("LOGOUT", "User logged out")
    session.clear()

    return jsonify({
        "status": "success",
        "message": "Logged out successfully."
    })


# ======================================================
# ALERTS API
# ======================================================

@app.route("/api/alerts", methods=["GET"])
@login_required
def get_alerts():

    events = load_logs()
    data = analyze_events(events)

    return jsonify({
        "total_events": data["total_events"],
        "threats_detected": data["threats_detected"],
        "failed_logins": data["failed_logins"],
        "alerts": data["alerts"]
    })


# ======================================================
# CYBERSHIELD - SECURITY ASSISTANT
# ======================================================

def generate_security_recommendation(alert):

    threat = str(alert.get("threat", "")).lower()
    ip_address = alert.get("ip_address", "Unknown")

    if "brute" in threat:

        return {
            "risk_level": "HIGH",
            "explanation": (
                f"Multiple failed login attempts were detected "
                f"from {ip_address}. This may indicate a brute-force attack."
            ),
            "actions": [
                "Temporarily block the suspicious IP address.",
                "Enable multi-factor authentication.",
                "Review failed login records.",
                "Check whether any account was compromised."
            ]
        }

    elif "port" in threat or "scan" in threat:

        return {
            "risk_level": "HIGH",
            "explanation": (
                f"Multiple port access attempts were detected "
                f"from {ip_address}. This may indicate port scanning."
            ),
            "actions": [
                "Investigate the source IP address.",
                "Review firewall logs.",
                "Restrict unnecessary open ports.",
                "Monitor further connection attempts."
            ]
        }

    elif "privilege" in threat or "escalation" in threat:

        return {
            "risk_level": "CRITICAL",
            "explanation": (
                f"Possible privilege escalation activity was detected "
                f"from {ip_address}."
            ),
            "actions": [
                "Review administrator account activity immediately.",
                "Verify recent permission changes.",
                "Restrict unauthorized privileged access.",
                "Preserve logs for incident investigation."
            ]
        }

    elif "login" in threat or "suspicious" in threat:

        return {
            "risk_level": "HIGH",
            "explanation": (
                f"Suspicious login activity was detected from {ip_address}."
            ),
            "actions": [
                "Verify the login with the account owner.",
                "Review authentication history.",
                "Check for unusual account activity.",
                "Enable additional authentication protection."
            ]
        }

    return {
        "risk_level": str(
            alert.get("severity", "MEDIUM")
        ).upper(),
        "explanation": (
            f"A security threat was detected from {ip_address}. "
            f"Further investigation is recommended."
        ),
        "actions": [
            "Investigate the detected security event.",
            "Review related system logs.",
            "Monitor the source IP address.",
            "Update the incident investigation notes."
        ]
    }


@app.route("/api/security-assistant", methods=["GET"])
@login_required
def security_assistant():

    try:

        events = load_logs()
        data = analyze_events(events)

        recommendations = []

        for alert in data["alerts"]:

            recommendation = generate_security_recommendation(alert)

            recommendations.append({
                "ip_address": alert.get("ip_address", "Unknown"),
                "threat": alert.get("threat", "Unknown"),
                "severity": alert.get("severity", "Unknown"),
                "details": alert.get("details", ""),
                "risk_level": recommendation["risk_level"],
                "explanation": recommendation["explanation"],
                "recommended_actions": recommendation["actions"]
            })

        return jsonify({
            "status": "success",
            "assistant": "CyberShield Security Assistant",
            "analysis_type": "Rule-based threat analysis",
            "total_threats_analyzed": len(recommendations),
            "recommendations": recommendations
        })

    except Exception as error:

        print("Security Assistant Error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to generate security recommendations."
        }), 500


# ======================================================
# ADVANCED ANALYTICS API
# ======================================================

@app.route("/api/analytics", methods=["GET"])
@login_required
def get_analytics():

    events = load_logs()
    data = analyze_events(events)

    return jsonify({
        "total_events": data["total_events"],
        "failed_logins": data["failed_logins"],
        "successful_logins": data["successful_logins"],
        "unique_ips": data["unique_ips"],
        "threats_detected": data["threats_detected"],
        "ip_statistics": data["ip_statistics"],
        "severity_distribution": data["severity_distribution"],
        "login_distribution": data["login_distribution"],
        "data_source": data["data_source"]
    })


# ======================================================
# IP ADDRESS VALIDATION API
# ======================================================

@app.route("/api/analyze-ip", methods=["POST"])
@login_required
def analyze_ip_route():

    data = request.get_json(silent=True) or {}
    ip_input = data.get("ip_address", "")

    if not isinstance(ip_input, str) or not ip_input.strip():

        return jsonify({
            "valid": False,
            "error": "Please enter an IP address"
        }), 400

    result = analyze_ip(ip_input)

    if not result["valid"]:
        return jsonify(result), 400

    return jsonify(result)


# ======================================================
# IP INTELLIGENCE API
# ======================================================

@app.route("/api/ip-intelligence", methods=["POST"])
@login_required
def ip_intelligence_route():

    data = request.get_json(silent=True) or {}
    ip_input = data.get("ip_address", "")

    if not isinstance(ip_input, str) or not ip_input.strip():

        return jsonify({
            "success": False,
            "error": "Please enter an IP address"
        }), 400

    result = lookup_ip(ip_input)

    if not result["success"]:
        return jsonify(result), 400

    return jsonify(result)


# ======================================================
# DATABASE STATISTICS API
# ======================================================

@app.route("/api/database/stats", methods=["GET"])
@login_required
def database_stats():

    try:

        stats = get_database_statistics()

        return jsonify({
            "status": "success",
            "database": stats
        })

    except Exception as error:

        print("Database Statistics Error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to retrieve database statistics."
        }), 500


# ======================================================
# INCIDENT MANAGEMENT - GET INCIDENTS
# ======================================================

@app.route("/api/incidents", methods=["GET"])
@login_required
def get_incidents():

    try:

        events = load_logs()
        analyze_events(events)

        incidents = get_incident_records()

        return jsonify({
            "status": "success",
            "total_incidents": len(incidents),
            "incidents": incidents
        })

    except Exception as error:

        print("Incident loading error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to load incidents.",
            "incidents": []
        }), 500


# ======================================================
# INCIDENT MANAGEMENT - UPDATE INCIDENT
# ADMIN AND SECURITY ANALYST ONLY
# ======================================================

@app.route(
    "/api/incidents/<string:threat_id>",
    methods=["PUT"]
)
@login_required
@roles_required("Admin", "Security Analyst")
def update_incident_route(threat_id):

    try:
        data = request.get_json(silent=True) or {}

        status = data.get("status")
        notes = data.get("notes", "")

        allowed_statuses = [
            "Open",
            "Investigating",
            "Resolved"
        ]

        if status not in allowed_statuses:
            return jsonify({
                "status": "error",
                "message": "Invalid incident status."
            }), 400

        if not isinstance(notes, str):
            return jsonify({
                "status": "error",
                "message": "Notes must be text."
            }), 400

        if len(notes) > 5000:
            return jsonify({
                "status": "error",
                "message": "Notes cannot exceed 5000 characters."
            }), 400

        incidents = get_incident_records()

        old_record = next(
            (
                item for item in incidents
                if str(item.get("threat_id")) == str(threat_id)
            ),
            None
        )

        if not old_record:
            return jsonify({
                "status": "error",
                "message": "Incident not found."
            }), 404

        old_status = old_record.get("status", "Unknown")

        update_incident(
            threat_id,
            status,
            notes
        )

        # Record incident activity in audit log
        record_audit(
            "INCIDENT_UPDATED",
            (
                f"Incident: {threat_id} | "
                f"Previous Status: {old_status} | "
                f"New Status: {status} | "
                f"Investigation Notes: {notes}"
            )
        )

        updated_incidents = get_incident_records()

        updated_record = next(
            (
                item for item in updated_incidents
                if str(item.get("threat_id")) == str(threat_id)
            ),
            None
        )

        return jsonify({
            "status": "success",
            "message": "Incident updated successfully.",
            "incident": updated_record
        })

    except Exception as error:
        print("Incident update error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to update the incident."
        }), 500


# ======================================================
# SECURITY EVENTS API
# ======================================================

@app.route("/api/events", methods=["GET"])
@login_required
def get_events():

    try:

        events = get_security_events()

        return jsonify({
            "status": "success",
            "total_events": len(events),
            "events": events
        })

    except Exception as error:

        print("Event History Error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to retrieve security events."
        }), 500


# ======================================================
# PDF REPORT HELPER
# ======================================================

def pdf_cell(value, style):

    safe_value = xml_escape(
        str(value if value is not None else "")
    )

    safe_value = safe_value.replace("\n", "<br/>")

    return Paragraph(safe_value, style)


# ======================================================
# PROFESSIONAL PDF SECURITY REPORT
# ======================================================

@app.route("/api/reports/pdf", methods=["GET"])
@login_required
def generate_pdf_report():

    try:

        # Refresh current sample records in SQLite
        current_events = load_logs()
        analyze_events(current_events)

        # Retrieve stored database information
        events = get_security_events(limit=100000)
        incidents = get_incident_records()
        database_stats = get_database_statistics()

        total_events = database_stats["total_events_stored"]
        total_threats = database_stats["total_threats_stored"]

        failed_logins = sum(
            1 for event in events
            if str(event.get("status", "")).lower() == "failed"
        )

        successful_logins = sum(
            1 for event in events
            if str(event.get("status", "")).lower() == "success"
        )

        severity_counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for incident in incidents:

            severity = str(
                incident.get("severity", "")
            ).capitalize()

            if severity in severity_counts:
                severity_counts[severity] += 1

        suspicious_ips = sorted({
            str(item.get("ip_address") or "Unknown")
            for item in incidents
        })

        # Create PDF in memory
        buffer = BytesIO()

        page_width, page_height = landscape(A4)

        document = SimpleDocTemplate(
            buffer,
            pagesize=landscape(A4),
            rightMargin=36,
            leftMargin=36,
            topMargin=40,
            bottomMargin=50,
            title="CyberShield Security Report",
            author="CyberShield Security System"
        )

        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "CyberTitle",
            parent=styles["Title"],
            fontSize=23,
            textColor=colors.HexColor("#12345A"),
            alignment=TA_CENTER,
            spaceAfter=10
        )

        subtitle_style = ParagraphStyle(
            "CyberSubtitle",
            parent=styles["Normal"],
            fontSize=10,
            textColor=colors.HexColor("#526579"),
            alignment=TA_CENTER,
            spaceAfter=15
        )

        heading_style = ParagraphStyle(
            "CyberHeading",
            parent=styles["Heading2"],
            fontSize=14,
            textColor=colors.HexColor("#087E9B"),
            spaceBefore=15,
            spaceAfter=8
        )

        cell_style = ParagraphStyle(
            "CyberCell",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10,
            wordWrap="CJK"
        )

        header_style = ParagraphStyle(
            "CyberHeader",
            parent=cell_style,
            textColor=colors.white,
            fontName="Helvetica-Bold"
        )

        story = []

        # Report heading
        story.append(
            Paragraph("CYBERSHIELD", title_style)
        )

        story.append(
            Paragraph(
                "SECURITY OPERATIONS &amp; THREAT DETECTION REPORT",
                subtitle_style
            )
        )

        generated_at = datetime.now().strftime(
            "%d-%m-%Y %I:%M:%S %p"
        )

        story.append(
            Paragraph(
                f"<b>Report Generated:</b> {generated_at}",
                styles["Normal"]
            )
        )

        story.append(Spacer(1, 15))

        # --------------------------------------------------
        # 1. SECURITY SUMMARY
        # --------------------------------------------------

        story.append(
            Paragraph("1. SECURITY SUMMARY", heading_style)
        )

        summary_data = [
            ["Metric", "Recorded Value"],
            ["Total Security Events", str(total_events)],
            ["Total Threats Detected", str(total_threats)],
            ["Failed Logins", str(failed_logins)],
            ["Successful Logins", str(successful_logins)],
            ["Critical Threats", str(severity_counts["Critical"])],
            ["High Threats", str(severity_counts["High"])],
            ["Medium Threats", str(severity_counts["Medium"])],
            ["Low Threats", str(severity_counts["Low"])],
            ["Unique Suspicious IPs", str(len(suspicious_ips))]
        ]

        summary_table = Table(
            summary_data,
            colWidths=[250, 250]
        )

        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#12345A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("BACKGROUND", (0, 1), (-1, -1),
             colors.HexColor("#EDF4FA")),
            ("TEXTCOLOR", (0, 1), (-1, -1),
             colors.HexColor("#172B4D")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.white),
            ("PADDING", (0, 0), (-1, -1), 8)
        ]))

        story.append(summary_table)

        # --------------------------------------------------
        # 2. SUSPICIOUS IP ADDRESSES
        # --------------------------------------------------

        story.append(
            Paragraph("2. SUSPICIOUS IP ADDRESSES", heading_style)
        )

        ip_data = [[
            pdf_cell("IP ADDRESS", header_style),
            pdf_cell("DETECTION STATUS", header_style)
        ]]

        if suspicious_ips:

            for ip in suspicious_ips:

                ip_data.append([
                    pdf_cell(ip, cell_style),
                    pdf_cell(
                        "Flagged by threat detection",
                        cell_style
                    )
                ])

        else:

            ip_data.append([
                pdf_cell(
                    "No suspicious IP addresses detected",
                    cell_style
                ),
                pdf_cell("-", cell_style)
            ])

        ip_table = Table(
            ip_data,
            colWidths=[250, 250],
            repeatRows=1
        )

        ip_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#12345A")),
            ("GRID", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#D4DFEA")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 7)
        ]))

        story.append(ip_table)

        # --------------------------------------------------
        # 3. THREAT AND INCIDENT DETAILS
        # --------------------------------------------------

        threat_heading = Paragraph(
            "3. THREAT &amp; INCIDENT DETAILS",
            heading_style
        )

        threat_data = [[
            pdf_cell("IP ADDRESS", header_style),
            pdf_cell("THREAT", header_style),
            pdf_cell("SEVERITY", header_style),
            pdf_cell("INCIDENT STATUS", header_style),
            pdf_cell("DETAILS", header_style),
            pdf_cell("INVESTIGATION NOTES", header_style)
        ]]

        for incident in incidents:

            threat_data.append([
                pdf_cell(
                    incident.get("ip_address", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    incident.get("threat", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    incident.get("severity", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    incident.get("status", "Open"),
                    cell_style
                ),
                pdf_cell(
                    incident.get("details", ""),
                    cell_style
                ),
                pdf_cell(
                    incident.get("notes", ""),
                    cell_style
                )
            ])

        if not incidents:

            threat_data.append([
                pdf_cell("No threats recorded", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style)
            ])

        threat_table = Table(
            threat_data,
            colWidths=[85, 125, 65, 95, 190, 190],
            repeatRows=1
        )

        threat_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#12345A")),
            ("GRID", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#D4DFEA")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                colors.HexColor("#EDF4FA")
            ]),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        threat_heading.keepWithNext = True

        story.append(threat_heading)
        story.append(threat_table)

        # --------------------------------------------------
        # 4. SECURITY EVENT HISTORY
        # --------------------------------------------------

        story.append(
            Paragraph("4. SECURITY EVENT HISTORY", heading_style)
        )

        event_data = [[
            pdf_cell("IP ADDRESS", header_style),
            pdf_cell("EVENT TYPE", header_style),
            pdf_cell("STATUS", header_style),
            pdf_cell("TIMESTAMP", header_style)
        ]]

        for event in events[:100]:

            event_data.append([
                pdf_cell(
                    event.get("ip_address", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    event.get("event_type", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    event.get("status", "Unknown"),
                    cell_style
                ),
                pdf_cell(
                    event.get("event_timestamp")
                    or event.get("created_at", "Unknown"),
                    cell_style
                )
            ])

        if not events:

            event_data.append([
                pdf_cell("No events recorded", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style),
                pdf_cell("-", cell_style)
            ])

        event_table = Table(
            event_data,
            colWidths=[130, 180, 100, 340],
            repeatRows=1
        )

        event_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#12345A")),
            ("GRID", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#D4DFEA")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                colors.HexColor("#EDF4FA")
            ]),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(event_table)

        # --------------------------------------------------
        # PAGE FOOTER
        # --------------------------------------------------

        def add_footer(canvas, doc):

            canvas.saveState()

            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(
                colors.HexColor("#526579")
            )

            canvas.drawString(
                36,
                20,
                "CyberShield - Security Operations Report"
            )

            canvas.drawRightString(
                page_width - 36,
                20,
                f"Page {doc.page}"
            )

            canvas.restoreState()

        document.build(
            story,
            onFirstPage=add_footer,
            onLaterPages=add_footer
        )

        buffer.seek(0)

        return send_file(
            buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name="CyberShield_Security_Report.pdf"
        )

    except Exception as error:

        print("PDF Report Generation Error:", error)

        return jsonify({
            "status": "error",
            "message": "Unable to generate the PDF report."
        }), 500


# ======================================================
# RUN CYBERSHIELD
# ======================================================
# ======================================================
# ADMIN - USER MANAGEMENT
# ======================================================

@app.route("/api/users", methods=["GET"])
@login_required
@roles_required("Admin")
def list_users():
    return jsonify({
        "success": True,
        "users": get_users()
    })


@app.route("/api/users", methods=["POST"])
@login_required
@roles_required("Admin")
def add_user():
    data = request.get_json(silent=True) or {}

    name = data.get("name", "")
    email = data.get("email", "")
    password = data.get("password", "")
    role = data.get("role", "")

    success, message = create_user(
        name,
        email,
        password,
        role
    )

    if not success:
        return jsonify({
            "success": False,
            "message": message
        }), 400

    record_audit(
        "USER_CREATED",
        f"Created user: {email} with role {role}"
    )

    return jsonify({
        "success": True,
        "message": message
    }), 201
@app.route("/api/audit-logs", methods=["GET"])
@login_required
@roles_required("Admin")
def api_audit_logs():

    logs = get_audit_logs()

    return jsonify({
        "success": True,
        "logs": logs
    })

# ======================================================
# CYBERSHIELD - LIVE NETWORK MONITORING API
# ======================================================


@app.route("/api/network-monitor/status", methods=["GET"])
@login_required
def network_monitor_status():

    stats = get_network_packet_statistics()
    packets = get_network_packets(5000)

    total_bytes = sum(
        int(p.get("packet_size") or 0) for p in packets
    )

    top_ports = {}

    for packet in packets:
        port = packet.get("destination_port")
        if port is not None:
            port = str(port)
            top_ports[port] = top_ports.get(port, 0) + 1

    top_ports = dict(
        sorted(top_ports.items(), key=lambda x: x[1], reverse=True)[:10]
    )

    return jsonify({
        "success": True,
        "status": {
            "running": sensor_state["running"],
            "total_packets": stats["total_packets"],
            "total_bytes": total_bytes,
            "protocols": stats["protocols"],
            "top_sources": stats["top_sources"],
            "top_ports": top_ports
        }
    })


@app.route("/api/network-monitor/start", methods=["POST"])
@login_required
@roles_required("Admin", "Security Analyst")
def start_network_monitor():

    sensor_state["command"] = "start"

    record_audit("NETWORK_MONITOR_STARTED", "Remote sensor start requested")

    return jsonify({
        "success": True,
        "message": "Start command sent to remote sensor"
    })


@app.route("/api/network-monitor/stop", methods=["POST"])
@login_required
@roles_required("Admin", "Security Analyst")
def stop_network_monitor():

    sensor_state["command"] = "stop"

    record_audit("NETWORK_MONITOR_STOPPED", "Remote sensor stop requested")

    return jsonify({
        "success": True,
        "message": "Stop command sent to remote sensor"
    })


@app.route("/api/network-monitor/events", methods=["GET"])
@login_required
def network_monitor_events():

    try:
        limit = int(request.args.get("limit", 100))
        limit = max(1, min(limit, 500))
    except (TypeError, ValueError):
        limit = 100

    return jsonify({
        "success": True,
        "events": get_network_packets(limit)
    })


if __name__ == "__main__":

    print("======================================")
    print("       CYBERSHIELD SECURITY SYSTEM")
    print("======================================")
    print("Backend starting...")
    print("Dashboard: http://127.0.0.1:5001")
    print("======================================")

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True,
        use_reloader=False
    )
