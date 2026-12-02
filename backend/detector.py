
from collections import defaultdict
from datetime import datetime


# ==============================
# CYBERSHIELD THREAT RULES
# ==============================

FAILED_LOGIN_THRESHOLD = 5
PORT_SCAN_THRESHOLD = 5
SUSPICIOUS_LOGIN_THRESHOLD = 3


def create_alert(ip, threat, severity, details):
    return {
        "ip_address": ip,
        "threat": threat,
        "severity": severity,
        "details": details,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }


def detect_threats(events):
    alerts = []

    failed_attempts = defaultdict(int)
    attempted_ports = defaultdict(set)
    failed_before_success = defaultdict(int)

    detected_bruteforce = set()
    detected_port_scan = set()
    detected_suspicious_login = set()
    detected_privilege_escalation = set()

    # =================================
    # ANALYZE SECURITY EVENTS
    # =================================

    for event in events:
        ip = event.get("ip_address", "Unknown")
        status = str(event.get("status", "")).lower()

        # 1. BRUTE-FORCE DETECTION
        if status == "failed":
            failed_attempts[ip] += 1

        # 2. PORT SCANNING DETECTION
        port = event.get("destination_port")

        if port is not None:
            attempted_ports[ip].add(str(port))

        # 3. SUSPICIOUS LOGIN DETECTION
        if status == "failed":
            failed_before_success[ip] += 1

        elif status == "success":
            if failed_before_success[ip] >= SUSPICIOUS_LOGIN_THRESHOLD:
                if ip not in detected_suspicious_login:
                    alerts.append(create_alert(
                        ip,
                        "Suspicious Login After Multiple Failures",
                        "High",
                        f"Successful login after {failed_before_success[ip]} failed attempts"
                    ))
                    detected_suspicious_login.add(ip)

            failed_before_success[ip] = 0

        # 4. PRIVILEGE ESCALATION DETECTION
        action = str(event.get("action", "")).lower()
        event_type = str(event.get("event_type", "")).lower()
        target_role = str(event.get("target_role", "")).lower()

        escalation_indicators = {
            "privilege_escalation",
            "role_change",
            "admin_access"
        }

        if (
            action in escalation_indicators
            or event_type in escalation_indicators
            or target_role == "admin"
        ):
            if ip not in detected_privilege_escalation:
                alerts.append(create_alert(
                    ip,
                    "Possible Privilege Escalation",
                    "Critical",
                    "An event involving elevated administrative privileges was detected"
                ))
                detected_privilege_escalation.add(ip)

    # =================================
    # GENERATE BRUTE-FORCE ALERTS
    # =================================

    for ip, count in failed_attempts.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            alerts.append(create_alert(
                ip,
                "Possible Brute-Force Attack",
                "High",
                f"{count} failed login attempts detected"
            ))

    # =================================
    # GENERATE PORT SCAN ALERTS
    # =================================

    for ip, ports in attempted_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alerts.append(create_alert(
                ip,
                "Possible Port Scanning Activity",
                "High",
                f"Attempts detected across {len(ports)} different destination ports"
            ))

    return alerts
