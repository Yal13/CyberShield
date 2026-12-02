
import unittest

from backend.detector import detect_threats


class TestCyberShieldThreatDetection(unittest.TestCase):

    def test_brute_force_detection(self):
        events = [
            {"ip_address": "192.168.1.10", "status": "failed"}
            for _ in range(5)
        ]

        alerts = detect_threats(events)

        self.assertTrue(any(
            alert["threat"] == "Possible Brute-Force Attack"
            for alert in alerts
        ))

    def test_port_scanning_detection(self):
        ports = [21, 22, 80, 443, 3306]

        events = [
            {
                "ip_address": "10.0.0.20",
                "status": "attempt",
                "destination_port": port
            }
            for port in ports
        ]

        alerts = detect_threats(events)

        self.assertTrue(any(
            alert["threat"] == "Possible Port Scanning Activity"
            for alert in alerts
        ))

    def test_suspicious_login_detection(self):
        events = [
            {"ip_address": "10.0.0.10", "status": "failed"},
            {"ip_address": "10.0.0.10", "status": "failed"},
            {"ip_address": "10.0.0.10", "status": "failed"},
            {"ip_address": "10.0.0.10", "status": "success"}
        ]

        alerts = detect_threats(events)

        self.assertTrue(any(
            alert["threat"] == "Suspicious Login After Multiple Failures"
            for alert in alerts
        ))

    def test_privilege_escalation_detection(self):
        events = [
            {
                "ip_address": "10.0.0.30",
                "status": "success",
                "action": "admin_access"
            }
        ]

        alerts = detect_threats(events)

        self.assertTrue(any(
            alert["threat"] == "Possible Privilege Escalation"
            and alert["severity"] == "Critical"
            for alert in alerts
        ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
