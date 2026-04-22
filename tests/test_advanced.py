"""Tests for port scan detector and session analyzer."""
import sys
from pathlib import Path
from datetime import datetime, timedelta
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from security_log_analyzer.port_scan import PortScanDetector
from security_log_analyzer.session_analyzer import SessionAnalyzer


def make_http(ip, path, timestamp=None, status=200):
    return {
        "event_type": "http_request",
        "ip": ip,
        "path": path,
        "status": status,
        "timestamp": timestamp or datetime.now(),
        "username": None,
        "raw": "",
    }


def make_auth(ip, username, event_type, timestamp=None):
    return {
        "event_type": event_type,
        "ip": ip,
        "username": username,
        "timestamp": timestamp or datetime.now(),
        "raw": "",
    }


class TestPortScanDetector(unittest.TestCase):
    def setUp(self):
        self.detector = PortScanDetector(path_threshold=5, conn_threshold=10, window_seconds=60)

    def test_detects_web_path_scan(self):
        base = datetime.now()
        entries = [
            make_http("1.2.3.4", f"/path{i}", timestamp=base + timedelta(seconds=i))
            for i in range(20)
        ]
        threats = self.detector.detect(entries)
        scans = [t for t in threats if t["type"] == "web_path_scan"]
        self.assertTrue(len(scans) > 0)
        self.assertEqual(scans[0]["ip"], "1.2.3.4")

    def test_no_scan_low_distinct_paths(self):
        base = datetime.now()
        entries = [
            make_http("5.6.7.8", "/index.html", timestamp=base + timedelta(seconds=i))
            for i in range(50)
        ]
        threats = self.detector.detect(entries)
        scans = [t for t in threats if t["type"] == "web_path_scan" and t["ip"] == "5.6.7.8"]
        self.assertEqual(len(scans), 0)

    def test_detects_rapid_connection_burst(self):
        base = datetime.now()
        entries = [
            make_auth("9.9.9.9", "root", "failed_login", timestamp=base + timedelta(seconds=i * 0.5))
            for i in range(30)
        ]
        threats = self.detector.detect(entries)
        bursts = [t for t in threats if t["type"] == "rapid_connection_burst"]
        self.assertTrue(len(bursts) > 0)

    def test_empty_entries(self):
        threats = self.detector.detect([])
        self.assertEqual(threats, [])

    def test_different_ips_tracked_independently(self):
        base = datetime.now()
        safe_entries = [
            make_http("10.0.0.1", f"/path{i}", timestamp=base + timedelta(seconds=i))
            for i in range(3)
        ]
        attack_entries = [
            make_http("6.6.6.6", f"/scan{i}", timestamp=base + timedelta(seconds=i))
            for i in range(20)
        ]
        threats = self.detector.detect(safe_entries + attack_entries)
        attacker_threats = [t for t in threats if t["ip"] == "6.6.6.6"]
        safe_threats = [t for t in threats if t["ip"] == "10.0.0.1"]
        self.assertTrue(len(attacker_threats) > 0)
        self.assertEqual(len(safe_threats), 0)


class TestSessionAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = SessionAnalyzer()

    def test_builds_sessions(self):
        base = datetime.now()
        entries = [
            make_auth("1.1.1.1", "alice", "failed_login", base),
            make_auth("1.1.1.1", "alice", "failed_login", base + timedelta(seconds=10)),
            make_auth("1.1.1.1", "alice", "successful_login", base + timedelta(seconds=20)),
        ]
        result = self.analyzer.analyze(entries)
        self.assertGreater(result["total_sessions"], 0)
        sessions = result["sessions"]
        alice_sessions = [s for s in sessions if s["username"] == "alice"]
        self.assertTrue(len(alice_sessions) > 0)
        self.assertEqual(alice_sessions[0]["failed_logins"], 2)
        self.assertEqual(alice_sessions[0]["successful_logins"], 1)

    def test_detects_multi_ip_user(self):
        base = datetime.now()
        entries = [
            make_auth("1.1.1.1", "bob", "successful_login", base),
            make_auth("2.2.2.2", "bob", "successful_login", base + timedelta(minutes=5)),
            make_auth("3.3.3.3", "bob", "successful_login", base + timedelta(minutes=10)),
        ]
        result = self.analyzer.analyze(entries)
        self.assertIn("bob", result["multi_ip_users"])
        self.assertEqual(len(result["multi_ip_users"]["bob"]), 3)

    def test_detects_suspicious_high_failure_ratio(self):
        base = datetime.now()
        entries = [
            make_auth("1.2.3.4", "carol", "failed_login", base + timedelta(seconds=i))
            for i in range(19)
        ]
        entries.append(make_auth("1.2.3.4", "carol", "successful_login", base + timedelta(seconds=20)))
        result = self.analyzer.analyze(entries)
        suspicious = [a for a in result["suspicious_accounts"] if a["username"] == "carol"]
        self.assertTrue(len(suspicious) > 0)
        self.assertGreaterEqual(suspicious[0]["failure_ratio"], 0.9)

    def test_anomalies_surfaced_from_multi_ip(self):
        base = datetime.now()
        entries = [
            make_auth(f"{i}.0.0.1", "hacked_user", "successful_login", base + timedelta(minutes=i))
            for i in range(1, 5)
        ]
        result = self.analyzer.analyze(entries)
        multi_ip_anomalies = [a for a in result["anomalies"] if a["type"] == "multi_ip_user"]
        self.assertTrue(len(multi_ip_anomalies) > 0)

    def test_empty_entries(self):
        result = self.analyzer.analyze([])
        self.assertEqual(result["total_sessions"], 0)
        self.assertEqual(result["multi_ip_users"], {})
        self.assertEqual(result["anomalies"], [])


if __name__ == "__main__":
    unittest.main()
