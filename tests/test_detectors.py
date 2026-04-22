"""Tests for threat detectors."""

from datetime import datetime, timedelta
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from security_log_analyzer.brute_force import BruteForceDetector
from security_log_analyzer.anomaly import AnomalyDetector


def make_entry(event_type, ip, username=None, timestamp=None, status=None, path=None):
    return {
        "event_type": event_type,
        "ip": ip,
        "username": username or "testuser",
        "timestamp": timestamp or datetime.now(),
        "status": status,
        "path": path or "/",
        "raw": "",
    }


class TestBruteForceDetector:
    def setup_method(self):
        self.detector = BruteForceDetector(threshold=5, window_seconds=60)

    def test_detects_brute_force(self):
        base = datetime.now()
        entries = [
            make_entry("failed_login", "1.2.3.4", timestamp=base + timedelta(seconds=i))
            for i in range(20)
        ]
        threats = self.detector.detect(entries)
        assert any(t["type"] == "brute_force" for t in threats)
        assert any(t["ip"] == "1.2.3.4" for t in threats)

    def test_no_false_positive_low_count(self):
        base = datetime.now()
        entries = [
            make_entry("failed_login", "5.6.7.8", timestamp=base + timedelta(seconds=i))
            for i in range(3)
        ]
        threats = self.detector.detect(entries)
        brute = [t for t in threats if t["ip"] == "5.6.7.8"]
        assert len(brute) == 0

    def test_detects_credential_stuffing(self):
        base = datetime.now()
        entries = [
            make_entry("failed_login", "9.9.9.9", username=f"user{i}",
                       timestamp=base + timedelta(seconds=i))
            for i in range(20)
        ]
        threats = self.detector.detect(entries)
        stuffing = [t for t in threats if t.get("type") == "credential_stuffing"]
        assert len(stuffing) > 0

    def test_escalates_severity_on_successful_login(self):
        base = datetime.now()
        entries = [
            make_entry("failed_login", "1.1.1.1", timestamp=base + timedelta(seconds=i))
            for i in range(20)
        ]
        entries.append(make_entry("successful_login", "1.1.1.1", timestamp=base + timedelta(seconds=25)))
        threats = self.detector.detect(entries)
        matching = [t for t in threats if t["ip"] == "1.1.1.1"]
        assert any(t["severity"] == "critical" for t in matching)

    def test_multiple_ips_tracked_independently(self):
        base = datetime.now()
        entries = []
        for i in range(20):
            entries.append(make_entry("failed_login", "10.0.0.1", timestamp=base + timedelta(seconds=i)))
        for i in range(2):
            entries.append(make_entry("failed_login", "10.0.0.2", timestamp=base + timedelta(seconds=i)))

        threats = self.detector.detect(entries)
        flagged_ips = {t["ip"] for t in threats}
        assert "10.0.0.1" in flagged_ips
        assert "10.0.0.2" not in flagged_ips

    def test_empty_entries(self):
        threats = self.detector.detect([])
        assert threats == []


class TestAnomalyDetector:
    def setup_method(self):
        self.detector = AnomalyDetector()

    def test_detects_after_hours_login(self):
        night_time = datetime.now().replace(hour=3, minute=0, second=0)
        entries = [make_entry("successful_login", "2.3.4.5", username="alice", timestamp=night_time)]
        threats = self.detector.detect(entries)
        after_hours = [t for t in threats if t["type"] == "after_hours_login"]
        assert len(after_hours) > 0

    def test_no_alert_during_business_hours(self):
        day_time = datetime.now().replace(hour=10, minute=0, second=0)
        entries = [make_entry("successful_login", "2.3.4.5", username="alice", timestamp=day_time)]
        threats = self.detector.detect(entries)
        after_hours = [t for t in threats if t["type"] == "after_hours_login"]
        assert len(after_hours) == 0

    def test_detects_excessive_404(self):
        entries = [
            make_entry("http_request", "3.3.3.3", status=404, path=f"/missing{i}")
            for i in range(100)
        ]
        threats = self.detector.detect(entries)
        flood = [t for t in threats if t["type"] == "excessive_404"]
        assert len(flood) > 0
        assert flood[0]["ip"] == "3.3.3.3"

    def test_no_404_alert_below_threshold(self):
        entries = [
            make_entry("http_request", "4.4.4.4", status=404, path=f"/missing{i}")
            for i in range(10)
        ]
        threats = self.detector.detect(entries)
        flood = [t for t in threats if t["type"] == "excessive_404" and t["ip"] == "4.4.4.4"]
        assert len(flood) == 0

    def test_detects_scanner_paths(self):
        entries = [
            make_entry("http_request", "5.5.5.5", path="/.env"),
            make_entry("http_request", "5.5.5.5", path="/wp-admin/"),
            make_entry("http_request", "5.5.5.5", path="/phpMyAdmin/"),
            make_entry("http_request", "5.5.5.5", path="/.git/config"),
        ]
        threats = self.detector.detect(entries)
        scanner = [t for t in threats if t["type"] == "web_scanner"]
        assert len(scanner) > 0

    def test_detects_root_login_attempt(self):
        entries = [make_entry("failed_login", "6.6.6.6", username="root")]
        threats = self.detector.detect(entries)
        root = [t for t in threats if t["type"] == "privileged_account_attack"]
        assert len(root) > 0

    def test_empty_entries(self):
        threats = self.detector.detect([])
        assert threats == []
