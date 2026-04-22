"""Tests for reporters."""
import json
import tempfile
from pathlib import Path
from datetime import datetime
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from security_log_analyzer.html_reporter import HTMLReporter
from security_log_analyzer.json_reporter import JSONReporter
from security_log_analyzer.csv_reporter import CSVReporter


def sample_entries():
    return [
        {"event_type": "failed_login", "ip": "1.2.3.4", "username": "root",
         "timestamp": datetime.now(), "raw": "line1"},
        {"event_type": "successful_login", "ip": "10.0.0.5", "username": "alice",
         "timestamp": datetime.now(), "raw": "line2"},
    ]


def sample_threats():
    return [
        {"type": "brute_force", "severity": "critical", "ip": "1.2.3.4",
         "count": 500, "message": "Brute force from 1.2.3.4"},
        {"type": "after_hours_login", "severity": "medium", "ip": "9.9.9.9",
         "message": "After hours login from 9.9.9.9"},
    ]


def sample_ip_summary():
    return {
        "unique_ips": 2,
        "total_events": 10,
        "top_ips": [
            {"ip": "1.2.3.4", "total": 8, "failed_logins": 7, "successful_logins": 1,
             "invalid_users": 0, "http_requests": 0, "usernames": ["root"],
             "first_seen": datetime.now(), "last_seen": datetime.now()},
        ],
    }


class TestHTMLReporter:
    def test_generates_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = HTMLReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), sample_threats(), sample_ip_summary())
            assert out.exists()
            assert out.suffix == ".html"

    def test_html_contains_threats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = HTMLReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), sample_threats(), sample_ip_summary())
            content = out.read_text()
            assert "1.2.3.4" in content
            assert "CRITICAL" in content

    def test_html_no_threats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = HTMLReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), [], sample_ip_summary())
            content = out.read_text()
            assert "No threats detected" in content


class TestJSONReporter:
    def test_generates_valid_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = JSONReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), sample_threats(), sample_ip_summary())
            assert out.exists()
            data = json.loads(out.read_text())
            assert "meta" in data
            assert "threats" in data
            assert data["meta"]["total_threats"] == 2

    def test_json_threat_content(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = JSONReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), sample_threats(), sample_ip_summary())
            data = json.loads(out.read_text())
            ips = [t["ip"] for t in data["threats"]]
            assert "1.2.3.4" in ips


class TestCSVReporter:
    def test_generates_csv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = CSVReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), sample_threats(), sample_ip_summary())
            assert out.exists()
            assert out.suffix == ".csv"
            lines = out.read_text().strip().splitlines()
            assert lines[0].startswith("severity")
            assert len(lines) == 3  # header + 2 threats

    def test_csv_empty_threats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reporter = CSVReporter(Path(tmpdir))
            out = reporter.generate(sample_entries(), [], sample_ip_summary())
            lines = out.read_text().strip().splitlines()
            assert len(lines) == 1  # header only
