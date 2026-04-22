"""Tests for log parsers."""

import tempfile
from pathlib import Path
from datetime import datetime

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from security_log_analyzer.ssh_parser import SSHParser
from security_log_analyzer.apache_parser import ApacheParser
from security_log_analyzer.syslog_parser import SyslogParser


SSH_SAMPLE = """\
Jan 15 03:12:44 server sshd[1234]: Failed password for root from 192.168.1.1 port 22 ssh2
Jan 15 03:12:45 server sshd[1234]: Accepted password for alice from 10.0.0.5 port 54321 ssh2
Jan 15 03:12:46 server sshd[5678]: Invalid user admin from 203.0.113.42 port 11111
Jan 15 03:12:47 server sshd[9999]: Some unrelated log line that should be skipped
"""

APACHE_SAMPLE = """\
192.168.1.1 - frank [10/Oct/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
10.0.0.5 - - [10/Oct/2024:13:55:37 +0000] "POST /login HTTP/1.1" 401 150 "-" "curl/7.68.0"
185.220.101.45 - - [10/Oct/2024:13:55:38 +0000] "GET /.env HTTP/1.1" 404 120 "-" "python-requests/2.28"
"""

SYSLOG_SAMPLE = """\
Jan 15 09:00:01 myhost CRON[1234]: (root) CMD (run-parts /etc/cron.hourly)
Jan 15 09:01:23 myhost kernel[0]: Out of memory: Kill process 5678
"""


class TestSSHParser:
    def setup_method(self):
        self.parser = SSHParser()

    def _write_tmp(self, content: str) -> Path:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        tmp.write(content)
        tmp.flush()
        return Path(tmp.name)

    def test_parses_failed_login(self):
        f = self._write_tmp(SSH_SAMPLE)
        entries = self.parser.parse(f)
        failed = [e for e in entries if e["event_type"] == "failed_login"]
        assert len(failed) == 1
        assert failed[0]["ip"] == "192.168.1.1"
        assert failed[0]["username"] == "root"
        assert failed[0]["port"] == 22

    def test_parses_successful_login(self):
        f = self._write_tmp(SSH_SAMPLE)
        entries = self.parser.parse(f)
        success = [e for e in entries if e["event_type"] == "successful_login"]
        assert len(success) == 1
        assert success[0]["username"] == "alice"
        assert success[0]["ip"] == "10.0.0.5"

    def test_parses_invalid_user(self):
        f = self._write_tmp(SSH_SAMPLE)
        entries = self.parser.parse(f)
        invalid = [e for e in entries if e["event_type"] == "invalid_user"]
        assert len(invalid) == 1
        assert invalid[0]["username"] == "admin"
        assert invalid[0]["ip"] == "203.0.113.42"

    def test_skips_unrelated_lines(self):
        f = self._write_tmp(SSH_SAMPLE)
        entries = self.parser.parse(f)
        assert len(entries) == 3  # 4th line should be skipped

    def test_timestamp_parsed(self):
        f = self._write_tmp(SSH_SAMPLE)
        entries = self.parser.parse(f)
        for e in entries:
            assert isinstance(e["timestamp"], datetime)

    def test_empty_file(self):
        f = self._write_tmp("")
        entries = self.parser.parse(f)
        assert entries == []


class TestApacheParser:
    def setup_method(self):
        self.parser = ApacheParser()

    def _write_tmp(self, content: str) -> Path:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        tmp.write(content)
        tmp.flush()
        return Path(tmp.name)

    def test_parses_requests(self):
        f = self._write_tmp(APACHE_SAMPLE)
        entries = self.parser.parse(f)
        assert len(entries) == 3

    def test_parses_status_codes(self):
        f = self._write_tmp(APACHE_SAMPLE)
        entries = self.parser.parse(f)
        statuses = [e["status"] for e in entries]
        assert 200 in statuses
        assert 401 in statuses
        assert 404 in statuses

    def test_parses_ip(self):
        f = self._write_tmp(APACHE_SAMPLE)
        entries = self.parser.parse(f)
        assert entries[0]["ip"] == "192.168.1.1"

    def test_parses_method_and_path(self):
        f = self._write_tmp(APACHE_SAMPLE)
        entries = self.parser.parse(f)
        assert entries[0]["method"] == "GET"
        assert entries[0]["path"] == "/index.html"

    def test_empty_file(self):
        f = self._write_tmp("")
        entries = self.parser.parse(f)
        assert entries == []


class TestSyslogParser:
    def setup_method(self):
        self.parser = SyslogParser()

    def _write_tmp(self, content: str) -> Path:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        tmp.write(content)
        tmp.flush()
        return Path(tmp.name)

    def test_parses_entries(self):
        f = self._write_tmp(SYSLOG_SAMPLE)
        entries = self.parser.parse(f)
        assert len(entries) == 2

    def test_parses_host_and_process(self):
        f = self._write_tmp(SYSLOG_SAMPLE)
        entries = self.parser.parse(f)
        assert entries[0]["host"] == "myhost"
        assert entries[0]["process"] == "CRON"

    def test_parses_message(self):
        f = self._write_tmp(SYSLOG_SAMPLE)
        entries = self.parser.parse(f)
        assert "run-parts" in entries[0]["message"]
