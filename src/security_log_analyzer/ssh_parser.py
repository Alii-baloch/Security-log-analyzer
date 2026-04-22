"""Parser for SSH auth.log / secure log files."""
import re
from pathlib import Path
from typing import List, Dict
from datetime import datetime
from .base_parser import BaseParser

# Examples:
# Jan 15 03:12:44 server sshd[1234]: Failed password for root from 192.168.1.1 port 22 ssh2
# Jan 15 03:12:44 server sshd[1234]: Accepted password for alice from 10.0.0.5 port 54321 ssh2
# Jan 15 03:12:44 server sshd[1234]: Invalid user admin from 192.168.1.100

FAILED_RE = re.compile(
    r"(\w{3}\s+\d+\s[\d:]+)\s+\S+\s+sshd\[(\d+)\]:\s+Failed\s+\w+\s+for\s+(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)"
)
ACCEPTED_RE = re.compile(
    r"(\w{3}\s+\d+\s[\d:]+)\s+\S+\s+sshd\[(\d+)\]:\s+Accepted\s+\w+\s+for\s+(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)"
)
INVALID_RE = re.compile(
    r"(\w{3}\s+\d+\s[\d:]+)\s+\S+\s+sshd\[(\d+)\]:\s+Invalid\s+user\s+(\S+)\s+from\s+([\d.]+)"
)
DISCONNECT_RE = re.compile(
    r"(\w{3}\s+\d+\s[\d:]+)\s+\S+\s+sshd\[(\d+)\]:\s+Disconnected\s+from\s+(?:invalid\s+user\s+\S+\s+)?([\d.]+)\s+port\s+(\d+)"
)


def _parse_ts(raw: str) -> datetime:
    try:
        return datetime.strptime(raw.strip() + f" {datetime.now().year}", "%b %d %H:%M:%S %Y")
    except ValueError:
        return datetime.now()


class SSHParser(BaseParser):
    def parse(self, filepath: Path) -> List[Dict]:
        entries = []
        for line in self._safe_read(filepath):
            line = line.strip()
            entry = None

            m = FAILED_RE.search(line)
            if m:
                entry = {
                    "timestamp": _parse_ts(m.group(1)),
                    "pid": m.group(2),
                    "event_type": "failed_login",
                    "username": m.group(3),
                    "ip": m.group(4),
                    "port": int(m.group(5)),
                    "raw": line,
                }

            if not entry:
                m = ACCEPTED_RE.search(line)
                if m:
                    entry = {
                        "timestamp": _parse_ts(m.group(1)),
                        "pid": m.group(2),
                        "event_type": "successful_login",
                        "username": m.group(3),
                        "ip": m.group(4),
                        "port": int(m.group(5)),
                        "raw": line,
                    }

            if not entry:
                m = INVALID_RE.search(line)
                if m:
                    entry = {
                        "timestamp": _parse_ts(m.group(1)),
                        "pid": m.group(2),
                        "event_type": "invalid_user",
                        "username": m.group(3),
                        "ip": m.group(4),
                        "port": None,
                        "raw": line,
                    }

            if entry:
                entries.append(entry)

        return entries
