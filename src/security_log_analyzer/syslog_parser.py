"""Generic syslog parser."""
import re
from pathlib import Path
from typing import List, Dict
from datetime import datetime
from .base_parser import BaseParser

SYSLOG_RE = re.compile(
    r"(\w{3}\s+\d+\s[\d:]+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)"
)

def _parse_ts(raw: str) -> datetime:
    try:
        return datetime.strptime(raw.strip() + f" {datetime.now().year}", "%b %d %H:%M:%S %Y")
    except ValueError:
        return datetime.now()


class SyslogParser(BaseParser):
    def parse(self, filepath: Path) -> List[Dict]:
        entries = []
        for line in self._safe_read(filepath):
            line = line.strip()
            m = SYSLOG_RE.match(line)
            if not m:
                continue
            entries.append({
                "timestamp": _parse_ts(m.group(1)),
                "host": m.group(2),
                "process": m.group(3),
                "pid": m.group(4),
                "message": m.group(5),
                "event_type": "syslog",
                "ip": None,
                "username": None,
                "raw": line,
            })
        return entries
