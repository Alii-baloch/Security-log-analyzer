"""Parser for Apache/Nginx Combined Log Format."""
import re
from pathlib import Path
from typing import List, Dict
from datetime import datetime
from .base_parser import BaseParser

# 192.168.1.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
COMBINED_RE = re.compile(
    r'([\d.]+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d+)\s+(\d+|-)'
    r'(?:\s+"([^"]*)"\s+"([^"]*)")?'
)

def _parse_ts(raw: str) -> datetime:
    try:
        return datetime.strptime(raw[:20], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return datetime.now()


class ApacheParser(BaseParser):
    def parse(self, filepath: Path) -> List[Dict]:
        entries = []
        for line in self._safe_read(filepath):
            line = line.strip()
            m = COMBINED_RE.match(line)
            if not m:
                continue
            status = int(m.group(7))
            entries.append({
                "timestamp": _parse_ts(m.group(3)),
                "ip": m.group(1),
                "username": m.group(2),
                "method": m.group(4),
                "path": m.group(5),
                "protocol": m.group(6),
                "status": status,
                "bytes": int(m.group(8)) if m.group(8) != "-" else 0,
                "referer": m.group(9) or "",
                "user_agent": m.group(10) or "",
                "event_type": "http_request",
                "raw": line,
            })
        return entries
