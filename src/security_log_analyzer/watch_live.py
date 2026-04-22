#!/usr/bin/env python3
"""
Real-time log monitoring script.

Watches one or more log files for new entries and runs threat detectors
on each new batch, printing colored alerts to the terminal.

Usage:
    python scripts/watch_live.py --file /var/log/auth.log --format ssh
    python scripts/watch_live.py --file /var/log/nginx/access.log --format apache --interval 3
"""

import time
import argparse
from pathlib import Path
from datetime import datetime

from .ssh_parser import SSHParser
from .apache_parser import ApacheParser
from .syslog_parser import SyslogParser
from .brute_force import BruteForceDetector
from .anomaly import AnomalyDetector
from .port_scan import PortScanDetector
from .logger import Logger

PARSERS = {
    "ssh": SSHParser,
    "apache": ApacheParser,
    "nginx": ApacheParser,
    "syslog": SyslogParser,
}

SEV_COLORS = {
    "critical": "\033[1;31m",   # bold red
    "high": "\033[1;33m",       # bold yellow
    "medium": "\033[1;35m",     # bold magenta
    "low": "\033[1;34m",        # bold blue
}
RESET = "\033[0m"
ICONS = {"critical": "🚨", "high": "⚠️ ", "medium": "🔶", "low": "ℹ️ "}


def print_threat(threat: dict):
    sev = threat.get("severity", "low")
    color = SEV_COLORS.get(sev, "")
    icon = ICONS.get(sev, "•")
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {icon}  {color}{sev.upper():<10}{RESET} {threat['message']}")


def watch(filepath: Path, fmt: str, interval: int, log: Logger):
    parser = PARSERS[fmt]()
    detectors = [
        BruteForceDetector(threshold=5, window_seconds=120),
        AnomalyDetector(),
        PortScanDetector(path_threshold=20, conn_threshold=30, window_seconds=60),
    ]

    seen_count = 0
    alert_count = 0

    log.info(f"Watching: {filepath}  (format={fmt}, interval={interval}s)")
    log.info("Press Ctrl+C to stop.\n")

    try:
        while True:
            if not filepath.exists():
                log.warning(f"File not found: {filepath} — retrying...")
                time.sleep(interval)
                continue

            all_entries = parser.parse(filepath)
            new_entries = all_entries[seen_count:]

            if new_entries:
                log.info(f"+{len(new_entries)} new entries (total={len(all_entries)})")
                seen_count = len(all_entries)

                for detector in detectors:
                    threats = detector.detect(new_entries)
                    for t in threats:
                        print_threat(t)
                        alert_count += 1

            time.sleep(interval)

    except KeyboardInterrupt:
        print()
        log.info(f"Monitoring stopped. Alerts fired: {alert_count}")


def main():
    parser = argparse.ArgumentParser(description="Real-time log monitor")
    parser.add_argument("--file", "-f", required=True, help="Log file to monitor")
    parser.add_argument("--format", "-t", default="ssh",
                        choices=["ssh", "apache", "nginx", "syslog"],
                        help="Log format")
    parser.add_argument("--interval", "-i", type=int, default=5,
                        help="Poll interval in seconds (default: 5)")
    args = parser.parse_args()

    log = Logger()
    filepath = Path(args.file)
    watch(filepath, args.format, args.interval, log)


if __name__ == "__main__":
    main()
