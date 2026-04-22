"""Brute force and credential stuffing detector."""
from collections import defaultdict
from typing import List, Dict
from datetime import timedelta


class BruteForceDetector:
    """
    Detects brute force attacks by counting failed login attempts
    per IP within a sliding time window.
    """

    def __init__(self, threshold: int = 10, window_seconds: int = 300):
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    def detect(self, entries: List[Dict]) -> List[Dict]:
        threats = []

        # Group failed logins by IP
        ip_failures: Dict[str, list] = defaultdict(list)
        ip_usernames: Dict[str, set] = defaultdict(set)

        for e in entries:
            if e.get("event_type") in ("failed_login", "invalid_user"):
                ip = e.get("ip")
                if ip:
                    ip_failures[ip].append(e["timestamp"])
                    if e.get("username"):
                        ip_usernames[ip].add(e["username"])

        for ip, timestamps in ip_failures.items():
            timestamps.sort()
            # Sliding window check
            max_in_window = self._max_in_window(timestamps)
            total = len(timestamps)

            if max_in_window >= self.threshold:
                unique_users = len(ip_usernames[ip])
                # Credential stuffing: many different usernames
                is_stuffing = unique_users > 5

                threats.append({
                    "type": "credential_stuffing" if is_stuffing else "brute_force",
                    "severity": "critical" if max_in_window > 100 else "high",
                    "ip": ip,
                    "count": total,
                    "unique_usernames": unique_users,
                    "message": (
                        f"{'Credential stuffing' if is_stuffing else 'Brute force'} detected: "
                        f"{ip} ({max_in_window} failed logins in {self.window.seconds}s, "
                        f"{unique_users} unique usernames)"
                    ),
                    "usernames": list(ip_usernames[ip])[:10],
                })

        # Detect successful login after many failures (compromise indicator)
        successful_ips = {e["ip"] for e in entries if e.get("event_type") == "successful_login"}
        for threat in threats:
            if threat["ip"] in successful_ips:
                threat["severity"] = "critical"
                threat["message"] += " ⚡ ACCOUNT MAY BE COMPROMISED (login succeeded)"

        return threats

    def _max_in_window(self, sorted_timestamps: list) -> int:
        if not sorted_timestamps:
            return 0
        max_count = 0
        left = 0
        for right in range(len(sorted_timestamps)):
            while sorted_timestamps[right] - sorted_timestamps[left] > self.window:
                left += 1
            max_count = max(max_count, right - left + 1)
        return max_count
