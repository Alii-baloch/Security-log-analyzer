"""Anomaly detector: after-hours logins, excessive 404s, scanner patterns."""
from collections import defaultdict
from typing import List, Dict


BUSINESS_HOURS = range(7, 20)  # 7am–8pm
SENSITIVE_USERS = {"root", "admin", "administrator", "superuser", "sa"}
SCANNER_PATHS = [".env", "wp-admin", "phpMyAdmin", ".git", "/.well-known", "cgi-bin", "shell.php"]


class AnomalyDetector:
    def detect(self, entries: List[Dict]) -> List[Dict]:
        threats = []
        threats.extend(self._after_hours(entries))
        threats.extend(self._excessive_404(entries))
        threats.extend(self._scanner_paths(entries))
        threats.extend(self._root_login_attempt(entries))
        return threats

    def _after_hours(self, entries: List[Dict]) -> List[Dict]:
        threats = []
        seen = set()
        for e in entries:
            if e.get("event_type") != "successful_login":
                continue
            hour = e["timestamp"].hour
            user = (e.get("username") or "").lower()
            ip = e.get("ip", "unknown")
            key = (user, ip, hour)

            if hour not in BUSINESS_HOURS and key not in seen:
                seen.add(key)
                severity = "high" if user in SENSITIVE_USERS else "medium"
                threats.append({
                    "type": "after_hours_login",
                    "severity": severity,
                    "ip": ip,
                    "message": (
                        f"Unusual login hours: {user}@{ip} "
                        f"at {e['timestamp'].strftime('%H:%M')} UTC"
                    ),
                })
        return threats

    def _excessive_404(self, entries: List[Dict]) -> List[Dict]:
        ip_404: Dict[str, int] = defaultdict(int)
        for e in entries:
            if e.get("event_type") == "http_request" and e.get("status") == 404:
                ip = e.get("ip", "")
                if ip:
                    ip_404[ip] += 1

        threats = []
        for ip, count in ip_404.items():
            if count >= 50:
                threats.append({
                    "type": "excessive_404",
                    "severity": "medium" if count < 200 else "high",
                    "ip": ip,
                    "count": count,
                    "message": f"Excessive 404 errors: {ip} triggered {count} not-found responses (possible scanner)",
                })
        return threats

    def _scanner_paths(self, entries: List[Dict]) -> List[Dict]:
        ip_hits: Dict[str, list] = defaultdict(list)
        for e in entries:
            if e.get("event_type") == "http_request":
                path = e.get("path", "")
                for sp in SCANNER_PATHS:
                    if sp in path:
                        ip_hits[e.get("ip", "unknown")].append(path)

        threats = []
        for ip, paths in ip_hits.items():
            if len(paths) >= 3:
                threats.append({
                    "type": "web_scanner",
                    "severity": "high",
                    "ip": ip,
                    "paths": list(set(paths))[:10],
                    "message": f"Web scanner detected: {ip} probed {len(set(paths))} sensitive paths",
                })
        return threats

    def _root_login_attempt(self, entries: List[Dict]) -> List[Dict]:
        seen_ips = set()
        threats = []
        for e in entries:
            if e.get("event_type") in ("failed_login", "invalid_user"):
                user = (e.get("username") or "").lower()
                ip = e.get("ip", "unknown")
                if user in SENSITIVE_USERS and ip not in seen_ips:
                    seen_ips.add(ip)
                    threats.append({
                        "type": "privileged_account_attack",
                        "severity": "high",
                        "ip": ip,
                        "username": user,
                        "message": f"Privileged account attack: {user} targeted from {ip}",
                    })
        return threats
