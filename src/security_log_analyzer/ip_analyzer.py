"""IP frequency and summary analyzer."""
from collections import Counter
from typing import List, Dict


class IPAnalyzer:
    def summarize(self, entries: List[Dict]) -> Dict:
        ip_events: Dict[str, Dict] = {}

        for e in entries:
            ip = e.get("ip")
            if not ip:
                continue
            if ip not in ip_events:
                ip_events[ip] = {
                    "ip": ip,
                    "total": 0,
                    "failed_logins": 0,
                    "successful_logins": 0,
                    "invalid_users": 0,
                    "http_requests": 0,
                    "usernames": set(),
                    "first_seen": e["timestamp"],
                    "last_seen": e["timestamp"],
                }
            stats = ip_events[ip]
            stats["total"] += 1
            evt = e.get("event_type", "")
            if evt == "failed_login":
                stats["failed_logins"] += 1
            elif evt == "successful_login":
                stats["successful_logins"] += 1
            elif evt == "invalid_user":
                stats["invalid_users"] += 1
            elif evt == "http_request":
                stats["http_requests"] += 1

            if e.get("username"):
                stats["usernames"].add(e["username"])

            if e["timestamp"] < stats["first_seen"]:
                stats["first_seen"] = e["timestamp"]
            if e["timestamp"] > stats["last_seen"]:
                stats["last_seen"] = e["timestamp"]

        # Convert sets to lists for serialization
        for ip_data in ip_events.values():
            ip_data["usernames"] = list(ip_data["usernames"])

        top_ips = sorted(ip_events.values(), key=lambda x: x["total"], reverse=True)[:20]

        return {
            "unique_ips": len(ip_events),
            "top_ips": top_ips,
            "total_events": sum(v["total"] for v in ip_events.values()),
        }
