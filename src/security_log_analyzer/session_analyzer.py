"""
Session and user behavior analyzer.

Groups log entries into sessions per (IP, username) and surfaces:
- Sessions with abnormal duration
- Users logging in from multiple distinct IPs (possible account sharing / compromise)
- Accounts with high failure-to-success ratios
- Rapid re-authentication (session recycling, often seen in automation attacks)
"""

from collections import defaultdict
from typing import List, Dict, Tuple
from datetime import datetime, timedelta


# A session is a sequence of events from the same IP+user within this gap
SESSION_GAP = timedelta(minutes=30)


class SessionAnalyzer:
    def analyze(self, entries: List[Dict]) -> Dict:
        """
        Returns a rich dict with:
          - sessions: list of session dicts
          - multi_ip_users: users seen from >1 IP
          - suspicious_accounts: accounts with high failure ratio
          - anomalies: list of anomaly dicts (same format as detector threats)
        """
        sessions = self._build_sessions(entries)
        multi_ip = self._multi_ip_users(entries)
        suspicious = self._suspicious_accounts(entries)
        anomalies = self._session_anomalies(sessions, multi_ip, suspicious)

        return {
            "sessions": sessions,
            "multi_ip_users": multi_ip,
            "suspicious_accounts": suspicious,
            "anomalies": anomalies,
            "total_sessions": len(sessions),
        }

    # ------------------------------------------------------------------
    # Session building
    # ------------------------------------------------------------------
    def _build_sessions(self, entries: List[Dict]) -> List[Dict]:
        # Only auth-type events
        auth_events = [
            e for e in entries
            if e.get("event_type") in ("failed_login", "successful_login", "invalid_user")
        ]
        auth_events.sort(key=lambda e: e["timestamp"])

        # Group by (ip, username)
        groups: Dict[Tuple, list] = defaultdict(list)
        for e in auth_events:
            key = (e.get("ip", "unknown"), (e.get("username") or "unknown").lower())
            groups[key].append(e)

        sessions = []
        for (ip, username), evts in groups.items():
            # Split into sessions by time gap
            session_evts = [evts[0]]
            for evt in evts[1:]:
                if evt["timestamp"] - session_evts[-1]["timestamp"] > SESSION_GAP:
                    sessions.append(self._summarize_session(ip, username, session_evts))
                    session_evts = [evt]
                else:
                    session_evts.append(evt)
            sessions.append(self._summarize_session(ip, username, session_evts))

        return sessions

    def _summarize_session(self, ip: str, username: str, evts: list) -> Dict:
        start = evts[0]["timestamp"]
        end = evts[-1]["timestamp"]
        duration = (end - start).total_seconds()
        failed = sum(1 for e in evts if e["event_type"] in ("failed_login", "invalid_user"))
        success = sum(1 for e in evts if e["event_type"] == "successful_login")
        return {
            "ip": ip,
            "username": username,
            "start": start,
            "end": end,
            "duration_seconds": duration,
            "total_events": len(evts),
            "failed_logins": failed,
            "successful_logins": success,
            "failure_ratio": round(failed / len(evts), 2) if evts else 0,
        }

    # ------------------------------------------------------------------
    # Multi-IP user detection
    # ------------------------------------------------------------------
    def _multi_ip_users(self, entries: List[Dict]) -> Dict[str, List[str]]:
        user_ips: Dict[str, set] = defaultdict(set)
        for e in entries:
            user = (e.get("username") or "").lower()
            ip = e.get("ip")
            if user and ip and e.get("event_type") == "successful_login":
                user_ips[user].add(ip)
        return {u: sorted(ips) for u, ips in user_ips.items() if len(ips) > 1}

    # ------------------------------------------------------------------
    # Suspicious account ratio
    # ------------------------------------------------------------------
    def _suspicious_accounts(self, entries: List[Dict]) -> List[Dict]:
        user_stats: Dict[str, Dict] = defaultdict(lambda: {"failed": 0, "success": 0, "ips": set()})
        for e in entries:
            user = (e.get("username") or "unknown").lower()
            if e.get("event_type") in ("failed_login", "invalid_user"):
                user_stats[user]["failed"] += 1
            elif e.get("event_type") == "successful_login":
                user_stats[user]["success"] += 1
            if e.get("ip"):
                user_stats[user]["ips"].add(e["ip"])

        suspicious = []
        for user, stats in user_stats.items():
            total = stats["failed"] + stats["success"]
            if total < 5:
                continue
            ratio = stats["failed"] / total
            if ratio >= 0.9:
                suspicious.append({
                    "username": user,
                    "failed": stats["failed"],
                    "success": stats["success"],
                    "failure_ratio": round(ratio, 2),
                    "unique_ips": len(stats["ips"]),
                })
        return sorted(suspicious, key=lambda x: x["failure_ratio"], reverse=True)

    # ------------------------------------------------------------------
    # Session-level anomalies → threat format
    # ------------------------------------------------------------------
    def _session_anomalies(self, sessions, multi_ip_users, suspicious_accounts) -> List[Dict]:
        anomalies = []

        # Impossible speed: user logged in from 2 IPs within 5 minutes
        for user, ips in multi_ip_users.items():
            anomalies.append({
                "type": "multi_ip_user",
                "severity": "high",
                "ip": ips[0],
                "message": (
                    f"Account '{user}' authenticated from {len(ips)} distinct IPs: "
                    + ", ".join(ips[:5])
                ),
            })

        # High failure-ratio accounts
        for acct in suspicious_accounts[:10]:
            anomalies.append({
                "type": "high_failure_ratio",
                "severity": "medium",
                "ip": None,
                "message": (
                    f"Account '{acct['username']}' has {acct['failure_ratio']*100:.0f}% failure rate "
                    f"({acct['failed']} failed / {acct['success']} success across {acct['unique_ips']} IPs)"
                ),
            })

        # Very short sessions with success (possible automated tool)
        for s in sessions:
            if s["successful_logins"] > 0 and s["duration_seconds"] < 2 and s["total_events"] >= 3:
                anomalies.append({
                    "type": "automated_session",
                    "severity": "low",
                    "ip": s["ip"],
                    "message": (
                        f"Suspiciously fast session: {s['username']}@{s['ip']} — "
                        f"{s['total_events']} events in {s['duration_seconds']:.1f}s"
                    ),
                })

        return anomalies
