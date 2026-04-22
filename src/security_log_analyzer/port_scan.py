"""
Port scan detector.

Works on Apache/Nginx access logs by detecting IPs that hit many distinct
paths in a short window (horizontal scan), and on auth logs by detecting
rapid sequential connection attempts across many ports.

For firewall/netflow logs (not yet parsed), the same sliding-window
approach applies to destination ports.
"""

from collections import defaultdict
from typing import List, Dict
from datetime import timedelta


class PortScanDetector:
    """
    Detects horizontal web scanning (many distinct paths per IP in a window)
    and rapid sequential probing behavior.

    For SSH/auth logs: flags IPs that open many connections in rapid succession.
    For HTTP logs: flags IPs that probe many distinct paths rapidly.
    """

    def __init__(
        self,
        path_threshold: int = 30,       # distinct paths before flagging
        conn_threshold: int = 50,        # connections before flagging
        window_seconds: int = 60,        # time window
    ):
        self.path_threshold = path_threshold
        self.conn_threshold = conn_threshold
        self.window = timedelta(seconds=window_seconds)

    def detect(self, entries: List[Dict]) -> List[Dict]:
        threats = []
        threats.extend(self._http_scan(entries))
        threats.extend(self._rapid_connection(entries))
        return threats

    # ------------------------------------------------------------------
    # HTTP path enumeration scan
    # ------------------------------------------------------------------
    def _http_scan(self, entries: List[Dict]) -> List[Dict]:
        """Flag IPs probing many distinct paths in a short window."""
        http = [e for e in entries if e.get("event_type") == "http_request"]
        if not http:
            return []

        # bucket by IP → sorted list of (timestamp, path)
        ip_activity: Dict[str, list] = defaultdict(list)
        for e in http:
            ip = e.get("ip")
            if ip:
                ip_activity[ip].append((e["timestamp"], e.get("path", "/")))

        threats = []
        for ip, activity in ip_activity.items():
            activity.sort(key=lambda x: x[0])
            max_paths = self._max_distinct_paths_in_window(activity)
            if max_paths >= self.path_threshold:
                severity = "critical" if max_paths > 100 else "high"
                threats.append({
                    "type": "web_path_scan",
                    "severity": severity,
                    "ip": ip,
                    "count": max_paths,
                    "message": (
                        f"Web path scan detected: {ip} probed {max_paths} distinct paths "
                        f"within {self.window.seconds}s"
                    ),
                })
        return threats

    def _max_distinct_paths_in_window(self, activity: list) -> int:
        """Sliding window: find max distinct paths seen in any window."""
        max_distinct = 0
        left = 0
        window_paths: Dict[str, int] = defaultdict(int)

        for right in range(len(activity)):
            ts_r, path_r = activity[right]
            window_paths[path_r] += 1

            # Shrink window from left
            while activity[right][0] - activity[left][0] > self.window:
                ts_l, path_l = activity[left]
                window_paths[path_l] -= 1
                if window_paths[path_l] == 0:
                    del window_paths[path_l]
                left += 1

            max_distinct = max(max_distinct, len(window_paths))

        return max_distinct

    # ------------------------------------------------------------------
    # Rapid connection bursts (SSH / generic)
    # ------------------------------------------------------------------
    def _rapid_connection(self, entries: List[Dict]) -> List[Dict]:
        """Flag IPs making many connections (any event) in a short window."""
        ip_times: Dict[str, list] = defaultdict(list)
        for e in entries:
            ip = e.get("ip")
            if ip:
                ip_times[ip].append(e["timestamp"])

        threats = []
        for ip, timestamps in ip_times.items():
            timestamps.sort()
            max_in_win = self._max_in_window(timestamps)
            if max_in_win >= self.conn_threshold:
                threats.append({
                    "type": "rapid_connection_burst",
                    "severity": "medium",
                    "ip": ip,
                    "count": max_in_win,
                    "message": (
                        f"Rapid connection burst: {ip} made {max_in_win} connections "
                        f"within {self.window.seconds}s"
                    ),
                })
        return threats

    def _max_in_window(self, sorted_ts: list) -> int:
        if not sorted_ts:
            return 0
        max_count, left = 0, 0
        for right in range(len(sorted_ts)):
            while sorted_ts[right] - sorted_ts[left] > self.window:
                left += 1
            max_count = max(max_count, right - left + 1)
        return max_count
