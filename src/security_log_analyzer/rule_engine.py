"""Custom YAML-based detection rule engine."""
from pathlib import Path
from typing import List, Dict
from collections import defaultdict

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


class RuleEngine:
    def __init__(self, rules_path: Path):
        self.rules = []
        if HAS_YAML and rules_path.exists():
            with open(rules_path) as f:
                data = yaml.safe_load(f)
                self.rules = data.get("rules", [])

    def detect(self, entries: List[Dict]) -> List[Dict]:
        threats = []
        for rule in self.rules:
            matched = self._apply_rule(rule, entries)
            threats.extend(matched)
        return threats

    def _apply_rule(self, rule: dict, entries: List[Dict]) -> List[Dict]:
        threats = []
        match_cfg = rule.get("match", {})
        threshold = rule.get("threshold", 1)
        ip_counts: Dict[str, int] = defaultdict(int)
        ip_events: Dict[str, list] = defaultdict(list)

        for e in entries:
            if self._entry_matches(e, match_cfg):
                ip = e.get("ip", "unknown")
                ip_counts[ip] += 1
                ip_events[ip].append(e)

        for ip, count in ip_counts.items():
            if count >= threshold:
                msg = rule.get("message", f"Rule '{rule['name']}' triggered").replace("{ip}", ip)
                threats.append({
                    "type": "custom_rule",
                    "rule_name": rule.get("name"),
                    "severity": rule.get("severity", "medium"),
                    "ip": ip,
                    "count": count,
                    "message": msg,
                })
        return threats

    def _entry_matches(self, entry: dict, match: dict) -> bool:
        for key, expected in match.items():
            if key == "hour_range":
                hour = entry.get("timestamp")
                if hour:
                    h = hour.hour
                    lo, hi = expected
                    if lo <= hi:
                        if not (lo <= h <= hi):
                            return False
                    else:  # wraps midnight
                        if not (h >= lo or h <= hi):
                            return False
            elif key == "field":
                continue
            elif key == "value":
                field = match.get("field")
                if field and str(entry.get(field, "")).lower() != str(expected).lower():
                    return False
            else:
                if str(entry.get(key, "")).lower() != str(expected).lower():
                    return False
        return True
