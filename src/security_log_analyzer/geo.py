"""
GeoIP lookup utility.

Uses the free ip-api.com JSON endpoint (no API key required, rate-limited
to 45 req/min on the free tier). Results are cached in-memory for the
lifetime of the process.

Usage:
    from src.utils.geo import GeoLookup
    geo = GeoLookup()
    info = geo.lookup("8.8.8.8")
    # {'ip': '8.8.8.8', 'country': 'United States', 'country_code': 'US',
    #  'city': 'Mountain View', 'isp': 'Google LLC', 'org': 'Google LLC',
    #  'lat': 37.386, 'lon': -122.0838, 'proxy': False, 'hosting': True}

Set GEO_ENABLED=false or pass enabled=False to disable all lookups
(useful when running offline or in CI).
"""

import os
import time
import json
from typing import Dict, Optional

try:
    import urllib.request
    import urllib.error
    _HAS_URLLIB = True
except ImportError:
    _HAS_URLLIB = False

# Rate limit: ip-api free tier allows 45 req/min
_MIN_INTERVAL = 60 / 45  # ~1.33 seconds between requests

PRIVATE_RANGES = [
    ("10.", "Private"),
    ("172.16.", "Private"),
    ("172.17.", "Private"),
    ("172.18.", "Private"),
    ("172.19.", "Private"),
    ("172.20.", "Private"),
    ("172.21.", "Private"),
    ("172.22.", "Private"),
    ("172.23.", "Private"),
    ("172.24.", "Private"),
    ("172.25.", "Private"),
    ("172.26.", "Private"),
    ("172.27.", "Private"),
    ("172.28.", "Private"),
    ("172.29.", "Private"),
    ("172.30.", "Private"),
    ("172.31.", "Private"),
    ("192.168.", "Private"),
    ("127.", "Loopback"),
    ("::1", "Loopback"),
]

_UNKNOWN = {
    "ip": None,
    "country": "Unknown",
    "country_code": "??",
    "city": "Unknown",
    "isp": "Unknown",
    "org": "Unknown",
    "lat": 0.0,
    "lon": 0.0,
    "proxy": False,
    "hosting": False,
}


class GeoLookup:
    """
    Wraps ip-api.com with in-memory caching and rate limiting.
    Falls back gracefully if network is unavailable.
    """

    def __init__(self, enabled: Optional[bool] = None, timeout: int = 3):
        if enabled is None:
            enabled = os.environ.get("GEO_ENABLED", "true").lower() not in ("false", "0", "no")
        self.enabled = enabled and _HAS_URLLIB
        self.timeout = timeout
        self._cache: Dict[str, Dict] = {}
        self._last_request = 0.0

    def lookup(self, ip: str) -> Dict:
        """Return geo info for an IP. Returns _UNKNOWN on failure."""
        if not ip:
            return {**_UNKNOWN, "ip": ip}

        # Private/loopback ranges — skip API call
        for prefix, label in PRIVATE_RANGES:
            if ip.startswith(prefix):
                return {**_UNKNOWN, "ip": ip, "country": label, "country_code": "--"}

        if ip in self._cache:
            return self._cache[ip]

        if not self.enabled:
            result = {**_UNKNOWN, "ip": ip}
            self._cache[ip] = result
            return result

        result = self._fetch(ip)
        self._cache[ip] = result
        return result

    def lookup_batch(self, ips: list, max_lookups: int = 20) -> Dict[str, Dict]:
        """Look up a list of IPs, respecting rate limits. Caps at max_lookups."""
        results = {}
        unique_ips = list(dict.fromkeys(ips))  # deduplicate preserving order
        for ip in unique_ips[:max_lookups]:
            results[ip] = self.lookup(ip)
        return results

    def _fetch(self, ip: str) -> Dict:
        # Rate limiting
        elapsed = time.time() - self._last_request
        if elapsed < _MIN_INTERVAL:
            time.sleep(_MIN_INTERVAL - elapsed)

        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,lat,lon,proxy,hosting,query"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "security-log-analyzer/1.0"})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode())
            self._last_request = time.time()

            if data.get("status") != "success":
                return {**_UNKNOWN, "ip": ip}

            return {
                "ip": ip,
                "country": data.get("country", "Unknown"),
                "country_code": data.get("countryCode", "??"),
                "city": data.get("city", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "lat": data.get("lat", 0.0),
                "lon": data.get("lon", 0.0),
                "proxy": data.get("proxy", False),
                "hosting": data.get("hosting", False),
            }
        except Exception:
            self._last_request = time.time()
            return {**_UNKNOWN, "ip": ip}

    def enrich_threats(self, threats: list) -> list:
        """
        Add geo info to each threat that has an IP.
        Modifies threats in-place and returns the list.
        """
        ips = list({t["ip"] for t in threats if t.get("ip")})
        geo_map = self.lookup_batch(ips)
        for threat in threats:
            ip = threat.get("ip")
            if ip and ip in geo_map:
                g = geo_map[ip]
                threat["geo"] = g
                # Append country to message
                country = g.get("country", "Unknown")
                if country not in ("Unknown", "Private", "Loopback"):
                    threat["message"] += f" [{country}]"
        return threats
