#!/usr/bin/env python3
"""
Generate realistic sample SSH auth logs and Apache access logs for testing.
Injects brute force attacks, scanner activity, and anomalous logins.
"""

import random
import sys
from pathlib import Path
from datetime import datetime, timedelta

# --- Data pools ---
REAL_IPS = [f"192.168.1.{i}" for i in range(1, 30)] + [
    "10.0.0.5", "10.0.0.10", "172.16.0.3", "8.8.8.8",
]
ATTACKER_IPS = [
    "185.220.101.45", "45.33.32.156", "198.199.70.30",
    "103.21.244.0", "162.243.10.91", "91.108.4.0",
    "194.165.16.50", "80.82.77.139",
]
USERNAMES = ["alice", "bob", "carol", "deploy", "ubuntu", "git", "jenkins"]
SENSITIVE_USERS = ["root", "admin", "administrator", "sa"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

APACHE_PATHS = [
    "/", "/index.html", "/login", "/api/users", "/api/health",
    "/static/main.js", "/favicon.ico", "/robots.txt",
    "/about", "/contact", "/dashboard",
]
SCANNER_PATHS = [
    "/.env", "/wp-admin/", "/phpMyAdmin/", "/.git/config",
    "/cgi-bin/test.cgi", "/shell.php", "/admin/", "/.well-known/",
    "/backup.zip", "/config.php", "/.htaccess",
]
USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    'curl/7.68.0',
    'python-requests/2.28.0',
    'Nikto/2.1.6',
    'masscan/1.0 (https://github.com/robertdavidgraham/masscan)',
    'sqlmap/1.7',
    'Go-http-client/1.1',
]


def random_ts(base: datetime, jitter_seconds: int = 86400) -> str:
    delta = timedelta(seconds=random.randint(0, jitter_seconds))
    dt = base + delta
    return dt.strftime("%b %d %H:%M:%S").replace(" 0", "  ")


def random_apache_ts(base: datetime) -> str:
    delta = timedelta(seconds=random.randint(0, 86400))
    dt = base + delta
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def generate_ssh_log(output_path: Path, num_lines: int = 1000) -> Path:
    base = datetime.now() - timedelta(days=1)
    lines = []
    host = "webserver01"

    # Normal traffic
    for _ in range(int(num_lines * 0.4)):
        user = random.choice(USERNAMES)
        ip = random.choice(REAL_IPS)
        pid = random.randint(10000, 65000)
        ts = random_ts(base)
        if random.random() < 0.7:
            lines.append(f"{ts} {host} sshd[{pid}]: Accepted password for {user} from {ip} port {random.randint(40000,65000)} ssh2")
        else:
            lines.append(f"{ts} {host} sshd[{pid}]: Failed password for {user} from {ip} port {random.randint(40000,65000)} ssh2")

    # Brute force attack (single IP, many failures)
    brute_ip = random.choice(ATTACKER_IPS)
    brute_target = random.choice(SENSITIVE_USERS)
    brute_pid = random.randint(10000, 65000)
    brute_start = base + timedelta(hours=random.randint(0, 20))
    for i in range(random.randint(200, 500)):
        dt = brute_start + timedelta(seconds=i * random.uniform(0.2, 1.5))
        ts = dt.strftime("%b %d %H:%M:%S").replace(" 0", "  ")
        lines.append(f"{ts} {host} sshd[{brute_pid}]: Failed password for {brute_target} from {brute_ip} port {random.randint(40000,65000)} ssh2")
    # Attacker eventually gets in
    lines.append(f"{(brute_start + timedelta(minutes=12)).strftime('%b %d %H:%M:%S')} {host} sshd[{brute_pid}]: Accepted password for {brute_target} from {brute_ip} port 54321 ssh2")

    # Credential stuffing (one IP, many usernames)
    stuffing_ip = random.choice([ip for ip in ATTACKER_IPS if ip != brute_ip])
    stuffing_ts_base = base + timedelta(hours=random.randint(1, 10))
    all_users = USERNAMES + SENSITIVE_USERS + [f"user{i}" for i in range(20)]
    for i, user in enumerate(random.sample(all_users, min(len(all_users), 30))):
        dt = stuffing_ts_base + timedelta(seconds=i * 2)
        ts = dt.strftime("%b %d %H:%M:%S")
        pid = random.randint(10000, 65000)
        lines.append(f"{ts} {host} sshd[{pid}]: Invalid user {user} from {stuffing_ip} port {random.randint(40000,65000)}")

    # After-hours admin login
    ah_time = base.replace(hour=3, minute=14, second=0)
    ah_ip = random.choice(ATTACKER_IPS)
    lines.append(f"{ah_time.strftime('%b %d %H:%M:%S')} {host} sshd[99999]: Accepted password for admin from {ah_ip} port 22222 ssh2")

    # Shuffle and write
    random.shuffle(lines)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n")
    return output_path


def generate_apache_log(output_path: Path, num_lines: int = 1000) -> Path:
    base = datetime.now() - timedelta(days=1)
    lines = []

    # Normal traffic
    for _ in range(int(num_lines * 0.5)):
        ip = random.choice(REAL_IPS)
        ts = random_apache_ts(base)
        path = random.choice(APACHE_PATHS)
        method = "GET"
        status = random.choices([200, 301, 304, 404], weights=[70, 10, 10, 10])[0]
        size = random.randint(200, 50000) if status == 200 else random.randint(100, 500)
        ua = USER_AGENTS[0]
        lines.append(f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"')

    # Scanner activity (many 404s + sensitive paths)
    scanner_ip = random.choice(ATTACKER_IPS)
    scanner_ts_base = base + timedelta(hours=5)
    for i, path in enumerate(SCANNER_PATHS * 5):
        dt = scanner_ts_base + timedelta(seconds=i * 0.5)
        ts = random_apache_ts(dt)
        status = random.choices([200, 404, 403], weights=[10, 70, 20])[0]
        ua = random.choice(USER_AGENTS[3:])
        lines.append(f'{scanner_ip} - - [{ts}] "GET {path} HTTP/1.1" {status} 234 "-" "{ua}"')

    # Flood of 404s from a single IP
    flood_ip = random.choice([ip for ip in ATTACKER_IPS if ip != scanner_ip])
    for i in range(200):
        dt = base + timedelta(seconds=i)
        ts = random_apache_ts(dt)
        path = f"/wp-content/plugins/plugin-{random.randint(1, 200)}/readme.txt"
        lines.append(f'{flood_ip} - - [{ts}] "GET {path} HTTP/1.1" 404 123 "-" "WordPress"')

    random.shuffle(lines)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n")
    return output_path


if __name__ == "__main__":
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/samples")
    lines = int(sys.argv[2]) if len(sys.argv) > 2 else 1000

    f1 = generate_ssh_log(out_dir / "auth.log", lines)
    f2 = generate_apache_log(out_dir / "access.log", lines)
    print(f"✅ Generated: {f1}  ({f1.stat().st_size // 1024}KB)")
    print(f"✅ Generated: {f2}  ({f2.stat().st_size // 1024}KB)")
