# 🛡️ Security Log Analysis & Threat Detection System

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)
![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-orange?style=flat-square)

A powerful Python CLI toolkit for parsing, analyzing, and detecting threats in security logs. Supports SSH, Apache/Nginx, Windows Event, and Syslog formats with real-time alerting and detailed HTML/JSON reports.

---

## 📸 Demo

```
$ python main.py analyze --file logs/samples/auth.log --format ssh --report html

 ███████╗███████╗ ██████╗    ██╗      ██████╗  ██████╗
 ██╔════╝██╔════╝██╔════╝    ██║     ██╔═══██╗██╔════╝
 ███████╗█████╗  ██║         ██║     ██║   ██║██║  ███╗
 ╚════██║██╔══╝  ██║         ██║     ██║   ██║██║   ██║
 ███████║███████╗╚██████╗    ███████╗╚██████╔╝╚██████╔╝
 ╚══════╝╚══════╝ ╚═════╝    ╚══════╝ ╚═════╝  ╚═════╝

 Security Log Analyzer v1.0 | Threat Detection Engine

[12:34:01] ✅ Loaded 4,821 log entries
[12:34:01] 🔍 Running threat detection engines...
[12:34:02] 🚨 CRITICAL  Brute force detected: 192.168.1.105 (847 failed logins)
[12:34:02] ⚠️  HIGH      Port scan pattern: 10.0.0.23 → 254 ports in 30s
[12:34:02] ⚠️  MEDIUM    Unusual login hours: admin@192.168.1.88 at 03:14 UTC
[12:34:02] ✅ Report saved: reports/report_20240115_123402.html
```

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **Multi-format Parsing** | SSH auth logs, Apache/Nginx access logs, Windows Event logs, Syslog |
| 🚨 **Threat Detection** | Brute force, port scans, credential stuffing, anomalous hours, geo-anomalies |
| 📊 **Rich Reports** | HTML dashboards, JSON exports, CSV summaries |
| ⚡ **Real-time Mode** | Tail log files and alert on threats as they happen |
| 🌐 **GeoIP Lookup** | Map attacker IPs to countries (optional) |
| 🧩 **Rule Engine** | Write custom YAML detection rules |
| 📬 **Alerting** | Email / Slack / webhook notifications |
| 🧪 **Log Generator** | Built-in sample log generator for testing |

---

## 📁 Project Structure

```
security-log-analyzer/
├── main.py                    # CLI entry point
├── requirements.txt
├── config/
│   ├── settings.yaml          # Global config
│   └── rules.yaml             # Custom detection rules
├── src/
│   ├── parsers/
│   │   ├── base_parser.py     # Abstract base class
│   │   ├── ssh_parser.py      # SSH auth log parser
│   │   ├── apache_parser.py   # Apache/Nginx access log parser
│   │   ├── windows_parser.py  # Windows Event log parser
│   │   └── syslog_parser.py   # Generic syslog parser
│   ├── detectors/
│   │   ├── brute_force.py     # Brute force detection
│   │   ├── port_scan.py       # Port scan detection
│   │   ├── anomaly.py         # Time/behavior anomaly detection
│   │   └── rule_engine.py     # YAML rule-based detection
│   ├── analyzers/
│   │   ├── ip_analyzer.py     # IP reputation & GeoIP
│   │   └── session_analyzer.py# Session/user behavior analysis
│   ├── reporters/
│   │   ├── html_reporter.py   # HTML report generator
│   │   ├── json_reporter.py   # JSON export
│   │   └── csv_reporter.py    # CSV summary
│   └── utils/
│       ├── logger.py          # Colored console output
│       ├── alerts.py          # Email/Slack alerting
│       └── geo.py             # GeoIP lookup
├── scripts/
│   ├── generate_sample_logs.py
│   └── watch_live.py          # Real-time monitoring
├── logs/
│   └── samples/               # Sample log files
├── tests/
│   ├── test_parsers.py
│   ├── test_detectors.py
│   └── test_reporters.py
└── docs/
    ├── USAGE.md
    ├── RULES.md
    └── ARCHITECTURE.md
```

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/yourusername/security-log-analyzer.git
cd security-log-analyzer
pip install -r requirements.txt
```

### 2. Generate Sample Logs

```bash
python scripts/generate_sample_logs.py
```

### 3. Run Analysis

```bash
# Analyze SSH logs, generate HTML report
python main.py analyze --file logs/samples/auth.log --format ssh --report html

# Analyze Apache logs with JSON export
python main.py analyze --file logs/samples/access.log --format apache --report json

# Show live summary in terminal only
python main.py analyze --file logs/samples/auth.log --format ssh
```

## 🌐 Company Website

The repository root also contains a standalone, responsive website for a software and cybersecurity services company. Open `index.html` directly in a browser to preview it, or publish the static files (`index.html`, `styles.css`, and `script.js`) to a static web host. The site uses Nexora HS branding; add a contact address you control before publishing it for customers.

### 4. Real-time Monitoring

```bash
python main.py watch --file /var/log/auth.log --format ssh --alert email
```

### 5. Custom Rules

```bash
python main.py analyze --file logs/samples/auth.log --rules config/rules.yaml
```

---

## ⚙️ Configuration

Edit `config/settings.yaml`:

```yaml
thresholds:
  brute_force_attempts: 10     # Failed logins before alert
  brute_force_window: 300      # Time window in seconds
  port_scan_ports: 20          # Ports in window before alert
  port_scan_window: 60

alerting:
  email:
    enabled: false
    smtp_host: smtp.gmail.com
    smtp_port: 587
    from: alerts@yourdomain.com
    to: [admin@yourdomain.com]
  slack:
    enabled: false
    webhook_url: https://hooks.slack.com/services/...

reporting:
  output_dir: reports/
  include_raw_events: true
```

---

## 📋 CLI Reference

```
Usage: python main.py [COMMAND] [OPTIONS]

Commands:
  analyze     Analyze a log file and generate a report
  watch       Monitor a log file in real-time
  generate    Generate sample logs for testing
  rules       Validate or list custom detection rules

Options for `analyze`:
  --file      Path to log file (required)
  --format    Log format: ssh | apache | nginx | windows | syslog
  --report    Output format: html | json | csv | all
  --rules     Path to custom rules YAML file
  --severity  Minimum severity to report: low | medium | high | critical
  --output    Output directory for reports (default: reports/)
  --quiet     Suppress banner and progress output

Options for `watch`:
  --file      Log file to monitor
  --format    Log format
  --alert     Alert method: email | slack | webhook
  --interval  Poll interval in seconds (default: 5)
```

---

## 🔐 Detection Rules (YAML)

Create custom rules in `config/rules.yaml`:

```yaml
rules:
  - name: Root Login Attempt
    severity: critical
    match:
      field: username
      value: root
      event_type: failed_login
    threshold: 1
    message: "Root login attempt from {ip}"

  - name: After Hours Admin Access
    severity: high
    match:
      field: username
      value: admin
      hour_range: [22, 6]
    threshold: 1
    message: "Admin login outside business hours from {ip}"
```

See [docs/RULES.md](docs/RULES.md) for full rule syntax.

---

## 🧪 Running Tests

```bash
pip install pytest
pytest tests/ -v
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Pull requests are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/new-detector`
3. Commit changes: `git commit -m 'Add geo-anomaly detector'`
4. Push: `git push origin feature/new-detector`
5. Open a Pull Request
