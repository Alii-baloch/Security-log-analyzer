# Usage Guide

## Installation

```bash
git clone https://github.com/yourusername/security-log-analyzer.git
cd security-log-analyzer
pip install -r requirements.txt
```

---

## Generating Sample Logs

Before running analysis, generate sample logs:

```bash
python scripts/generate_sample_logs.py
# or
python main.py generate
```

This creates `logs/samples/auth.log` and `logs/samples/access.log` with realistic data including injected attack patterns (brute force, credential stuffing, scanner activity).

---

## Analyzing SSH Logs

```bash
# Terminal output only
python main.py analyze --file logs/samples/auth.log --format ssh

# With HTML report
python main.py analyze --file logs/samples/auth.log --format ssh --report html

# With JSON export
python main.py analyze --file logs/samples/auth.log --format ssh --report json

# All formats at once
python main.py analyze --file logs/samples/auth.log --format ssh --report all

# Only show high/critical threats
python main.py analyze --file logs/samples/auth.log --format ssh --severity high
```

## Analyzing Apache / Nginx Access Logs

```bash
python main.py analyze --file logs/samples/access.log --format apache --report html
```

## Using Custom Detection Rules

```bash
python main.py analyze --file logs/samples/auth.log --rules config/rules.yaml
```

---

## Real-time Monitoring

```bash
# Monitor a live log file (polls every 5 seconds)
python main.py watch --file /var/log/auth.log --format ssh

# Custom poll interval
python main.py watch --file /var/log/nginx/access.log --format nginx --interval 10
```

Press `Ctrl+C` to stop.

---

## Reading Reports

HTML reports open in any browser and include:
- Summary cards (Critical / High / Medium / Low counts)
- Full threat list with severity, IP, and description
- Top attacking IPs table with activity bars
- Threat type breakdown chart

JSON reports can be imported into SIEM tools or parsed by other scripts.

---

## CLI Reference

```
python main.py [COMMAND] [OPTIONS]

Commands:
  analyze    Analyze a log file
  watch      Monitor a log file in real-time
  generate   Generate sample logs for testing

analyze options:
  --file, -f      Path to log file              [required]
  --format, -t    ssh | apache | nginx | syslog  [default: ssh]
  --report, -r    html | json | csv | all
  --rules         Path to YAML rules file
  --output, -o    Output directory               [default: reports/]
  --severity, -s  low | medium | high | critical [default: low]
  --quiet, -q     Suppress banner

watch options:
  --file, -f      Log file to monitor
  --format, -t    Log format
  --interval      Poll interval in seconds       [default: 5]
```
