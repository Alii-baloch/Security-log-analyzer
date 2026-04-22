# Contributing

Thank you for your interest in contributing! Here's how to get started.

## Setup

```bash
git clone https://github.com/yourusername/security-log-analyzer.git
cd security-log-analyzer
pip install -r requirements.txt
```

## Running Tests

```bash
pytest tests/ -v
```

All tests must pass before submitting a PR.

## Pull Request Guidelines

1. Fork the repo and create a feature branch: `git checkout -b feature/my-feature`
2. Write tests for any new detectors, parsers, or reporters
3. Keep each PR focused on one concern
4. Update `docs/` if you change CLI behavior or add components
5. Run `pytest tests/` and confirm all pass

## Ideas for Contributions

- **New parsers**: Windows Event Log (EVTX), Fail2ban, UFW/iptables firewall logs, Suricata/Snort IDS
- **New detectors**: Port scan detection, geo-anomaly (IP changes country), impossible travel
- **Alerting**: Complete email/Slack/webhook alerting in `src/utils/alerts.py`
- **GeoIP**: Integrate MaxMind GeoLite2 for IP-to-country mapping
- **Performance**: Streaming parser for very large log files (>1GB)
- **Config**: Load thresholds from `config/settings.yaml` rather than hardcoding

## Code Style

- Python 3.9+
- Type hints on all public functions
- Docstrings on classes
- No external dependencies beyond `requirements.txt` without discussion

## Reporting Bugs

Open a GitHub issue with:
- Python version
- Command that triggered the bug
- Expected vs actual behavior
- A sanitized log snippet if possible
