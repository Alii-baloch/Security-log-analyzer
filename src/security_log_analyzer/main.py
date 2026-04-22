#!/usr/bin/env python3
"""
Security Log Analysis & Threat Detection System
Entry point for the CLI application.
"""

import sys
import click
from pathlib import Path

from .logger import Logger
from .ssh_parser import SSHParser
from .apache_parser import ApacheParser
from .syslog_parser import SyslogParser
from .brute_force import BruteForceDetector
from .anomaly import AnomalyDetector
from .port_scan import PortScanDetector
from .rule_engine import RuleEngine
from .html_reporter import HTMLReporter
from .json_reporter import JSONReporter
from .csv_reporter import CSVReporter
from .ip_analyzer import IPAnalyzer
from .session_analyzer import SessionAnalyzer

BANNER = r"""
 ███████╗███████╗ ██████╗    ██╗      ██████╗  ██████╗
 ██╔════╝██╔════╝██╔════╝    ██║     ██╔═══██╗██╔════╝
 ███████╗█████╗  ██║         ██║     ██║   ██║██║  ███╗
 ╚════██║██╔══╝  ██║         ██║     ██║   ██║██║   ██║
 ███████║███████╗╚██████╗    ███████╗╚██████╔╝╚██████╔╝
 ╚══════╝╚══════╝ ╚═════╝    ╚══════╝ ╚═════╝  ╚═════╝
"""

PARSERS = {
    "ssh": SSHParser,
    "apache": ApacheParser,
    "nginx": ApacheParser,
    "syslog": SyslogParser,
}

REPORTERS = {
    "html": HTMLReporter,
    "json": JSONReporter,
    "csv": CSVReporter,
}


@click.group()
def cli():
    """🛡️  Security Log Analysis & Threat Detection System"""
    pass


@cli.command()
@click.option("--file", "-f", required=True, help="Path to the log file")
@click.option("--format", "-t", "fmt", default="ssh",
              type=click.Choice(["ssh", "apache", "nginx", "syslog"]),
              help="Log format type")
@click.option("--report", "-r", "report_fmt", default=None,
              type=click.Choice(["html", "json", "csv", "all"]),
              help="Report output format")
@click.option("--rules", default=None, help="Path to custom YAML rules file")
@click.option("--output", "-o", default="reports/", help="Output directory for reports")
@click.option("--severity", "-s", default="low",
              type=click.Choice(["low", "medium", "high", "critical"]),
              help="Minimum severity level to include")
@click.option("--quiet", "-q", is_flag=True, help="Suppress banner")
def analyze(file, fmt, report_fmt, rules, output, severity, quiet):
    """Analyze a log file and detect threats."""
    log = Logger()

    if not quiet:
        click.echo(click.style(BANNER, fg="cyan"))
        click.echo(click.style(" Security Log Analyzer v1.0 | Threat Detection Engine\n", fg="bright_cyan"))

    log_path = Path(file)
    if not log_path.exists():
        log.error(f"File not found: {file}")
        sys.exit(1)

    # --- Parse ---
    log.info(f"Parsing log file: {log_path.name} (format={fmt})")
    parser = PARSERS[fmt]()
    entries = parser.parse(log_path)
    log.success(f"Loaded {len(entries):,} log entries")

    if not entries:
        log.warning("No entries parsed. Check the file format.")
        sys.exit(0)

    # --- Detect ---
    log.info("Running threat detection engines...")
    all_threats = []

    detectors = [
        BruteForceDetector(),
        AnomalyDetector(),
        PortScanDetector(),
    ]

    if rules:
        rules_path = Path(rules)
        if rules_path.exists():
            detectors.append(RuleEngine(rules_path))
            log.info(f"Loaded custom rules: {rules_path.name}")
        else:
            log.warning(f"Rules file not found: {rules}")

    severity_order = ["low", "medium", "high", "critical"]
    min_sev_idx = severity_order.index(severity)

    for detector in detectors:
        threats = detector.detect(entries)
        filtered = [t for t in threats if severity_order.index(t["severity"]) >= min_sev_idx]
        all_threats.extend(filtered)

    # --- Print threats to console ---
    if not all_threats:
        log.success("No threats detected above the specified severity threshold.")
    else:
        click.echo()
        for threat in sorted(all_threats, key=lambda t: severity_order.index(t["severity"]), reverse=True):
            sev = threat["severity"].upper()
            colors = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "magenta", "LOW": "white"}
            icons = {"CRITICAL": "🚨", "HIGH": "⚠️ ", "MEDIUM": "🔶", "LOW": "ℹ️ "}
            color = colors.get(sev, "white")
            icon = icons.get(sev, "•")
            sev_label = click.style(f"{sev:<10}", fg=color, bold=True)
            click.echo(f"  {icon}  {sev_label} {threat['message']}")
        click.echo()
        log.info(f"Total threats detected: {len(all_threats)}")

    # --- Session Analysis ---
    session_data = SessionAnalyzer().analyze(entries)
    all_threats.extend(session_data.get("anomalies", []))

    # --- IP Analysis ---
    ip_analyzer = IPAnalyzer()
    ip_summary = ip_analyzer.summarize(entries)

    # --- Report ---
    if report_fmt:
        output_dir = Path(output)
        output_dir.mkdir(parents=True, exist_ok=True)

        formats_to_run = list(REPORTERS.keys()) if report_fmt == "all" else [report_fmt]
        for rf in formats_to_run:
            reporter = REPORTERS[rf](output_dir)
            out_file = reporter.generate(entries, all_threats, ip_summary)
            log.success(f"Report saved: {out_file}")


@cli.command()
@click.option("--file", "-f", required=True, help="Log file to watch")
@click.option("--format", "-t", "fmt", default="ssh",
              type=click.Choice(["ssh", "apache", "nginx", "syslog"]))
@click.option("--interval", default=5, help="Poll interval in seconds")
def watch(file, fmt, interval):
    """Monitor a log file in real-time."""
    import time
    log = Logger()
    log_path = Path(file)

    click.echo(click.style(BANNER, fg="cyan"))
    log.info(f"👁️  Watching: {file} (every {interval}s)")

    parser = PARSERS[fmt]()
    detectors = [BruteForceDetector(), AnomalyDetector()]
    seen_lines = 0

    try:
        while True:
            if not log_path.exists():
                log.warning(f"File not found yet: {file}")
                time.sleep(interval)
                continue

            entries = parser.parse(log_path)
            new_entries = entries[seen_lines:]
            seen_lines = len(entries)

            if new_entries:
                log.info(f"[+] {len(new_entries)} new entries")
                for detector in detectors:
                    threats = detector.detect(new_entries)
                    for t in threats:
                        sev = t["severity"].upper()
                        colors = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "magenta", "LOW": "white"}
                        click.echo(click.style(f"  [{sev}] {t['message']}", fg=colors.get(sev, "white"), bold=True))

            time.sleep(interval)
    except KeyboardInterrupt:
        log.info("Monitoring stopped.")


@cli.command()
@click.option("--output", "-o", default="logs/samples/", help="Output directory")
@click.option("--lines", "-n", default=1000, help="Number of log lines to generate")
def generate(output, lines):
    """Generate sample log files for testing."""
    from .generate_sample_logs import generate_ssh_log, generate_apache_log
    log = Logger()
    out_dir = Path(output)
    out_dir.mkdir(parents=True, exist_ok=True)

    f1 = generate_ssh_log(out_dir / "auth.log", lines)
    f2 = generate_apache_log(out_dir / "access.log", lines)
    log.success(f"Generated: {f1}")
    log.success(f"Generated: {f2}")


if __name__ == "__main__":
    cli()
