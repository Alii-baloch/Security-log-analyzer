"""
Alerting module — sends threat notifications via Email, Slack, or generic Webhook.

Configuration is read from config/settings.yaml (via the settings dict passed in),
or can be provided directly.

Usage:
    from src.utils.alerts import AlertManager
    mgr = AlertManager(config)          # config dict from settings.yaml
    mgr.send(threats, summary="5 new threats in auth.log")

Each channel is opt-in; a missing or disabled channel is silently skipped.
"""

import json
import os
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import List, Dict, Optional
from datetime import datetime

try:
    import urllib.request
    import urllib.error
    _HAS_URLLIB = True
except ImportError:
    _HAS_URLLIB = False


SEV_EMOJI = {
    "critical": "🚨",
    "high": "⚠️",
    "medium": "🔶",
    "low": "ℹ️",
}


class AlertManager:
    """
    Sends alerts via configured channels when threats are detected.
    Channels: email, slack, webhook.
    """

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        alerting = self.config.get("alerting", {})
        self.email_cfg = alerting.get("email", {})
        self.slack_cfg = alerting.get("slack", {})
        self.webhook_cfg = alerting.get("webhook", {})

    def send(self, threats: List[Dict], summary: str = "", log_file: str = "") -> Dict[str, bool]:
        """
        Send alerts on all enabled channels.
        Returns a dict of channel → success bool.
        """
        if not threats:
            return {}

        results = {}
        if self.email_cfg.get("enabled"):
            results["email"] = self._send_email(threats, summary, log_file)
        if self.slack_cfg.get("enabled"):
            results["slack"] = self._send_slack(threats, summary, log_file)
        if self.webhook_cfg.get("enabled"):
            results["webhook"] = self._send_webhook(threats, summary, log_file)
        return results

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------
    def _send_email(self, threats: List[Dict], summary: str, log_file: str) -> bool:
        cfg = self.email_cfg
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[SECURITY ALERT] {len(threats)} threat(s) detected in {log_file or 'log file'}"
            msg["From"] = cfg.get("from", "alerts@localhost")
            recipients = cfg.get("to", [])
            msg["To"] = ", ".join(recipients)

            # Plain text body
            text_body = self._format_text(threats, summary, log_file)
            html_body = self._format_html_email(threats, summary, log_file)

            msg.attach(MIMEText(text_body, "plain"))
            msg.attach(MIMEText(html_body, "html"))

            context = ssl.create_default_context()
            with smtplib.SMTP(cfg["smtp_host"], cfg.get("smtp_port", 587)) as server:
                server.ehlo()
                server.starttls(context=context)
                if cfg.get("username") and cfg.get("password"):
                    server.login(cfg["username"], cfg["password"])
                server.sendmail(cfg.get("from", ""), recipients, msg.as_string())
            return True
        except Exception as e:
            print(f"[AlertManager] Email failed: {e}")
            return False

    def _format_text(self, threats, summary, log_file):
        lines = [
            f"Security Log Analyzer Alert",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Log file: {log_file or 'N/A'}",
            f"Summary: {summary or f'{len(threats)} threats detected'}",
            "",
            "THREATS DETECTED:",
            "-" * 60,
        ]
        for t in threats:
            icon = SEV_EMOJI.get(t.get("severity", "low"), "•")
            lines.append(f"{icon} [{t.get('severity','').upper()}] {t.get('message','')}")
        return "\n".join(lines)

    def _format_html_email(self, threats, summary, log_file):
        sev_colors = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb"}
        rows = ""
        for t in threats:
            sev = t.get("severity", "low")
            color = sev_colors.get(sev, "#64748b")
            icon = SEV_EMOJI.get(sev, "•")
            rows += f"""
            <tr>
              <td style="padding:8px;border-bottom:1px solid #e2e8f0">
                <span style="color:{color};font-weight:bold">{icon} {sev.upper()}</span>
              </td>
              <td style="padding:8px;border-bottom:1px solid #e2e8f0">{t.get('ip','')}</td>
              <td style="padding:8px;border-bottom:1px solid #e2e8f0">{t.get('message','')}</td>
            </tr>"""

        return f"""
        <html><body style="font-family:sans-serif;background:#f8fafc;padding:20px">
        <div style="max-width:700px;margin:auto;background:white;border-radius:8px;padding:24px;border:1px solid #e2e8f0">
          <h2 style="color:#0f172a">🛡️ Security Alert</h2>
          <p style="color:#64748b">{datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')} &bull; {log_file or 'log file'}</p>
          <p>{summary or f'{len(threats)} threats detected'}</p>
          <table width="100%" style="border-collapse:collapse;margin-top:16px">
            <thead><tr>
              <th style="text-align:left;padding:8px;background:#f1f5f9">Severity</th>
              <th style="text-align:left;padding:8px;background:#f1f5f9">IP</th>
              <th style="text-align:left;padding:8px;background:#f1f5f9">Message</th>
            </tr></thead>
            <tbody>{rows}</tbody>
          </table>
        </div></body></html>"""

    # ------------------------------------------------------------------
    # Slack
    # ------------------------------------------------------------------
    def _send_slack(self, threats: List[Dict], summary: str, log_file: str) -> bool:
        if not _HAS_URLLIB:
            return False
        webhook_url = self.slack_cfg.get("webhook_url", "")
        if not webhook_url:
            return False

        sev_colors = {"critical": "#dc2626", "high": "#ea580c", "medium": "#eab308", "low": "#3b82f6"}
        attachments = []
        for t in threats[:10]:  # Slack limits
            sev = t.get("severity", "low")
            attachments.append({
                "color": sev_colors.get(sev, "#64748b"),
                "text": f"{SEV_EMOJI.get(sev, '•')} *{sev.upper()}* — {t.get('message', '')}",
                "mrkdwn_in": ["text"],
            })

        payload = {
            "text": f"🛡️ *Security Alert* — {len(threats)} threat(s) in `{log_file or 'log file'}`",
            "attachments": attachments,
        }

        try:
            data = json.dumps(payload).encode()
            req = urllib.request.Request(
                webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=5)
            return True
        except Exception as e:
            print(f"[AlertManager] Slack failed: {e}")
            return False

    # ------------------------------------------------------------------
    # Generic Webhook (JSON POST)
    # ------------------------------------------------------------------
    def _send_webhook(self, threats: List[Dict], summary: str, log_file: str) -> bool:
        if not _HAS_URLLIB:
            return False
        url = self.webhook_cfg.get("url", "")
        if not url:
            return False

        def default_ser(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            return str(obj)

        payload = {
            "generated_at": datetime.now().isoformat(),
            "log_file": log_file,
            "summary": summary or f"{len(threats)} threats detected",
            "threat_count": len(threats),
            "threats": threats,
        }
        try:
            data = json.dumps(payload, default=default_ser).encode()
            headers = {"Content-Type": "application/json"}
            token = self.webhook_cfg.get("token")
            if token:
                headers["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(url, data=data, headers=headers)
            urllib.request.urlopen(req, timeout=5)
            return True
        except Exception as e:
            print(f"[AlertManager] Webhook failed: {e}")
            return False
