"""Generates a styled HTML threat report."""
from pathlib import Path
from datetime import datetime
from typing import List, Dict
from collections import Counter


SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#3b82f6",
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Security Log Analysis Report</title>
<style>
  :root {{
    --bg: #0f172a;
    --surface: #1e293b;
    --surface2: #334155;
    --border: #475569;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --critical: #ef4444;
    --high: #f97316;
    --medium: #eab308;
    --low: #3b82f6;
    --green: #22c55e;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Courier New', monospace; }}
  .header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
    border-bottom: 1px solid var(--accent);
    padding: 32px 40px;
  }}
  .header h1 {{ font-size: 2rem; color: var(--accent); letter-spacing: 0.05em; }}
  .header p {{ color: var(--muted); margin-top: 6px; font-size: 0.9rem; }}
  .badge {{
    display: inline-block; padding: 2px 10px; border-radius: 999px;
    font-size: 0.75rem; font-weight: bold; text-transform: uppercase;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 32px 40px; }}
  .grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 32px; }}
  .card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 20px;
  }}
  .stat-card {{ text-align: center; }}
  .stat-card .num {{ font-size: 2.5rem; font-weight: bold; }}
  .stat-card .label {{ color: var(--muted); font-size: 0.8rem; margin-top: 4px; text-transform: uppercase; }}
  .section-title {{
    font-size: 1.1rem; color: var(--accent); letter-spacing: 0.05em;
    border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 16px;
  }}
  .threat-row {{
    display: flex; align-items: flex-start; gap: 12px;
    padding: 12px 16px; border-radius: 6px; margin-bottom: 8px;
    background: var(--surface); border-left: 4px solid transparent;
  }}
  .threat-row.critical {{ border-color: var(--critical); }}
  .threat-row.high {{ border-color: var(--high); }}
  .threat-row.medium {{ border-color: var(--medium); }}
  .threat-row.low {{ border-color: var(--low); }}
  .sev-badge {{ min-width: 80px; text-align: center; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: bold; }}
  .sev-badge.critical {{ background: #7f1d1d; color: var(--critical); }}
  .sev-badge.high {{ background: #7c2d12; color: var(--high); }}
  .sev-badge.medium {{ background: #713f12; color: var(--medium); }}
  .sev-badge.low {{ background: #1e3a5f; color: var(--low); }}
  .threat-msg {{ flex: 1; font-size: 0.9rem; }}
  .ip-tag {{ background: var(--surface2); padding: 2px 6px; border-radius: 3px; font-size: 0.8rem; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{ color: var(--muted); text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); text-transform: uppercase; font-size: 0.75rem; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid var(--surface2); }}
  tr:hover td {{ background: var(--surface2); }}
  .bar-wrap {{ background: var(--surface2); border-radius: 4px; height: 8px; width: 100%; }}
  .bar {{ background: var(--accent); border-radius: 4px; height: 8px; }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.75rem; padding: 24px; border-top: 1px solid var(--border); margin-top: 40px; }}
  .no-threats {{ color: var(--green); padding: 20px; text-align: center; }}
</style>
</head>
<body>
<div class="header">
  <h1> SECURITY LOG ANALYSIS REPORT</h1>
  <p>Generated: {generated_at} &nbsp;|&nbsp; Log entries analyzed: {total_entries:,} &nbsp;|&nbsp; Threats detected: {total_threats}</p>
</div>
<div class="container">

  <!-- Summary Cards -->
  <div class="grid-4">
    <div class="card stat-card">
      <div class="num" style="color:var(--critical)">{critical_count}</div>
      <div class="label"> Critical</div>
    </div>
    <div class="card stat-card">
      <div class="num" style="color:var(--high)">{high_count}</div>
      <div class="label"> High</div>
    </div>
    <div class="card stat-card">
      <div class="num" style="color:var(--medium)">{medium_count}</div>
      <div class="label"> Medium</div>
    </div>
    <div class="card stat-card">
      <div class="num" style="color:var(--low)">{low_count}</div>
      <div class="label">ℹ Low</div>
    </div>
  </div>

  <!-- Threats -->
  <div class="card" style="margin-bottom:24px">
    <div class="section-title"> DETECTED THREATS</div>
    {threats_html}
  </div>

  <!-- Top IPs -->
  <div class="card" style="margin-bottom:24px">
    <div class="section-title"> TOP ATTACKING IPs</div>
    {top_ips_html}
  </div>

  <!-- Stats -->
  <div class="card">
    <div class="section-title"> THREAT TYPE BREAKDOWN</div>
    {type_breakdown_html}
  </div>

</div>
<footer>Security Log Analyzer v1.0 &nbsp;|&nbsp; Report ID: {report_id}</footer>
</body>
</html>
"""


class HTMLReporter:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    def generate(self, entries: List[Dict], threats: List[Dict], ip_summary: Dict) -> Path:
        now = datetime.now()
        fname = f"report_{now.strftime('%Y%m%d_%H%M%S')}.html"
        out = self.output_dir / fname

        sev_counts = Counter(t["severity"] for t in threats)
        sev_order = ["critical", "high", "medium", "low"]
        sorted_threats = sorted(threats, key=lambda t: sev_order.index(t["severity"]) if t["severity"] in sev_order else 99)

        threats_html = self._render_threats(sorted_threats)
        top_ips_html = self._render_top_ips(ip_summary.get("top_ips", []))
        type_breakdown_html = self._render_breakdown(threats)

        html = HTML_TEMPLATE.format(
            generated_at=now.strftime("%Y-%m-%d %H:%M:%S UTC"),
            total_entries=len(entries),
            total_threats=len(threats),
            critical_count=sev_counts.get("critical", 0),
            high_count=sev_counts.get("high", 0),
            medium_count=sev_counts.get("medium", 0),
            low_count=sev_counts.get("low", 0),
            threats_html=threats_html,
            top_ips_html=top_ips_html,
            type_breakdown_html=type_breakdown_html,
            report_id=now.strftime("%Y%m%d%H%M%S"),
        )

        out.write_text(html, encoding="utf-8")
        return out

    def _render_threats(self, threats):
        if not threats:
            return '<p class="no-threats"> No threats detected.</p>'
        rows = []
        for t in threats:
            sev = t["severity"]
            rows.append(f"""
            <div class="threat-row {sev}">
              <span class="sev-badge {sev}">{sev.upper()}</span>
              <span class="threat-msg">{t['message']}</span>
              {f'<span class="ip-tag">{t["ip"]}</span>' if t.get("ip") else ""}
            </div>""")
        return "".join(rows)

    def _render_top_ips(self, top_ips):
        if not top_ips:
            return "<p style='color:var(--muted)'>No IP data available.</p>"
        max_total = max(ip["total"] for ip in top_ips) if top_ips else 1
        rows = ["<table><thead><tr><th>IP Address</th><th>Total Events</th><th>Failed Logins</th><th>Successful</th><th>Activity</th></tr></thead><tbody>"]
        for ip_data in top_ips[:10]:
            pct = int(ip_data["total"] / max_total * 100)
            rows.append(f"""<tr>
              <td><span class="ip-tag">{ip_data['ip']}</span></td>
              <td>{ip_data['total']:,}</td>
              <td style="color:var(--critical)">{ip_data['failed_logins']:,}</td>
              <td style="color:var(--green)">{ip_data['successful_logins']:,}</td>
              <td><div class="bar-wrap"><div class="bar" style="width:{pct}%"></div></div></td>
            </tr>""")
        rows.append("</tbody></table>")
        return "".join(rows)

    def _render_breakdown(self, threats):
        if not threats:
            return "<p style='color:var(--muted)'>No threat data.</p>"
        type_counts = Counter(t.get("type", "unknown") for t in threats)
        total = sum(type_counts.values())
        rows = ["<table><thead><tr><th>Threat Type</th><th>Count</th><th>Distribution</th></tr></thead><tbody>"]
        for ttype, count in type_counts.most_common():
            pct = int(count / total * 100)
            rows.append(f"""<tr>
              <td>{ttype.replace("_", " ").title()}</td>
              <td>{count}</td>
              <td><div class="bar-wrap"><div class="bar" style="width:{pct}%"></div></div> {pct}%</td>
            </tr>""")
        rows.append("</tbody></table>")
        return "".join(rows)
