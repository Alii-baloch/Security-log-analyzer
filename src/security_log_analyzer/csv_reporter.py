"""CSV summary exporter."""
import csv
from pathlib import Path
from datetime import datetime
from typing import List, Dict


class CSVReporter:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    def generate(self, entries: List[Dict], threats: List[Dict], ip_summary: Dict) -> Path:
        now = datetime.now()
        fname = f"report_{now.strftime('%Y%m%d_%H%M%S')}.csv"
        out = self.output_dir / fname

        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["severity", "type", "ip", "message", "count"])
            writer.writeheader()
            for t in sorted(threats, key=lambda x: x.get("severity", "low")):
                writer.writerow({
                    "severity": t.get("severity", ""),
                    "type": t.get("type", ""),
                    "ip": t.get("ip", ""),
                    "message": t.get("message", ""),
                    "count": t.get("count", ""),
                })
        return out
