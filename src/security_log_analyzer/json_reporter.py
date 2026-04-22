"""JSON report exporter."""
import json
from pathlib import Path
from datetime import datetime
from typing import List, Dict


class JSONReporter:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    def generate(self, entries: List[Dict], threats: List[Dict], ip_summary: Dict) -> Path:
        now = datetime.now()
        fname = f"report_{now.strftime('%Y%m%d_%H%M%S')}.json"
        out = self.output_dir / fname

        def serialize(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, set):
                return list(obj)
            return str(obj)

        report = {
            "meta": {
                "generated_at": now.isoformat(),
                "total_entries": len(entries),
                "total_threats": len(threats),
            },
            "threats": threats,
            "ip_summary": ip_summary,
        }

        out.write_text(json.dumps(report, default=serialize, indent=2), encoding="utf-8")
        return out
