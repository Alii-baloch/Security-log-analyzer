"""Shared base parser utilities."""
from pathlib import Path
from typing import List


class BaseParser:
    """Simple parser base class with safe file reading."""

    def _safe_read(self, filepath: Path) -> List[str]:
        try:
            with filepath.open("r", encoding="utf-8", errors="ignore") as stream:
                return stream.readlines()
        except Exception:
            return []
