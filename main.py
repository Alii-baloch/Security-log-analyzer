#!/usr/bin/env python3
"""Root entry point wrapper for Security Log Analyzer."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from security_log_analyzer.main import cli

if __name__ == "__main__":
    cli()
