#!/usr/bin/env python3
"""Generate sample log files using the security_log_analyzer package."""
import sys
from pathlib import Path

# Ensure the package src directory is on sys.path when running from the project root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from security_log_analyzer.generate_sample_logs import generate_ssh_log, generate_apache_log


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("logs/samples")
    lines = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
    out_dir.mkdir(parents=True, exist_ok=True)

    f1 = generate_ssh_log(out_dir / "auth.log", lines)
    f2 = generate_apache_log(out_dir / "access.log", lines)
    print(f"✅ Generated: {f1}  ({f1.stat().st_size // 1024}KB)")
    print(f"✅ Generated: {f2}  ({f2.stat().st_size // 1024}KB)")


if __name__ == "__main__":
    main()
