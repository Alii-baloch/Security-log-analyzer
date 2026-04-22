"""Colored console logger."""
import click
from datetime import datetime


class Logger:
    def _ts(self):
        return datetime.now().strftime("%H:%M:%S")

    def info(self, msg):
        click.echo(f"[{self._ts()}] " + click.style("ℹ️  ", fg="blue") + msg)

    def success(self, msg):
        click.echo(f"[{self._ts()}] " + click.style("✅ ", fg="green") + msg)

    def warning(self, msg):
        click.echo(f"[{self._ts()}] " + click.style("⚠️  ", fg="yellow") + msg)

    def error(self, msg):
        click.echo(f"[{self._ts()}] " + click.style("❌ ", fg="red") + msg)

    def critical(self, msg):
        click.echo(f"[{self._ts()}] " + click.style("🚨 CRITICAL: ", fg="red", bold=True) + msg)
