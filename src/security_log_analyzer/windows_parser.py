"""
Parser for Windows Event Log exports.
Supports both XML export format (Get-WinEvent | Export-Clixml)
and the common plain-text Security log export format.

Plain-text example:
  Log Name:      Security
  Source:        Microsoft-Windows-Security-Auditing
  Date:          1/15/2024 3:12:44 AM
  Event ID:      4625
  ...
  Account Name:  Administrator
  Source Network Address: 192.168.1.100
"""

import re
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime
from .base_parser import BaseParser

# Windows Security Event IDs we care about
EVENT_IDS = {
    "4624": "successful_login",       # An account was successfully logged on
    "4625": "failed_login",           # An account failed to log on
    "4634": "logoff",                 # An account was logged off
    "4648": "explicit_credential",    # Logon using explicit credentials
    "4719": "policy_change",          # System audit policy was changed
    "4720": "account_created",        # A user account was created
    "4722": "account_enabled",        # A user account was enabled
    "4723": "password_change",        # An attempt was made to change an account's password
    "4724": "password_reset",         # An attempt was made to reset an account's password
    "4725": "account_disabled",       # A user account was disabled
    "4726": "account_deleted",        # A user account was deleted
    "4728": "group_member_added",     # A member was added to a security-enabled global group
    "4732": "group_member_added",     # A member was added to a security-enabled local group
    "4740": "account_lockout",        # A user account was locked out
    "4756": "group_member_added",     # A member was added to a security-enabled universal group
    "4768": "kerberos_tgt_request",   # A Kerberos authentication ticket was requested
    "4769": "kerberos_service_ticket",# A Kerberos service ticket was requested
    "4771": "kerberos_preauth_failed",# Kerberos pre-authentication failed
    "4776": "ntlm_auth",              # The domain controller attempted to validate credentials
    "4798": "user_groups_enum",       # A user's local group membership was enumerated
    "4799": "group_enum",             # A security-enabled local group membership was enumerated
}

# Regex patterns for the plain-text Event Log export
DATE_RE = re.compile(r"Date:\s+(.+)", re.IGNORECASE)
EVENTID_RE = re.compile(r"Event ID:\s+(\d+)", re.IGNORECASE)
ACCOUNT_RE = re.compile(r"Account Name:\s+(\S+)", re.IGNORECASE)
DOMAIN_RE = re.compile(r"Account Domain:\s+(\S+)", re.IGNORECASE)
IP_RE = re.compile(r"(?:Source Network Address|Network Address|Workstation Name|Client Address):\s+([\d.]+)", re.IGNORECASE)
LOGON_TYPE_RE = re.compile(r"Logon Type:\s+(\d+)", re.IGNORECASE)
SOURCE_RE = re.compile(r"Source:\s+(.+)", re.IGNORECASE)

LOGON_TYPES = {
    "2": "interactive",
    "3": "network",
    "4": "batch",
    "5": "service",
    "7": "unlock",
    "8": "network_cleartext",
    "9": "new_credentials",
    "10": "remote_interactive",
    "11": "cached_interactive",
}


def _parse_windows_ts(raw: str) -> datetime:
    formats = [
        "%m/%d/%Y %I:%M:%S %p",
        "%Y-%m-%dT%H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
    ]
    raw = raw.strip()
    for fmt in formats:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return datetime.now()


def _extract_ip(raw_ip: Optional[str]) -> Optional[str]:
    """Normalize IP; skip localhost placeholders."""
    if not raw_ip:
        return None
    raw_ip = raw_ip.strip()
    if raw_ip in ("-", "::1", "127.0.0.1", "LOCAL", ""):
        return None
    # IPv4 only for now
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", raw_ip):
        return raw_ip
    return None


class WindowsEventParser(BaseParser):
    """
    Parses Windows Security Event Log exports (plain-text format).

    Works with output from:
        wevtutil qe Security /f:text > security.txt
        Get-WinEvent -LogName Security | Format-List > security.txt
    """

    def parse(self, filepath: Path) -> List[Dict]:
        lines = self._safe_read(filepath)
        entries = []
        current_block: List[str] = []

        for line in lines:
            stripped = line.strip()
            # Each event starts with "Log Name:" or a line of dashes
            if stripped.startswith("Log Name:") and current_block:
                entry = self._parse_block(current_block)
                if entry:
                    entries.append(entry)
                current_block = [stripped]
            elif stripped == "" and len(current_block) > 5:
                # blank line can also signal end of block
                entry = self._parse_block(current_block)
                if entry:
                    entries.append(entry)
                current_block = []
            else:
                if stripped:
                    current_block.append(stripped)

        # Flush last block
        if current_block:
            entry = self._parse_block(current_block)
            if entry:
                entries.append(entry)

        return entries

    def _parse_block(self, block: List[str]) -> Optional[Dict]:
        text = "\n".join(block)

        event_id_m = EVENTID_RE.search(text)
        if not event_id_m:
            return None
        event_id = event_id_m.group(1)
        event_type = EVENT_IDS.get(event_id, f"windows_event_{event_id}")

        date_m = DATE_RE.search(text)
        ts = _parse_windows_ts(date_m.group(1)) if date_m else datetime.now()

        # Account Name — can appear multiple times; take first non-system one
        accounts = ACCOUNT_RE.findall(text)
        username = None
        for acct in accounts:
            if acct not in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"):
                username = acct
                break

        ip_m = IP_RE.search(text)
        raw_ip = ip_m.group(1) if ip_m else None
        ip = _extract_ip(raw_ip)

        logon_type_m = LOGON_TYPE_RE.search(text)
        logon_type = LOGON_TYPES.get(logon_type_m.group(1), "unknown") if logon_type_m else None

        domain_m = DOMAIN_RE.search(text)
        domain = domain_m.group(1) if domain_m else None

        return {
            "timestamp": ts,
            "event_id": event_id,
            "event_type": event_type,
            "username": username,
            "domain": domain,
            "ip": ip,
            "logon_type": logon_type,
            "raw": text[:500],
        }
