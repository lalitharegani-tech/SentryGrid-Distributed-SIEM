"""
log_parser.py
-------------------------------------------------------------
Converts raw Windows Sysmon (CSV/JSON) and Linux (auth.log /
access.log) records into the common NORMALIZED EVENT schema
used everywhere else in the app:

    timestamp, host, source_ip, destination_ip, username,
    event_type, action, severity, source, os, process_name,
    command_line, event_id, status

This is the "Normalization" stage of the SIEM pipeline.
-------------------------------------------------------------
"""

import csv
import io
import json
import re

SUSPICIOUS_PS_PATTERNS = [
    r"-enc\b", r"-encodedcommand", r"-nop\b", r"-w hidden", r"-windowstyle hidden",
    r"invoke-webrequest", r"invoke-expression", r"iex\(", r"downloadstring",
    r"downloadfile", r"bypass", r"frombase64string",
]

AUTHLOG_FAILED_RE = re.compile(
    r"(?P<month>\w+ +\d+) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
AUTHLOG_SUCCESS_RE = re.compile(
    r"(?P<month>\w+ +\d+) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"(?P<month>\w+ +\d+) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) sudo\[\d+\]: "
    r"(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)"
)
ACCESS_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<size>\d+)'
)

YEAR_DEFAULT = "2026"


def _is_suspicious_powershell(command_line: str) -> bool:
    if not command_line:
        return False
    cl = command_line.lower()
    return any(re.search(pat, cl) for pat in SUSPICIOUS_PS_PATTERNS)


def normalize_windows_row(row: dict) -> dict:
    """Turn one Sysmon CSV row (dict) into a normalized event."""
    process_name = row.get("process_name", "")
    command_line = row.get("command_line", "")
    event_id = str(row.get("event_id", ""))
    raw_log = (
        f"EventID={event_id} Image={row.get('process_path','')} "
        f"CommandLine={command_line} User={row.get('username','')} "
        f"ParentProcess={row.get('parent_process','')}"
    )

    # Basic event-type/action mapping from Sysmon Event IDs
    event_type = "process"
    action = "process_created"
    severity = "LOW"

    if event_id == "1":
        event_type, action = "process", "process_created"
    elif event_id == "3":
        event_type, action = "network", "network_connection"
    elif event_id == "11":
        event_type, action = "file", "file_created"

    if process_name.lower() == "powershell.exe" and _is_suspicious_powershell(command_line):
        severity = "HIGH"
        action = "suspicious_powershell"
    elif "payload" in (process_name or "").lower():
        severity = "HIGH"
        action = "suspicious_process"
    elif event_type == "network" and row.get("destination_ip") and \
            not row.get("destination_ip", "").startswith(("10.", "192.168.")):
        severity = "MEDIUM"

    return {
        "timestamp": row.get("timestamp"),
        "host": row.get("host"),
        "source_ip": row.get("source_ip"),
        "destination_ip": row.get("destination_ip") or None,
        "username": row.get("username"),
        "event_type": event_type,
        "action": action,
        "severity": severity,
        "source": "windows_sysmon_sample.csv",
        "os": "Windows",
        "process_name": process_name,
        "command_line": command_line,
        "event_id": event_id,
        "raw_log": raw_log,
        "status": "new",
    }


def parse_windows_csv(file_text: str) -> list:
    """Parse Sysmon-style CSV text -> list of normalized events."""
    reader = csv.DictReader(io.StringIO(file_text))
    events = []
    for row in reader:
        events.append(normalize_windows_row(row))
    return events


def parse_windows_json(file_text: str) -> list:
    """Parse Sysmon-style JSON (list of objects) -> normalized events."""
    data = json.loads(file_text)
    if isinstance(data, dict):
        data = [data]
    return [normalize_windows_row(row) for row in data]


def _fmt_ts(month_day: str, time_str: str) -> str:
    return f"{YEAR_DEFAULT} {month_day} {time_str}"


def parse_linux_auth(file_text: str) -> list:
    """Parse a Linux auth.log-style file -> normalized events."""
    events = []
    for line in file_text.splitlines():
        line = line.strip()
        if not line:
            continue

        m = AUTHLOG_FAILED_RE.search(line)
        if m:
            events.append({
                "timestamp": _fmt_ts(m.group("month"), m.group("time")),
                "host": m.group("host"),
                "source_ip": m.group("ip"),
                "destination_ip": None,
                "username": m.group("user"),
                "event_type": "authentication",
                "action": "failed_login",
                "severity": "MEDIUM",
                "source": "auth.log",
                "os": "Linux",
                "process_name": "sshd",
                "command_line": None,
                "event_id": "AUTH_FAIL",
                "raw_log": line,
                "status": "new",
            })
            continue

        m = AUTHLOG_SUCCESS_RE.search(line)
        if m:
            events.append({
                "timestamp": _fmt_ts(m.group("month"), m.group("time")),
                "host": m.group("host"),
                "source_ip": m.group("ip"),
                "destination_ip": None,
                "username": m.group("user"),
                "event_type": "authentication",
                "action": "successful_login",
                "severity": "LOW",
                "source": "auth.log",
                "os": "Linux",
                "process_name": "sshd",
                "command_line": None,
                "event_id": "AUTH_OK",
                "raw_log": line,
                "status": "new",
            })
            continue

        m = SUDO_RE.search(line)
        if m:
            events.append({
                "timestamp": _fmt_ts(m.group("month"), m.group("time")),
                "host": m.group("host"),
                "source_ip": None,
                "destination_ip": None,
                "username": m.group("user"),
                "event_type": "privilege",
                "action": "sudo",
                "severity": "MEDIUM",
                "source": "auth.log",
                "os": "Linux",
                "process_name": "sudo",
                "command_line": m.group("cmd"),
                "event_id": "SUDO",
                "raw_log": line,
                "status": "new",
            })
            continue
    return events


def parse_linux_access(file_text: str) -> list:
    """Parse an nginx/apache-style access.log -> normalized events."""
    events = []
    suspicious_paths = ["wp-login", "phpmyadmin", ".env", "passwd", "config.php", "console", "../"]
    for line in file_text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = ACCESS_LOG_RE.search(line)
        if not m:
            continue
        path = m.group("path")
        status = m.group("status")
        severity = "LOW"
        action = "http_request"
        if any(s in path.lower() for s in suspicious_paths) or status == "403":
            severity = "MEDIUM"
            action = "suspicious_web_request"
        events.append({
            "timestamp": m.group("time"),
            "host": "web-server",
            "source_ip": m.group("ip"),
            "destination_ip": None,
            "username": None,
            "event_type": "web",
            "action": action,
            "severity": severity,
            "source": "access.log",
            "os": "Linux",
            "process_name": "nginx",
            "command_line": f'{m.group("method")} {path} -> {status}',
            "event_id": "HTTP",
            "raw_log": line,
            "status": "new",
        })
    return events
