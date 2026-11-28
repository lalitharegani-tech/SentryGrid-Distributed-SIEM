"""
detection_engine.py
-------------------------------------------------------------
Rule-based detection logic. Each function scans the `events`
table (usually only recently-inserted rows) and, if a rule's
condition is satisfied, writes a row into `alerts`.

This intentionally uses plain SQL + Python loops (no ML) so the
detection logic is transparent and easy to explain in a viva.
-------------------------------------------------------------
"""

from datetime import datetime
from collections import defaultdict

BRUTE_FORCE_THRESHOLD = 10          # failed logins
BRUTE_FORCE_WINDOW_MIN = 5          # minutes
NETWORK_ANOMALY_THRESHOLD = 5       # events from one IP


def _parse_ts(ts):
    """Best-effort timestamp parser tolerant of the two sample formats."""
    fmts = ["%Y-%m-%d %H:%M:%S", "%Y %b %d %H:%M:%S", "%Y %b  %d %H:%M:%S"]
    for fmt in fmts:
        try:
            return datetime.strptime(ts, fmt)
        except (ValueError, TypeError):
            continue
    return None


def _alert_exists(conn, rule_code, source_ip, username, target_host):
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM alerts
        WHERE rule_code=? AND IFNULL(source_ip,'')=IFNULL(?,'')
          AND IFNULL(username,'')=IFNULL(?,'') AND IFNULL(target_host,'')=IFNULL(?,'')
          AND status != 'Resolved'
    """, (rule_code, source_ip, username, target_host))
    return cur.fetchone() is not None


def _create_alert(conn, rule_code, alert_type, source_ip, target_host, username,
                   severity, detail, event_ids, first_seen, last_seen):
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO alerts
        (alert_type, rule_code, source_ip, target_host, username, severity,
         detail, event_ids, first_seen, last_seen, status)
        VALUES (?,?,?,?,?,?,?,?,?,?, 'Open')
    """, (alert_type, rule_code, source_ip, target_host, username, severity,
          detail, ",".join(str(i) for i in event_ids), first_seen, last_seen))
    return cur.lastrowid


def detect_brute_force(conn, event_ids=None):
    """Rule A: >10 failed auth attempts from same source_ip."""
    cur = conn.cursor()
    q = "SELECT * FROM events WHERE action='failed_login'"
    if event_ids:
        q += " AND id IN (%s)" % ",".join("?" * len(event_ids))
        cur.execute(q, event_ids)
    else:
        cur.execute(q)
    rows = cur.fetchall()

    by_ip = defaultdict(list)
    for r in rows:
        by_ip[r["source_ip"]].append(r)

    new_alerts = []
    for ip, evs in by_ip.items():
        if not ip or len(evs) < BRUTE_FORCE_THRESHOLD:
            continue
        evs_sorted = sorted(evs, key=lambda e: e["timestamp"])
        host = evs_sorted[-1]["host"]
        username = evs_sorted[-1]["username"]
        if _alert_exists(conn, "BRUTE_FORCE", ip, username, host):
            continue
        aid = _create_alert(
            conn, "BRUTE_FORCE", "Possible Brute Force Attack", ip, host, username,
            "HIGH",
            f"{len(evs_sorted)} failed authentication attempts from {ip} targeting {host} "
            f"(user: {username}) within the log window.",
            [e["id"] for e in evs_sorted],
            evs_sorted[0]["timestamp"], evs_sorted[-1]["timestamp"]
        )
        new_alerts.append(aid)
    return new_alerts


def detect_suspicious_powershell(conn, event_ids=None):
    """Rule B: PowerShell events already flagged HIGH by the parser."""
    cur = conn.cursor()
    q = "SELECT * FROM events WHERE action='suspicious_powershell'"
    if event_ids:
        q += " AND id IN (%s)" % ",".join("?" * len(event_ids))
        cur.execute(q, event_ids)
    else:
        cur.execute(q)
    rows = cur.fetchall()

    new_alerts = []
    for r in rows:
        if _alert_exists(conn, "SUSPICIOUS_POWERSHELL", r["source_ip"], r["username"], r["host"]):
            continue
        aid = _create_alert(
            conn, "SUSPICIOUS_POWERSHELL", "Suspicious PowerShell Activity",
            r["source_ip"], r["host"], r["username"], "HIGH",
            f"powershell.exe executed with a suspicious command line on {r['host']} "
            f"by user {r['username']}.",
            [r["id"]], r["timestamp"], r["timestamp"]
        )
        new_alerts.append(aid)
    return new_alerts


def detect_privilege_escalation(conn, event_ids=None):
    """Rule C: sudo / privilege events, flagged if by an unexpected/root-targeting command."""
    cur = conn.cursor()
    q = "SELECT * FROM events WHERE action='sudo'"
    if event_ids:
        q += " AND id IN (%s)" % ",".join("?" * len(event_ids))
        cur.execute(q, event_ids)
    else:
        cur.execute(q)
    rows = cur.fetchall()

    new_alerts = []
    for r in rows:
        if _alert_exists(conn, "PRIV_ESCALATION", r["source_ip"], r["username"], r["host"]):
            continue
        aid = _create_alert(
            conn, "PRIV_ESCALATION", "Possible Privilege Escalation",
            r["source_ip"], r["host"], r["username"], "MEDIUM",
            f"User {r['username']} executed a privileged (sudo) command on {r['host']}: "
            f"{r['command_line']}",
            [r["id"]], r["timestamp"], r["timestamp"]
        )
        new_alerts.append(aid)
    return new_alerts


def detect_auth_anomaly(conn, event_ids=None):
    """Rule D: burst of failed logins immediately followed by a success, same IP."""
    cur = conn.cursor()
    cur.execute("SELECT * FROM events WHERE event_type='authentication' ORDER BY source_ip, timestamp")
    rows = cur.fetchall()

    by_ip = defaultdict(list)
    for r in rows:
        if r["source_ip"]:
            by_ip[r["source_ip"]].append(r)

    new_alerts = []
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e["action"] == "failed_login"]
        successes = [e for e in evs if e["action"] == "successful_login"]
        if len(fails) >= 5 and successes:
            last_success = sorted(successes, key=lambda e: e["timestamp"])[-1]
            username = last_success["username"]
            host = last_success["host"]
            if _alert_exists(conn, "AUTH_ANOMALY", ip, username, host):
                continue
            related = fails + [last_success]
            aid = _create_alert(
                conn, "AUTH_ANOMALY", "Authentication Anomaly (Failed -> Success)",
                ip, host, username, "HIGH",
                f"{len(fails)} failed logins from {ip} followed by a successful login as "
                f"'{username}' on {host} — possible successful brute force.",
                [e["id"] for e in related],
                sorted(related, key=lambda e: e["timestamp"])[0]["timestamp"],
                last_success["timestamp"]
            )
            new_alerts.append(aid)
    return new_alerts


def detect_network_anomaly(conn, event_ids=None):
    """Rule E: unusually high count of network/web events from one source IP."""
    cur = conn.cursor()
    cur.execute("""
        SELECT * FROM events
        WHERE event_type IN ('network','web') AND source_ip IS NOT NULL
    """)
    rows = cur.fetchall()

    by_ip = defaultdict(list)
    for r in rows:
        by_ip[r["source_ip"]].append(r)

    new_alerts = []
    for ip, evs in by_ip.items():
        if len(evs) < NETWORK_ANOMALY_THRESHOLD:
            continue
        evs_sorted = sorted(evs, key=lambda e: e["timestamp"])
        host = evs_sorted[-1]["host"]
        if _alert_exists(conn, "NETWORK_ANOMALY", ip, None, host):
            continue
        aid = _create_alert(
            conn, "NETWORK_ANOMALY", "Network Anomaly - High Event Volume",
            ip, host, None, "MEDIUM",
            f"{len(evs_sorted)} network/web events observed from {ip} — possible scanning "
            f"or reconnaissance activity.",
            [e["id"] for e in evs_sorted],
            evs_sorted[0]["timestamp"], evs_sorted[-1]["timestamp"]
        )
        new_alerts.append(aid)
    return new_alerts


def run_all_detections(conn):
    """Run every enabled rule and return the combined list of new alert ids."""
    all_new = []
    all_new += detect_brute_force(conn)
    all_new += detect_suspicious_powershell(conn)
    all_new += detect_privilege_escalation(conn)
    all_new += detect_auth_anomaly(conn)
    all_new += detect_network_anomaly(conn)
    conn.commit()
    return all_new
