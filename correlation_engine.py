"""
correlation_engine.py
-------------------------------------------------------------
Groups related ALERTS (not raw events) that share a source_ip
and/or username/target_host into a single INCIDENT — i.e. an
"attack chain" such as:

    Brute Force -> Auth Anomaly -> Privilege Escalation

This is what turns isolated detections into a story an analyst
can investigate.
-------------------------------------------------------------
"""

from collections import defaultdict


def _incident_exists(conn, source_ip, target_host):
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM incidents
        WHERE IFNULL(source_ip,'')=IFNULL(?,'') AND IFNULL(target_host,'')=IFNULL(?,'')
          AND status != 'Resolved'
    """, (source_ip, target_host))
    return cur.fetchone()


def correlate_alerts(conn):
    """
    Look at all Open/Investigating alerts, group by (source_ip, target_host),
    and if a group has 2+ *distinct rule types*, raise/merge an incident.
    Returns list of new/updated incident ids.
    """
    cur = conn.cursor()
    cur.execute("SELECT * FROM alerts WHERE status != 'Resolved'")
    alerts = cur.fetchall()

    groups = defaultdict(list)
    for a in alerts:
        key = (a["source_ip"], a["target_host"])
        groups[key].append(a)

    touched = []
    for (ip, host), group_alerts in groups.items():
        rule_types = set(a["rule_code"] for a in group_alerts)
        if len(rule_types) < 2:
            continue  # need at least 2 different detections to call it a "chain"

        sorted_alerts = sorted(group_alerts, key=lambda a: a["first_seen"] or "")
        first_seen = sorted_alerts[0]["first_seen"]
        last_seen = sorted_alerts[-1]["last_seen"]
        usernames = sorted(set(a["username"] for a in group_alerts if a["username"]))
        username = usernames[0] if usernames else None

        all_event_ids = []
        for a in group_alerts:
            if a["event_ids"]:
                all_event_ids += a["event_ids"].split(",")
        all_alert_ids = [str(a["id"]) for a in group_alerts]

        # Highest severity among the group
        sev_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "CRITICAL": 4}
        severity = sorted(group_alerts, key=lambda a: sev_order.get(a["severity"], 0))[-1]["severity"]

        chain_desc = " -> ".join(sorted(rule_types))
        title = f"Possible Attack Chain: {chain_desc}"

        existing = _incident_exists(conn, ip, host)
        if existing:
            cur.execute("""
                UPDATE incidents SET title=?, username=?, severity=?, event_ids=?, alert_ids=?,
                    first_seen=?, last_seen=?
                WHERE id=?
            """, (title, username, severity, ",".join(all_event_ids), ",".join(all_alert_ids),
                  first_seen, last_seen, existing["id"]))
            touched.append(existing["id"])
        else:
            cur.execute("""
                INSERT INTO incidents
                (title, source_ip, target_host, username, severity, event_ids, alert_ids,
                 first_seen, last_seen, status)
                VALUES (?,?,?,?,?,?,?,?,?, 'Open')
            """, (title, ip, host, username, severity, ",".join(all_event_ids),
                  ",".join(all_alert_ids), first_seen, last_seen))
            touched.append(cur.lastrowid)

    conn.commit()
    return touched
