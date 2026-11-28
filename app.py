"""
app.py
-------------------------------------------------------------
Entry point for the Distributed Enterprise SIEM demo.
Run with:  python app.py
Then open: http://127.0.0.1:5000
-------------------------------------------------------------
"""

import os
import json
from datetime import datetime
from flask import (Flask, render_template, request, redirect, url_for,
                    jsonify, session, flash)

import database
from database import get_db, init_db, insert_event
import log_parser
import detection_engine
import correlation_engine
import simulator
import spl_search

app = Flask(__name__)
app.secret_key = "siem-demo-secret-key-change-in-production"

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


# ---------------------------------------------------------------
# Bootstrap: create + seed the database the first time the app runs
# ---------------------------------------------------------------
def bootstrap():
    first_run = not os.path.exists(database.DB_PATH)
    init_db(reset=False)
    if first_run:
        load_sample_data_into_db()


def load_sample_data_into_db():
    conn = get_db()
    with open(os.path.join(DATA_DIR, "windows_sysmon_sample.csv")) as f:
        for ev in log_parser.parse_windows_csv(f.read()):
            insert_event(conn, ev)
    with open(os.path.join(DATA_DIR, "linux_auth_sample.log")) as f:
        for ev in log_parser.parse_linux_auth(f.read()):
            insert_event(conn, ev)
    with open(os.path.join(DATA_DIR, "linux_access_sample.log")) as f:
        for ev in log_parser.parse_linux_access(f.read()):
            insert_event(conn, ev)
    conn.commit()
    detection_engine.run_all_detections(conn)
    correlation_engine.correlate_alerts(conn)
    conn.close()


# ---------------------------------------------------------------
# Auth (very lightweight demo login - not for production use)
# ---------------------------------------------------------------
@app.before_request
def require_login():
    open_paths = {"/login", "/static"}
    if request.path.startswith("/static"):
        return
    if request.path == "/login":
        return
    if "user" not in session:
        return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        conn = get_db()
        row = conn.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (request.form.get("username"), request.form.get("password"))
        ).fetchone()
        conn.close()
        if row:
            session["user"] = row["username"]
            return redirect(url_for("dashboard"))
        error = "Invalid credentials. Demo login: analyst / analyst123"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------
@app.route("/")
def dashboard():
    conn = get_db()
    total_events = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    total_alerts = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
    high = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='HIGH'").fetchone()["c"]
    medium = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='MEDIUM'").fetchone()["c"]
    low = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity IN ('LOW','INFO')").fetchone()["c"]

    events_by_os = conn.execute(
        "SELECT os, COUNT(*) c FROM events GROUP BY os"
    ).fetchall()

    top_attack_types = conn.execute(
        "SELECT alert_type, COUNT(*) c FROM alerts GROUP BY alert_type ORDER BY c DESC LIMIT 6"
    ).fetchall()

    top_source_ips = conn.execute("""
        SELECT source_ip, COUNT(*) c FROM events
        WHERE source_ip IS NOT NULL GROUP BY source_ip ORDER BY c DESC LIMIT 6
    """).fetchall()

    alerts_by_severity = conn.execute(
        "SELECT severity, COUNT(*) c FROM alerts GROUP BY severity"
    ).fetchall()

    recent_alerts = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT 6"
    ).fetchall()

    most_active_hosts = conn.execute("""
        SELECT host, COUNT(*) c FROM events WHERE host IS NOT NULL
        GROUP BY host ORDER BY c DESC LIMIT 6
    """).fetchall()

    auth_success = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE action='successful_login'"
    ).fetchone()["c"]
    auth_fail = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE action='failed_login'"
    ).fetchone()["c"]

    events_over_time = conn.execute("""
        SELECT substr(timestamp,1,13) AS bucket, COUNT(*) c
        FROM events GROUP BY bucket ORDER BY bucket
    """).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        total_events=total_events, total_alerts=total_alerts,
        high=high, medium=medium, low=low,
        events_by_os=events_by_os, top_attack_types=top_attack_types,
        top_source_ips=top_source_ips, alerts_by_severity=alerts_by_severity,
        recent_alerts=recent_alerts, most_active_hosts=most_active_hosts,
        auth_success=auth_success, auth_fail=auth_fail,
        events_over_time=events_over_time,
    )


# ---------------------------------------------------------------
# Windows Endpoint Monitoring
# ---------------------------------------------------------------
@app.route("/windows", methods=["GET", "POST"])
def windows_events():
    conn = get_db()
    if request.method == "POST" and "logfile" in request.files:
        f = request.files["logfile"]
        if f and f.filename:
            text = f.read().decode("utf-8", errors="ignore")
            if f.filename.lower().endswith(".json"):
                events = log_parser.parse_windows_json(text)
            else:
                events = log_parser.parse_windows_csv(text)
            for ev in events:
                insert_event(conn, ev)
            conn.commit()
            detection_engine.run_all_detections(conn)
            correlation_engine.correlate_alerts(conn)
            flash(f"Imported {len(events)} Windows events and ran detection engine.")

    rows = conn.execute(
        "SELECT * FROM events WHERE os='Windows' ORDER BY id DESC LIMIT 300"
    ).fetchall()
    conn.close()
    return render_template("windows_events.html", events=rows)


# ---------------------------------------------------------------
# Linux Authentication & Access Logs
# ---------------------------------------------------------------
@app.route("/linux", methods=["GET", "POST"])
def linux_events():
    conn = get_db()
    if request.method == "POST" and "logfile" in request.files:
        f = request.files["logfile"]
        logtype = request.form.get("logtype", "auth")
        if f and f.filename:
            text = f.read().decode("utf-8", errors="ignore")
            events = log_parser.parse_linux_auth(text) if logtype == "auth" \
                else log_parser.parse_linux_access(text)
            for ev in events:
                insert_event(conn, ev)
            conn.commit()
            detection_engine.run_all_detections(conn)
            correlation_engine.correlate_alerts(conn)
            flash(f"Imported {len(events)} Linux events and ran detection engine.")

    rows = conn.execute(
        "SELECT * FROM events WHERE os='Linux' ORDER BY id DESC LIMIT 300"
    ).fetchall()
    conn.close()
    return render_template("linux_events.html", events=rows)


# ---------------------------------------------------------------
# Centralized All Events (search / filter / sort / paginate)
# ---------------------------------------------------------------
@app.route("/events")
def all_events():
    conn = get_db()
    q = request.args.get("q", "").strip()
    host = request.args.get("host", "")
    username = request.args.get("username", "")
    source_ip = request.args.get("source_ip", "")
    event_type = request.args.get("event_type", "")
    severity = request.args.get("severity", "")
    os_filter = request.args.get("os", "")
    page = max(1, int(request.args.get("page", 1)))
    per_page = 25

    where, params = [], []
    if q:
        where.append("(command_line LIKE ? OR process_name LIKE ? OR action LIKE ? OR raw_log LIKE ?)")
        params += [f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%"]
    if host:
        where.append("host = ?"); params.append(host)
    if username:
        where.append("username = ?"); params.append(username)
    if source_ip:
        where.append("source_ip = ?"); params.append(source_ip)
    if event_type:
        where.append("event_type = ?"); params.append(event_type)
    if severity:
        where.append("severity = ?"); params.append(severity)
    if os_filter:
        where.append("os = ?"); params.append(os_filter)

    where_sql = ("WHERE " + " AND ".join(where)) if where else ""

    total = conn.execute(f"SELECT COUNT(*) c FROM events {where_sql}", params).fetchone()["c"]
    rows = conn.execute(
        f"SELECT * FROM events {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page]
    ).fetchall()

    hosts = [r["host"] for r in conn.execute("SELECT DISTINCT host FROM events WHERE host IS NOT NULL")]
    event_types = [r["event_type"] for r in conn.execute("SELECT DISTINCT event_type FROM events")]
    severities = [r["severity"] for r in conn.execute("SELECT DISTINCT severity FROM events")]
    conn.close()

    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template(
        "all_events.html", events=rows, total=total, page=page, total_pages=total_pages,
        hosts=hosts, event_types=event_types, severities=severities,
        filters=dict(q=q, host=host, username=username, source_ip=source_ip,
                     event_type=event_type, severity=severity, os=os_filter)
    )


# ---------------------------------------------------------------
# Threat Hunting (SPL-style search)
# ---------------------------------------------------------------
@app.route("/threat-hunting", methods=["GET", "POST"])
def threat_hunting():
    result = None
    query = ""
    if request.method == "POST":
        query = request.form.get("query", "").strip()
        conn = get_db()
        all_events = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 5000").fetchall()
        conn.close()
        if query:
            result = spl_search.parse_and_run(query, all_events)

    examples = [
        'index=linux sourcetype=auth "Failed password" | stats count by src_ip, user | where count > 10',
        'index=windows "powershell" | stats count by host',
        'index=all severity=HIGH',
        'index=linux sourcetype=access "wp-login"',
    ]
    return render_template("threat_hunting.html", result=result, query=query, examples=examples)


# ---------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------
@app.route("/alerts")
def alerts():
    conn = get_db()
    status_filter = request.args.get("status", "")
    sev_filter = request.args.get("severity", "")
    where, params = [], []
    if status_filter:
        where.append("status = ?"); params.append(status_filter)
    if sev_filter:
        where.append("severity = ?"); params.append(sev_filter)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    rows = conn.execute(f"SELECT * FROM alerts {where_sql} ORDER BY id DESC", params).fetchall()
    conn.close()
    return render_template("alerts.html", alerts=rows, status_filter=status_filter, sev_filter=sev_filter)


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert_status(alert_id):
    new_status = request.form.get("status")
    conn = get_db()
    alert = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    conn.execute("UPDATE alerts SET status=? WHERE id=?", (new_status, alert_id))
    conn.commit()
    conn.close()
    if alert:
        flash(f"Alert #{alert_id} ({alert['alert_type']}) status set to '{new_status}'.")
    return redirect(request.referrer or url_for("alerts"))


# ---------------------------------------------------------------
# Alert / Incident Investigation
# ---------------------------------------------------------------
@app.route("/investigate/<int:alert_id>")
def investigate_alert(alert_id):
    conn = get_db()
    alert = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not alert:
        conn.close()
        return "Alert not found", 404
    event_ids = [int(x) for x in alert["event_ids"].split(",") if x]
    placeholders = ",".join("?" * len(event_ids)) if event_ids else "-1"
    related_events = conn.execute(
        f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp", event_ids
    ).fetchall() if event_ids else []
    conn.close()
    return render_template("investigate.html", alert=alert, events=related_events)


# ---------------------------------------------------------------
# Incidents (correlated attack chains)
# ---------------------------------------------------------------
@app.route("/incidents")
def incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("incidents.html", incidents=rows)


@app.route("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    conn = get_db()
    incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not incident:
        conn.close()
        return "Incident not found", 404
    event_ids = [int(x) for x in incident["event_ids"].split(",") if x]
    alert_ids = [int(x) for x in incident["alert_ids"].split(",") if x]
    placeholders_e = ",".join("?" * len(event_ids)) if event_ids else "-1"
    placeholders_a = ",".join("?" * len(alert_ids)) if alert_ids else "-1"
    events = conn.execute(
        f"SELECT * FROM events WHERE id IN ({placeholders_e}) ORDER BY timestamp", event_ids
    ).fetchall() if event_ids else []
    related_alerts = conn.execute(
        f"SELECT * FROM alerts WHERE id IN ({placeholders_a})", alert_ids
    ).fetchall() if alert_ids else []
    conn.close()
    return render_template("incident_detail.html", incident=incident, events=events, alerts=related_alerts)


# ---------------------------------------------------------------
# Attack Timeline (dynamic, from the most recent / most severe incident)
# ---------------------------------------------------------------
@app.route("/timeline")
def timeline():
    conn = get_db()
    incident_id = request.args.get("incident_id", type=int)
    if incident_id:
        incident = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    else:
        incident = conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 1").fetchone()

    events = []
    if incident:
        event_ids = [int(x) for x in incident["event_ids"].split(",") if x]
        placeholders = ",".join("?" * len(event_ids)) if event_ids else "-1"
        events = conn.execute(
            f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp", event_ids
        ).fetchall() if event_ids else []

    all_incidents = conn.execute("SELECT id, title, first_seen FROM incidents ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("timeline.html", incident=incident, events=events, all_incidents=all_incidents)


# ---------------------------------------------------------------
# Detection Rules catalogue
# ---------------------------------------------------------------
@app.route("/rules")
def rules():
    conn = get_db()
    rows = conn.execute("SELECT * FROM detection_rules").fetchall()
    conn.close()
    return render_template("rules.html", rules=rows)


# ---------------------------------------------------------------
# Real-time controlled simulation
# ---------------------------------------------------------------
@app.route("/simulate", methods=["POST"])
def simulate():
    sim_type = request.form.get("sim_type")
    func = simulator.SIMULATORS.get(sim_type)
    if not func:
        flash("Unknown simulation type.")
        return redirect(url_for("dashboard"))

    conn = get_db()
    new_event_ids = func(conn)
    new_alert_ids = detection_engine.run_all_detections(conn)
    new_incident_ids = correlation_engine.correlate_alerts(conn)
    conn.close()

    flash(f"Simulation '{sim_type}' complete: {len(new_event_ids)} event(s) generated, "
          f"{len(new_alert_ids)} new alert(s), {len(new_incident_ids)} incident(s) updated. "
          f"This is simulated data for demonstration only — no real attack was performed.")
    return redirect(request.referrer or url_for("dashboard"))


# ---------------------------------------------------------------
# Settings / reset (demo convenience)
# ---------------------------------------------------------------
@app.route("/settings")
def settings():
    conn = get_db()
    event_count = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    alert_count = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
    conn.close()
    return render_template("settings.html", event_count=event_count, alert_count=alert_count)


@app.route("/settings/reset", methods=["POST"])
def reset_demo():
    init_db(reset=True)
    load_sample_data_into_db()
    flash("Demo data reset to the original sample log baseline.")
    return redirect(url_for("settings"))


if __name__ == "__main__":
    bootstrap()
    app.run(debug=True, port=5000)
