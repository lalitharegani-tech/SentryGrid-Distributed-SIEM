"""
spl_search.py
-------------------------------------------------------------
A small, transparent interpreter for a Splunk-SPL-*inspired*
mini query language, used only for educational demonstration
of "threat hunting" search syntax. It is NOT a full SPL parser.

Supported grammar (case-insensitive, pipe-separated stages):

    index=<linux|windows|all> sourcetype=<auth|access|sysmon|any> "<free text>"
    | stats count by <field>[, <field>...]
    | where count > <number>

Examples:
    index=linux sourcetype=auth "Failed password" | stats count by src_ip, user | where count > 10
    index=windows "powershell" | stats count by host
    index=all severity=HIGH

Fields recognized for `stats/where`: src_ip (source_ip), user
(username), host, event_type, severity.
-------------------------------------------------------------
"""

import re
from collections import defaultdict

FIELD_ALIASES = {
    "src_ip": "source_ip",
    "source_ip": "source_ip",
    "user": "username",
    "username": "username",
    "host": "host",
    "event_type": "event_type",
    "severity": "severity",
    "action": "action",
    "os": "os",
}


def parse_and_run(query: str, all_events: list) -> dict:
    """
    Execute a mini-SPL query against a list of event dict/Row objects.
    Returns {"matched_events": [...], "stats": [...] or None, "stages": [...]}
    """
    stages = [s.strip() for s in query.split("|")]
    base_stage = stages[0] if stages else ""
    pipe_stages = stages[1:]

    events = [dict(e) for e in all_events]

    # ---- base filter stage: index=, sourcetype=, severity=, free text ----
    index_m = re.search(r"index\s*=\s*(\w+)", base_stage, re.I)
    sourcetype_m = re.search(r"sourcetype\s*=\s*(\w+)", base_stage, re.I)
    severity_m = re.search(r"severity\s*=\s*(\w+)", base_stage, re.I)
    quoted_terms = re.findall(r'"([^"]+)"', base_stage)

    if index_m:
        idx = index_m.group(1).lower()
        if idx == "linux":
            events = [e for e in events if (e.get("os") or "").lower() == "linux"]
        elif idx == "windows":
            events = [e for e in events if (e.get("os") or "").lower() == "windows"]
        # "all" -> no filter

    if sourcetype_m:
        st = sourcetype_m.group(1).lower()
        mapping = {"auth": "auth.log", "access": "access.log", "sysmon": "windows_sysmon_sample.csv"}
        target_source = mapping.get(st)
        if target_source:
            events = [e for e in events if (e.get("source") or "").lower().startswith(target_source.split(".")[0])]

    if severity_m:
        sev = severity_m.group(1).upper()
        events = [e for e in events if (e.get("severity") or "").upper() == sev]

    for term in quoted_terms:
        term_l = term.lower()
        events = [
            e for e in events
            if term_l in (str(e.get("raw_log") or "")).lower()
            or term_l in (str(e.get("command_line") or "")).lower()
            or term_l in (str(e.get("action") or "")).lower().replace("_", " ")
            or term_l in (str(e.get("process_name") or "")).lower()
            or term_l in (str(e.get("event_type") or "")).lower()
        ]

    matched_events = events
    stats_result = None

    # ---- pipe stages: stats / where ----
    for stage in pipe_stages:
        stats_m = re.match(r"stats\s+count\s+by\s+(.+)", stage, re.I)
        where_m = re.match(r"where\s+count\s*([<>=]+)\s*(\d+)", stage, re.I)

        if stats_m:
            raw_fields = [f.strip() for f in stats_m.group(1).split(",")]
            fields = [FIELD_ALIASES.get(f.lower(), f) for f in raw_fields]
            groups = defaultdict(list)
            for e in matched_events:
                key = tuple(e.get(f) for f in fields)
                groups[key].append(e)
            stats_result = []
            for key, evs in groups.items():
                row = dict(zip(raw_fields, key))
                row["count"] = len(evs)
                row["_events"] = evs
                stats_result.append(row)
            stats_result.sort(key=lambda r: r["count"], reverse=True)

        elif where_m and stats_result is not None:
            op, num = where_m.group(1), int(where_m.group(2))
            def cmp(v):
                if op == ">": return v > num
                if op == "<": return v < num
                if op == ">=": return v >= num
                if op == "<=": return v <= num
                if op in ("=", "=="): return v == num
                return False
            stats_result = [r for r in stats_result if cmp(r["count"])]

    if stats_result is not None:
        # flatten matched events to the union of all stat groups after filtering
        matched_events = []
        for r in stats_result:
            matched_events.extend(r.pop("_events"))

    return {
        "matched_events": matched_events,
        "stats": stats_result,
        "result_count": len(matched_events),
    }
