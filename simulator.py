"""
simulator.py
-------------------------------------------------------------
Generates CONTROLLED, CLEARLY-SYNTHETIC security events so the
project can be demoed end-to-end without any real network,
real attack, or real target. Every event produced here is
fictional sample data for academic demonstration only.
-------------------------------------------------------------
"""

import random
from datetime import datetime, timedelta
from database import insert_event

FAKE_ATTACKER_IPS = ["203.0.113.77", "198.51.100.23", "45.33.32.156"]
FAKE_HOSTS_LINUX = ["Ubuntu-01", "Ubuntu-02", "Ubuntu-DB"]
FAKE_HOSTS_WIN = ["DESKTOP-09", "DESKTOP-12", "SRV-APP02"]
FAKE_USERS = ["admin", "svc_backup", "jsmith", "root"]


def _now_str(offset_seconds=0):
    return (datetime.now() + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%d %H:%M:%S")


def simulate_brute_force(conn):
    """Generate 15 failed logins + 1 success from one fake attacker IP (Linux)."""
    ip = random.choice(FAKE_ATTACKER_IPS)
    host = random.choice(FAKE_HOSTS_LINUX)
    user = random.choice(FAKE_USERS)
    ids = []
    base = 0
    for i in range(15):
        base -= (15 - i) * 3
        ids.append(insert_event(conn, {
            "timestamp": _now_str(base), "host": host, "source_ip": ip,
            "destination_ip": None, "username": user, "event_type": "authentication",
            "action": "failed_login", "severity": "MEDIUM", "source": "simulation",
            "os": "Linux", "process_name": "sshd", "command_line": None,
            "event_id": "AUTH_FAIL",
            "raw_log": f"Failed password for {user} from {ip} port {40000+i} ssh2",
            "status": "new",
        }))
    ids.append(insert_event(conn, {
        "timestamp": _now_str(2), "host": host, "source_ip": ip,
        "destination_ip": None, "username": user, "event_type": "authentication",
        "action": "successful_login", "severity": "LOW", "source": "simulation",
        "os": "Linux", "process_name": "sshd", "command_line": None,
        "event_id": "AUTH_OK",
        "raw_log": f"Accepted password for {user} from {ip} port 40050 ssh2",
        "status": "new",
    }))
    conn.commit()
    return ids


def simulate_suspicious_powershell(conn):
    """Generate a suspicious PowerShell execution on a fake Windows host."""
    host = random.choice(FAKE_HOSTS_WIN)
    ip = "10.0.0." + str(random.randint(2, 250))
    dest_ip = random.choice(FAKE_ATTACKER_IPS)
    eid = insert_event(conn, {
        "timestamp": _now_str(), "host": host, "source_ip": ip,
        "destination_ip": dest_ip, "username": "Administrator", "event_type": "process",
        "action": "suspicious_powershell", "severity": "HIGH", "source": "simulation",
        "os": "Windows", "process_name": "powershell.exe",
        "command_line": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
        "event_id": "1",
        "raw_log": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
        "status": "new",
    })
    conn.commit()
    return [eid]


def simulate_privilege_escalation(conn):
    """Generate a sudo/privilege event on a fake Linux host."""
    host = random.choice(FAKE_HOSTS_LINUX)
    user = random.choice(FAKE_USERS)
    ip = "10.0.0." + str(random.randint(2, 250))
    eid = insert_event(conn, {
        "timestamp": _now_str(), "host": host, "source_ip": ip,
        "destination_ip": None, "username": user, "event_type": "privilege",
        "action": "sudo", "severity": "MEDIUM", "source": "simulation",
        "os": "Linux", "process_name": "sudo", "command_line": "/bin/bash",
        "event_id": "SUDO",
        "raw_log": f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/bash",
        "status": "new",
    })
    conn.commit()
    return [eid]


def simulate_auth_anomaly(conn):
    """Generate a smaller failed-login burst immediately followed by success (attack-chain style)."""
    ip = random.choice(FAKE_ATTACKER_IPS)
    host = random.choice(FAKE_HOSTS_LINUX)
    user = random.choice(FAKE_USERS)
    ids = []
    base = 0
    for i in range(6):
        base -= (6 - i) * 4
        ids.append(insert_event(conn, {
            "timestamp": _now_str(base), "host": host, "source_ip": ip,
            "destination_ip": None, "username": user, "event_type": "authentication",
            "action": "failed_login", "severity": "MEDIUM", "source": "simulation",
            "os": "Linux", "process_name": "sshd", "command_line": None,
            "event_id": "AUTH_FAIL",
            "raw_log": f"Failed password for {user} from {ip} port {41000+i} ssh2",
            "status": "new",
        }))
    ids.append(insert_event(conn, {
        "timestamp": _now_str(2), "host": host, "source_ip": ip,
        "destination_ip": None, "username": user, "event_type": "authentication",
        "action": "successful_login", "severity": "LOW", "source": "simulation",
        "os": "Linux", "process_name": "sshd", "command_line": None,
        "event_id": "AUTH_OK",
        "raw_log": f"Accepted password for {user} from {ip} port 41050 ssh2",
        "status": "new",
    }))
    # follow-up privilege event -> completes an attack chain for correlation demo
    ids.append(insert_event(conn, {
        "timestamp": _now_str(5), "host": host, "source_ip": ip,
        "destination_ip": None, "username": user, "event_type": "privilege",
        "action": "sudo", "severity": "MEDIUM", "source": "simulation",
        "os": "Linux", "process_name": "sudo", "command_line": "/bin/bash",
        "event_id": "SUDO",
        "raw_log": f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/bash",
        "status": "new",
    }))
    conn.commit()
    return ids


def simulate_normal_events(conn):
    """Generate a handful of benign, low-severity events (baseline noise)."""
    ids = []
    for _ in range(8):
        host = random.choice(FAKE_HOSTS_WIN + FAKE_HOSTS_LINUX)
        os_type = "Windows" if host in FAKE_HOSTS_WIN else "Linux"
        ip = "10.0.0." + str(random.randint(2, 250))
        if os_type == "Windows":
            ids.append(insert_event(conn, {
                "timestamp": _now_str(-random.randint(0, 600)), "host": host, "source_ip": ip,
                "destination_ip": None, "username": "jdoe", "event_type": "process",
                "action": "process_created", "severity": "LOW", "source": "simulation",
                "os": "Windows", "process_name": "explorer.exe", "command_line": "explorer.exe",
                "event_id": "1", "raw_log": "explorer.exe started", "status": "new",
            }))
        else:
            ids.append(insert_event(conn, {
                "timestamp": _now_str(-random.randint(0, 600)), "host": host, "source_ip": ip,
                "destination_ip": None, "username": "user1", "event_type": "authentication",
                "action": "successful_login", "severity": "LOW", "source": "simulation",
                "os": "Linux", "process_name": "sshd", "command_line": None,
                "event_id": "AUTH_OK",
                "raw_log": f"Accepted password for user1 from {ip} port 22 ssh2",
                "status": "new",
            }))
    conn.commit()
    return ids


SIMULATORS = {
    "brute_force": simulate_brute_force,
    "suspicious_powershell": simulate_suspicious_powershell,
    "privilege_escalation": simulate_privilege_escalation,
    "auth_anomaly": simulate_auth_anomaly,
    "normal": simulate_normal_events,
}
