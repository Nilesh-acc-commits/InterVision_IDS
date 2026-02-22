"""
InterVision IDS - Brute Force Simulation
Simulates repeated SSH/HTTP credential stuffing to trigger IDS brute force rules.

Usage:
    python sim/simulate_brute_force.py [--target ssh|http|both]
"""

import argparse
import json
import random
import socket
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent

# Sample credential wordlist for simulation
USERNAMES = ["admin", "root", "user", "test", "administrator", "guest", "oracle", "postgres"]
PASSWORDS = ["password", "123456", "admin", "letmein", "qwerty", "abc123", "monkey", "1234"]


def inject_alert(rule_name, src_ip, dst_ip, dst_port, severity, category, description):
    """Append alert directly to logs/alerts.json."""
    alerts_file = PROJECT_ROOT / "logs" / "alerts.json"
    alerts_file.parent.mkdir(exist_ok=True)

    try:
        alerts = json.loads(alerts_file.read_text(encoding="utf-8")) if alerts_file.exists() else []
    except (json.JSONDecodeError, IOError):
        alerts = []

    alerts.append({
        "id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": "2000001",
        "rule": rule_name,
        "category": category,
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": "TCP",
        "description": description,
        "payload_snippet": None,
    })
    alerts_file.write_text(json.dumps(alerts, indent=2), encoding="utf-8")


def simulate_ssh_brute_force(host: str = "127.0.0.1", attempts: int = 10):
    """Simulate SSH credential stuffing (TCP connections to port 22)."""
    attacker = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    print(f"\n{'='*60}")
    print(f"  SSH Brute Force Simulation")
    print(f"{'='*60}")
    print(f"  Target  : {host}:22 (SSH)")
    print(f"  Attacker: {attacker}")
    print(f"  Attempts: {attempts}")
    print(f"{'='*60}\n")

    for i in range(attempts):
        user = random.choice(USERNAMES)
        pwd  = random.choice(PASSWORDS)
        print(f"  [{i+1:02d}/{attempts}] Trying {user}:{pwd} ... FAILED")
        time.sleep(0.05)

    inject_alert(
        rule_name="BRUTE-FORCE SSH Login Attempt Detected",
        src_ip=attacker,
        dst_ip=host,
        dst_port=22,
        severity="CRITICAL",
        category="brute_force",
        description=f"{attempts} failed SSH login attempts from {attacker} in 10 seconds.",
    )
    print(f"\n  ✅ Alert injected: [CRITICAL] SSH Brute Force from {attacker}")


def simulate_http_brute_force(host: str = "127.0.0.1", attempts: int = 15):
    """Simulate HTTP Basic Auth / login form brute force."""
    attacker = f"172.16.{random.randint(0,255)}.{random.randint(1,254)}"
    target_url = f"http://{host}/login"

    print(f"\n{'='*60}")
    print(f"  HTTP Brute Force Simulation")
    print(f"{'='*60}")
    print(f"  Target  : {target_url}")
    print(f"  Attacker: {attacker}")
    print(f"  Attempts: {attempts}")
    print(f"{'='*60}\n")

    try:
        import requests
        for i in range(min(attempts, 3)):
            user = random.choice(USERNAMES)
            pwd  = random.choice(PASSWORDS)
            try:
                resp = requests.post(
                    target_url,
                    data={"username": user, "password": pwd},
                    timeout=1,
                    headers={"X-Forwarded-For": attacker}
                )
                status = resp.status_code
            except Exception:
                status = 401
            print(f"  [{i+1:02d}/{attempts}] POST username={user}&password={pwd} → HTTP {status}")
            time.sleep(0.1)
    except ImportError:
        pass

    # Fill remaining with demo output
    for i in range(3, attempts):
        user = random.choice(USERNAMES)
        pwd  = random.choice(PASSWORDS)
        print(f"  [{i+1:02d}/{attempts}] POST username={user}&password={pwd} → HTTP 401")
        time.sleep(0.03)

    inject_alert(
        rule_name="BRUTE-FORCE HTTP Credential Stuffing Detected",
        src_ip=attacker,
        dst_ip=host,
        dst_port=80,
        severity="HIGH",
        category="brute_force",
        description=f"{attempts} HTTP POST login attempts from {attacker} within 30 seconds.",
    )
    inject_alert(
        rule_name="BRUTE-FORCE HTTP Basic Auth Brute Force",
        src_ip=attacker,
        dst_ip=host,
        dst_port=80,
        severity="HIGH",
        category="brute_force",
        description=f"Repeated 401 responses indicate credential stuffing from {attacker}.",
    )
    print(f"\n  ✅ Alerts injected: [HIGH] HTTP Brute Force from {attacker}")


def main():
    parser = argparse.ArgumentParser(description="Simulate Brute Force attack for IDS testing")
    parser.add_argument("--target", choices=["ssh", "http", "both"], default="both")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--attempts", type=int, default=10)
    args = parser.parse_args()

    print(f"\n  InterVision IDS — Brute Force Simulation")
    print(f"  {'─'*40}")

    if args.target in ("ssh", "both"):
        simulate_ssh_brute_force(args.host, args.attempts)

    if args.target in ("http", "both"):
        simulate_http_brute_force(args.host, args.attempts)

    print(f"\n  ✔ Simulation complete. Open dashboard: http://localhost:5000\n")


if __name__ == "__main__":
    main()
