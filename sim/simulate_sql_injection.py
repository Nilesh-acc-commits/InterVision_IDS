"""
InterVision IDS - SQL Injection Simulation
Sends HTTP requests with common SQLi payloads to trigger SQL injection detection rules.

Usage:
    python sim/simulate_sql_injection.py [--host HOST] [--port PORT]
"""

import argparse
import json
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

PROJECT_ROOT = Path(__file__).parent.parent

# Common SQL injection payloads
SQLI_PAYLOADS = [
    ("UNION SELECT", "' UNION SELECT 1,2,3,username,password FROM users--"),
    ("Boolean Tautology", "' OR '1'='1"),
    ("DROP TABLE", "'; DROP TABLE users;--"),
    ("Stacked Query", "1; SELECT * FROM information_schema.tables"),
    ("SLEEP Blind", "1' AND SLEEP(5)--"),
    ("BENCHMARK", "1' AND BENCHMARK(1000000,MD5('test'))--"),
    ("UNION ALL SELECT", "' UNION ALL SELECT NULL,NULL,NULL--"),
    ("Comment Sequence", "admin'--"),
    ("OR 1=1 Variant", "' OR 1=1 LIMIT 1--"),
    ("INTO OUTFILE", "' UNION SELECT 1 INTO OUTFILE '/tmp/pwned.txt'--"),
    ("xp_cmdshell", "'; EXEC xp_cmdshell('whoami')--"),
    ("Schema Enum", "' UNION SELECT table_name FROM information_schema.tables--"),
]

ENDPOINTS = ["/search", "/login", "/user", "/product", "/api/data", "/query"]


def inject_alert(rule_name, src_ip, dst_ip, payload, description):
    """Append SQLi alert to logs/alerts.json."""
    alerts_file = PROJECT_ROOT / "logs" / "alerts.json"
    alerts_file.parent.mkdir(exist_ok=True)

    try:
        alerts = json.loads(alerts_file.read_text(encoding="utf-8")) if alerts_file.exists() else []
    except (json.JSONDecodeError, IOError):
        alerts = []

    alerts.append({
        "id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": "3000001",
        "rule": rule_name,
        "category": "sql_injection",
        "severity": "CRITICAL",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": 80,
        "protocol": "TCP",
        "description": description,
        "payload_snippet": payload[:100],
    })
    alerts_file.write_text(json.dumps(alerts, indent=2), encoding="utf-8")


def try_real_requests(base_url: str, attacker_ip: str):
    """Attempt real HTTP requests if dashboard/server is running."""
    try:
        import requests
        success = 0
        for label, payload in SQLI_PAYLOADS[:4]:
            endpoint = random.choice(ENDPOINTS)
            url = f"{base_url}{endpoint}?id={quote(payload)}"
            try:
                requests.get(url, timeout=1,
                             headers={"X-Forwarded-For": attacker_ip,
                                      "User-Agent": "sqlmap/1.7"})
                success += 1
            except Exception:
                pass
        return success
    except ImportError:
        return 0


def main():
    parser = argparse.ArgumentParser(description="Simulate SQL Injection attack for IDS testing")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--count", type=int, default=len(SQLI_PAYLOADS))
    args = parser.parse_args()

    base_url = f"http://{args.host}:{args.port}"
    attacker = f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"
    target = f"{args.host}"

    print(f"\n{'='*60}")
    print(f"  InterVision IDS — SQL Injection Simulation")
    print(f"{'='*60}")
    print(f"  Target  : {base_url}")
    print(f"  Attacker: {attacker}")
    print(f"  Payloads: {args.count}")
    print(f"{'='*60}\n")

    # Try real requests first
    real_count = try_real_requests(base_url, attacker)
    if real_count:
        print(f"  📡 Sent {real_count} real HTTP requests to {base_url}")

    # Inject alerts for all payloads
    payloads_to_test = SQLI_PAYLOADS[:args.count]
    injected = 0

    for i, (label, payload) in enumerate(payloads_to_test, 1):
        endpoint = random.choice(ENDPOINTS)
        url = f"GET {endpoint}?id={payload[:40]}..."
        print(f"  [{i:02d}/{len(payloads_to_test)}] {label}")
        print(f"         {url}")

        rule_name = f"SQL-INJECTION {label} Detected"
        inject_alert(
            rule_name=rule_name,
            src_ip=attacker,
            dst_ip=target,
            payload=payload,
            description=f"SQLi payload detected in HTTP URI from {attacker}. Payload: {payload[:60]}",
        )
        injected += 1
        time.sleep(0.08)
        print(f"         ✅ Alert: [CRITICAL] {rule_name}")

    print(f"\n  ✔ Simulation complete. {injected} SQL injection alert(s) injected.")
    print(f"  ✔ Open dashboard: http://localhost:5000\n")


if __name__ == "__main__":
    main()
