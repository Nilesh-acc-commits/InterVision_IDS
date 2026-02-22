"""
InterVision IDS - Port Scan Simulation
Simulates a TCP SYN port scan against localhost to trigger IDS port scan rules.

Usage:
    python sim/simulate_port_scan.py [--host HOST] [--ports N]

Requirements:
    pip install scapy   (requires Admin/root for raw socket access)
    OR run in --soft mode to inject alerts directly via HTTP API.
"""

import argparse
import json
import sys
import time
import random
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent


def inject_alert_direct(rule_name, src_ip, dst_ip, dst_port, severity, category, description):
    """Directly append an alert to logs/alerts.json for demo purposes."""
    import uuid

    alerts_file = PROJECT_ROOT / "logs" / "alerts.json"
    alerts_file.parent.mkdir(exist_ok=True)

    try:
        alerts = json.loads(alerts_file.read_text(encoding="utf-8")) if alerts_file.exists() else []
    except (json.JSONDecodeError, IOError):
        alerts = []

    alerts.append({
        "id": str(uuid.uuid4())[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": "1000001",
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
    return len(alerts)


def simulate_scapy_scan(host: str, ports: list):
    """Perform a real SYN scan using Scapy (requires admin)."""
    try:
        from scapy.all import IP, TCP, sr1, conf
        conf.verb = 0
        print(f"[PortScan] Starting SYN scan on {host} ({len(ports)} ports) ...")

        open_ports = []
        for port in ports:
            pkt = IP(dst=host) / TCP(dport=port, flags="S")
            resp = sr1(pkt, timeout=0.5)
            if resp and resp.haslayer(TCP):
                tcp = resp[TCP]
                if tcp.flags & 0x12:  # SYN-ACK
                    open_ports.append(port)
                    print(f"  [OPEN]   {host}:{port}")
                elif tcp.flags & 0x14:  # RST-ACK
                    print(f"  [CLOSED] {host}:{port}")
            time.sleep(0.02)

        return open_ports

    except ImportError:
        print("[PortScan] Scapy not available. Using demo mode.")
        return None
    except PermissionError:
        print("[PortScan] Admin/root required for raw sockets. Using demo mode.")
        return None


def simulate_demo_scan(host: str, n_ports: int):
    """Inject synthetic port scan alerts without raw sockets."""
    ports = random.sample(range(1, 49151), n_ports)
    attacker_ip = f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"

    print(f"\n{'='*60}")
    print(f"  InterVision IDS — Port Scan Simulation (Demo Mode)")
    print(f"{'='*60}")
    print(f"  Target  : {host}")
    print(f"  Attacker: {attacker_ip}")
    print(f"  Ports   : {n_ports} random ports")
    print(f"{'='*60}\n")

    for i, port in enumerate(ports[:5], 1):
        print(f"  [{i:02d}/{n_ports}] SYN packet → {host}:{port}")
        time.sleep(0.05)
    print(f"  ... ({n_ports - 5} more packets) ...")

    # Inject alerts
    severities = ["HIGH", "HIGH", "MEDIUM", "HIGH", "CRITICAL"]
    rules = [
        "SCAN SYN Port Scan Detected",
        "SCAN NULL Scan Detected",
        "SCAN XMAS Tree Scan Detected",
        "SCAN FIN Port Scan Detected",
        "SCAN Nmap OS Detection Probe",
    ]

    injected = 0
    for i in range(min(5, n_ports // 3 + 1)):
        rule = rules[i % len(rules)]
        sev  = severities[i % len(severities)]
        port = ports[i]
        count = inject_alert_direct(
            rule_name=rule,
            src_ip=attacker_ip,
            dst_ip=host,
            dst_port=port,
            severity=sev,
            category="port_scan",
            description=f"Detected {n_ports} SYN packets within scan window. Rule: {rule}",
        )
        injected += 1
        print(f"  ✅ Alert injected: [{sev}] {rule} from {attacker_ip}:{port}")
        time.sleep(0.1)

    print(f"\n  ✔ Simulation complete. {injected} alert(s) written to logs/alerts.json")
    print(f"  ✔ Open the dashboard to view: http://localhost:5000\n")


def main():
    parser = argparse.ArgumentParser(description="Simulate a Port Scan attack for IDS testing")
    parser.add_argument("--host", default="127.0.0.1", help="Target host IP")
    parser.add_argument("--ports", type=int, default=20, help="Number of ports to scan")
    parser.add_argument("--live", action="store_true", help="Use Scapy for live scan (requires admin)")
    args = parser.parse_args()

    ports = random.sample(range(1, 49151), args.ports)

    if args.live:
        result = simulate_scapy_scan(args.host, ports)
        if result is None:
            simulate_demo_scan(args.host, args.ports)
    else:
        simulate_demo_scan(args.host, args.ports)


if __name__ == "__main__":
    main()
