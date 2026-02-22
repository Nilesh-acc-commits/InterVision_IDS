"""
InterVision IDS - Core Engine
Main packet capture and analysis engine using Scapy.
Supports both live capture (requires root/admin) and simulation mode.
"""

import argparse
import os
import sys
import threading
import time
from pathlib import Path

# Allow running directly from ids_engine/ directory
sys.path.insert(0, str(Path(__file__).parent))

from alert_manager import AlertManager
from logger import get_logger
from rule_engine import PacketInfo, RuleEngine

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

PROJECT_ROOT = Path(__file__).parent.parent
RULES_DIR    = PROJECT_ROOT / "rules"
CONFIG_FILE  = PROJECT_ROOT / "config" / "suricata.yaml"

# ─────────────────────────────────────────────────────────────────────────────
# Statistics Counter (thread-safe)
# ─────────────────────────────────────────────────────────────────────────────

class Stats:
    def __init__(self):
        self._lock = threading.Lock()
        self.packets_captured = 0
        self.packets_analyzed = 0
        self.alerts_generated = 0
        self.alerts_suppressed = 0
        self.start_time = time.time()

    def inc(self, field: str, amount: int = 1):
        with self._lock:
            setattr(self, field, getattr(self, field) + amount)

    def report(self) -> dict:
        elapsed = time.time() - self.start_time
        with self._lock:
            return {
                "uptime_seconds": round(elapsed, 1),
                "packets_captured": self.packets_captured,
                "packets_analyzed": self.packets_analyzed,
                "alerts_generated": self.alerts_generated,
                "alerts_suppressed": self.alerts_suppressed,
                "pps": round(self.packets_analyzed / max(elapsed, 1), 1),
            }


stats = Stats()

# ─────────────────────────────────────────────────────────────────────────────
# Packet Processor
# ─────────────────────────────────────────────────────────────────────────────

def process_packet(raw_pkt, rule_engine: RuleEngine, alert_mgr: AlertManager):
    """
    Convert a raw Scapy packet to PacketInfo, then evaluate against all rules.
    For each matching rule, create an alert.
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6

        if not raw_pkt.haslayer(IP):
            return  # Skip non-IP packets

        ip_layer = raw_pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        stats.inc("packets_captured")

        # Build normalized PacketInfo
        pkt = PacketInfo(
            protocol="IP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            size=len(raw_pkt),
        )

        if raw_pkt.haslayer(TCP):
            tcp = raw_pkt[TCP]
            pkt.protocol = "TCP"
            pkt.src_port = tcp.sport
            pkt.dst_port = tcp.dport
            pkt.payload  = bytes(tcp.payload)
            # Decode TCP flags
            flag_map = {0x01: "F", 0x02: "S", 0x04: "R", 0x08: "P",
                        0x10: "A", 0x20: "U", 0x40: "E", 0x80: "C"}
            pkt.flags = "".join(v for k, v in flag_map.items() if tcp.flags & k)

        elif raw_pkt.haslayer(UDP):
            udp = raw_pkt[UDP]
            pkt.protocol = "UDP"
            pkt.src_port = udp.sport
            pkt.dst_port = udp.dport
            pkt.payload  = bytes(udp.payload)

        elif raw_pkt.haslayer(ICMP):
            icmp = raw_pkt[ICMP]
            pkt.protocol = "ICMP"
            pkt.icmp_type = icmp.type

        stats.inc("packets_analyzed")

        # Evaluate rules
        matches = rule_engine.evaluate(pkt)

        for rule, description in matches:
            alert = alert_mgr.add_alert(
                rule_id=rule.sid,
                rule_name=rule.msg,
                category=rule.category,
                severity=rule.severity,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=pkt.dst_port or None,
                protocol=pkt.protocol,
                description=description,
                payload_snippet=(
                    pkt.payload[:100].decode("utf-8", errors="replace")
                    if pkt.payload else None
                ),
            )
            if alert:
                stats.inc("alerts_generated")
            else:
                stats.inc("alerts_suppressed")

    except Exception as e:
        logger = get_logger()
        logger.info(f"Packet processing error: {e}", category="unknown")


# ─────────────────────────────────────────────────────────────────────────────
# Stats Reporter Thread
# ─────────────────────────────────────────────────────────────────────────────

def stats_reporter():
    """Print engine statistics every 30 seconds."""
    logger = get_logger()
    while True:
        time.sleep(30)
        report = stats.report()
        logger.info(
            f"Engine Stats | Uptime: {report['uptime_seconds']}s | "
            f"Packets: {report['packets_analyzed']} | "
            f"Alerts: {report['alerts_generated']} | "
            f"Suppressed: {report['alerts_suppressed']} | "
            f"PPS: {report['pps']}",
            category="network"
        )


# ─────────────────────────────────────────────────────────────────────────────
# Main Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="InterVision IDS Engine — Custom Intrusion Detection System"
    )
    parser.add_argument(
        "--iface", "-i",
        default=None,
        help="Network interface to capture on (default: auto-detect / loopback)"
    )
    parser.add_argument(
        "--rules-dir", "-r",
        default=str(RULES_DIR),
        help="Directory containing .rules files"
    )
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited)"
    )
    parser.add_argument(
        "--filter", "-f",
        default="ip",
        help="BPF filter string (default: 'ip')"
    )
    args = parser.parse_args()

    logger = get_logger()
    logger.banner()

    # Initialize components
    logger.info("Loading detection rules ...", category="network")
    rule_engine = RuleEngine(args.rules_dir)
    logger.info(f"Rule engine ready. {rule_engine.rule_count} rules loaded.", category="network")

    alert_mgr = AlertManager()
    logger.info("Alert manager initialized.", category="network")

    # Start stats reporter thread
    reporter = threading.Thread(target=stats_reporter, daemon=True)
    reporter.start()

    # Start packet capture
    try:
        from scapy.all import sniff

        logger.info(
            f"Starting packet capture on {'auto' if not args.iface else args.iface} "
            f"(filter: '{args.filter}') ...",
            category="network"
        )
        logger.info("Press Ctrl+C to stop the engine.", category="network")

        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=lambda pkt: process_packet(pkt, rule_engine, alert_mgr),
            count=args.count,
            store=False,
        )

    except ImportError:
        logger.info(
            "Scapy not installed. Install with: pip install scapy\n"
            "Running in DEMO mode — inject alerts via simulation scripts.",
            category="unknown"
        )
        # Keep engine alive for dashboard
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass

    except PermissionError:
        logger.info(
            "Permission denied: Packet capture requires administrator/root privileges.\n"
            "Run this script as Administrator (Windows) or with sudo (Linux/Mac).",
            category="unknown"
        )
        sys.exit(1)

    except KeyboardInterrupt:
        logger.info("\nEngine stopped by user.", category="network")
        report = stats.report()
        logger.info(
            f"Final Stats — Packets: {report['packets_analyzed']} | "
            f"Alerts: {report['alerts_generated']} | "
            f"Runtime: {report['uptime_seconds']}s",
            category="network"
        )


if __name__ == "__main__":
    main()
