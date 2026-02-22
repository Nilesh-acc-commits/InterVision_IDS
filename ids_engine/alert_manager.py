"""
InterVision IDS - Alert Manager
Handles alert creation, deduplication, severity scoring, and persistence to JSON.
"""

import json
import os
import threading
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from logger import get_logger

LOG_DIR = Path(__file__).parent.parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
ALERTS_FILE = LOG_DIR / "alerts.json"

# Deduplication window in seconds
DEDUP_WINDOW = 5.0


class Alert:
    """Represents a single IDS alert."""

    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        category: str,
        severity: str,
        src_ip: str,
        dst_ip: Optional[str],
        dst_port: Optional[int],
        protocol: str,
        description: str,
        payload_snippet: Optional[str] = None,
    ):
        self.id = str(uuid.uuid4())[:8]
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.category = category
        self.severity = severity
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.description = description
        self.payload_snippet = payload_snippet

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "rule_id": self.rule_id,
            "rule": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "description": self.description,
            "payload_snippet": self.payload_snippet,
        }


class AlertManager:
    """
    Manages IDS alert lifecycle:
    - Deduplication (suppresses repeated alerts within DEDUP_WINDOW seconds)
    - Persistent JSON storage
    - In-memory alert list for dashboard API
    """

    def __init__(self, max_alerts: int = 500):
        self._lock = threading.Lock()
        self._dedup_cache: dict = {}   # key -> last_seen timestamp
        self._alerts: List[Alert] = []
        self._max_alerts = max_alerts
        self._logger = get_logger()
        self._load_existing_alerts()

    def _load_existing_alerts(self):
        """Load alerts persisted from previous engine runs."""
        if ALERTS_FILE.exists():
            try:
                with open(ALERTS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._logger.info(f"Loaded {len(data)} existing alerts from disk.")
            except (json.JSONDecodeError, IOError):
                pass  # Start fresh if file is corrupt

    def _dedup_key(self, rule_id: str, src_ip: str) -> str:
        return f"{rule_id}|{src_ip}"

    def _is_duplicate(self, key: str) -> bool:
        """Returns True if this alert was already seen within DEDUP_WINDOW."""
        now = datetime.now(timezone.utc).timestamp()
        last_seen = self._dedup_cache.get(key)
        if last_seen and (now - last_seen) < DEDUP_WINDOW:
            return True
        self._dedup_cache[key] = now
        return False

    def _persist(self):
        """Write all alerts to JSON file (thread-safe)."""
        try:
            data = [a.to_dict() for a in self._alerts[-self._max_alerts:]]
            with open(ALERTS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except IOError as e:
            self._logger.info(f"Failed to persist alerts: {e}", category="unknown")

    def add_alert(
        self,
        rule_id: str,
        rule_name: str,
        category: str,
        severity: str,
        src_ip: str,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        protocol: str = "TCP",
        description: str = "",
        payload_snippet: Optional[str] = None,
    ) -> Optional[Alert]:
        """
        Create and store a new alert. Returns the Alert object, or None if deduplicated.
        """
        key = self._dedup_key(rule_id, src_ip)

        with self._lock:
            if self._is_duplicate(key):
                return None  # Suppressed

            alert = Alert(
                rule_id=rule_id,
                rule_name=rule_name,
                category=category,
                severity=severity,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                description=description,
                payload_snippet=payload_snippet,
            )
            self._alerts.append(alert)

            # Keep memory bounded
            if len(self._alerts) > self._max_alerts:
                self._alerts = self._alerts[-self._max_alerts:]

            self._persist()

        # Log to console
        self._logger.alert(
            severity=severity,
            category=category,
            rule_name=rule_name,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            description=description,
        )

        return alert

    def get_alerts(self, limit: int = 100) -> List[dict]:
        """Return the latest `limit` alerts as dicts."""
        with self._lock:
            return [a.to_dict() for a in self._alerts[-limit:]][::-1]

    def get_stats(self) -> dict:
        """Return summary statistics for the dashboard."""
        with self._lock:
            alerts = self._alerts

        by_category = defaultdict(int)
        by_severity = defaultdict(int)
        by_src_ip = defaultdict(int)
        by_rule = defaultdict(int)

        for a in alerts:
            by_category[a.category] += 1
            by_severity[a.severity] += 1
            by_src_ip[a.src_ip] += 1
            by_rule[a.rule_name] += 1

        top_src = sorted(by_src_ip.items(), key=lambda x: x[1], reverse=True)[:5]
        top_rules = sorted(by_rule.items(), key=lambda x: x[1], reverse=True)[:5]

        return {
            "total": len(alerts),
            "by_category": dict(by_category),
            "by_severity": dict(by_severity),
            "top_src_ips": [{"ip": ip, "count": c} for ip, c in top_src],
            "top_rules": [{"rule": r, "count": c} for r, c in top_rules],
        }

    def clear(self):
        """Clear all alerts (for testing)."""
        with self._lock:
            self._alerts.clear()
            self._dedup_cache.clear()
            self._persist()
