"""
InterVision IDS - Dashboard API Server
Flask-based REST API serving alert data + React-free SPA dashboard.

Endpoints:
    GET /                -> serves dashboard/index.html
    GET /api/alerts      -> last 100 alerts (JSON)
    GET /api/stats       -> summary statistics (JSON)
    GET /api/health      -> health check
    POST /api/clear      -> clear all alerts (testing)

Usage:
    python dashboard/server.py [--port 5000]
"""

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Ensure ids_engine/ is importable
PROJECT_ROOT = Path(__file__).parent.parent
IDS_ENGINE_DIR = PROJECT_ROOT / "ids_engine"
sys.path.insert(0, str(IDS_ENGINE_DIR))
sys.path.insert(0, str(PROJECT_ROOT))

LOG_DIR    = PROJECT_ROOT / "logs"
ALERTS_FILE = LOG_DIR / "alerts.json"
DASHBOARD_DIR = Path(__file__).parent

try:
    from flask import Flask, jsonify, request, send_from_directory, send_file
    from flask_cors import CORS
except ImportError:
    print("Flask not installed. Run: pip install flask flask-cors")
    sys.exit(1)

app = Flask(__name__, static_folder=str(DASHBOARD_DIR), static_url_path="")
CORS(app)

SERVER_START_TIME = time.time()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def load_alerts():
    """Load alerts from JSON file."""
    if not ALERTS_FILE.exists():
        return []
    try:
        return json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, IOError):
        return []


def compute_stats(alerts: list) -> dict:
    """Derive summary statistics from alert list."""
    from collections import defaultdict

    by_category = defaultdict(int)
    by_severity = defaultdict(int)
    by_src_ip   = defaultdict(int)
    by_rule     = defaultdict(int)
    by_hour     = defaultdict(int)

    for a in alerts:
        by_category[a.get("category", "unknown")] += 1
        by_severity[a.get("severity", "unknown")]  += 1
        by_src_ip[a.get("src_ip", "unknown")]      += 1
        by_rule[a.get("rule", "unknown")]           += 1
        ts = a.get("timestamp", "")
        if ts:
            try:
                hour = ts[11:13]  # HH from ISO timestamp
                by_hour[hour] += 1
            except Exception:
                pass

    top_src   = sorted(by_src_ip.items(), key=lambda x: x[1], reverse=True)[:5]
    top_rules = sorted(by_rule.items(),   key=lambda x: x[1], reverse=True)[:5]

    return {
        "total":        len(alerts),
        "by_category":  dict(by_category),
        "by_severity":  dict(by_severity),
        "top_src_ips":  [{"ip": ip, "count": c} for ip, c in top_src],
        "top_rules":    [{"rule": r, "count": c} for r, c in top_rules],
        "by_hour":      dict(by_hour),
        "uptime":       round(time.time() - SERVER_START_TIME),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(str(DASHBOARD_DIR), "index.html")


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "engine": "InterVision IDS v1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "uptime": round(time.time() - SERVER_START_TIME),
    })


@app.route("/api/alerts")
def get_alerts():
    limit = int(request.args.get("limit", 100))
    alerts = load_alerts()
    return jsonify(alerts[-limit:][::-1])  # newest first


@app.route("/api/stats")
def get_stats():
    alerts = load_alerts()
    return jsonify(compute_stats(alerts))


@app.route("/api/clear", methods=["POST"])
def clear_alerts():
    try:
        ALERTS_FILE.write_text("[]", encoding="utf-8")
        return jsonify({"status": "ok", "message": "All alerts cleared."})
    except IOError as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────────────
# Startup
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="InterVision IDS Dashboard Server")
    parser.add_argument("--port", "-p", type=int, default=5000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    if not ALERTS_FILE.exists():
        ALERTS_FILE.write_text("[]", encoding="utf-8")

    print(f"""
  ╔══════════════════════════════════════════════╗
  ║      InterVision IDS — Dashboard Server      ║
  ╠══════════════════════════════════════════════╣
  ║  Dashboard : http://localhost:{args.port:<15} ║
  ║  API Docs  : http://localhost:{args.port}/api  ║
  ║  Alerts    : logs/alerts.json                ║
  ╚══════════════════════════════════════════════╝
    """)

    app.run(host=args.host, port=args.port, debug=args.debug)
