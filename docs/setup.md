# Setup Guide — InterVision IDS

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.9+ | [python.org](https://python.org) |
| pip | 22+ | Included with Python |
| Npcap (Windows) | Latest | Required for Scapy live capture |

## Installation

### Step 1 — Install Npcap (Windows only)

Download and install [Npcap](https://npcap.com/#download) with "WinPcap API-compatible mode" enabled.

### Step 2 — Install Python packages

```powershell
cd InterVision_IDS
pip install -r requirements.txt
```

**requirements.txt includes:**
- `scapy` — packet capture and crafting
- `flask` + `flask-cors` — dashboard API server
- `requests` — HTTP simulation in brute force script
- `colorama` — colored console output
- `pyyaml` — configuration file parsing

### Step 3 — Verify installation

```powershell
python -c "from scapy.all import IP; print('Scapy OK')"
python -c "from flask import Flask; print('Flask OK')"
```

---

## Running the System

### Start the Dashboard Server

```powershell
python dashboard\server.py
```
Dashboard → **http://localhost:5000**

API Endpoints:
| Method | Path | Description |
|---|---|---|
| GET | `/api/alerts` | Last 100 alerts |
| GET | `/api/stats` | Summary statistics |
| GET | `/api/health` | Health check |
| POST | `/api/clear` | Clear all alerts |

### Start the IDS Engine (Live Capture)

> ⚠️ Requires **Administrator** privileges on Windows

```powershell
# In an Admin PowerShell terminal:
python ids_engine\ids_engine.py

# With custom interface:
python ids_engine\ids_engine.py --iface "Ethernet" --filter "tcp or udp"

# Capture only 1000 packets then stop:
python ids_engine\ids_engine.py --count 1000
```

**Engine arguments:**

| Arg | Default | Description |
|---|---|---|
| `--iface` | auto | Network interface name |
| `--rules-dir` | `rules/` | Path to rules directory |
| `--count` | 0 (unlimited) | Packets to capture |
| `--filter` | `ip` | BPF filter expression |

### Run Simulation Scripts (Demo Mode)

No admin rights needed — injects alerts directly to `logs/alerts.json`:

```powershell
# Port scan simulation
python sim\simulate_port_scan.py --ports 30

# Brute force (SSH + HTTP)
python sim\simulate_brute_force.py --target both --attempts 15

# SQL injection (all 12 payload types)
python sim\simulate_sql_injection.py --count 12
```

---

## Configuration

Edit `config/suricata.yaml` to customize:

| Setting | Default | Description |
|---|---|---|
| `ids-engine.port-scan-threshold` | 15 | Unique ports to trigger scan alert |
| `ids-engine.brute-force-threshold` | 5 | Auth attempts to trigger alert |
| `ids-engine.dos-pps-threshold` | 100 | Packets/sec to trigger DoS alert |
| `ids-engine.alert-dedup-window` | 5 | Seconds to suppress duplicate alerts |

### Adding Custom Rules

Create a new `.rules` file in the `rules/` directory:

```
alert tcp any any -> $HOME_NET 4444 (msg:"MALWARE Reverse Shell Port 4444"; flags:S; sid:9000001; rev:1; priority:1;)
```

The rule engine auto-loads all `*.rules` files on startup.
