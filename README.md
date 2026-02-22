# 🛡️ InterVision IDS — Custom Intrusion Detection System

> **Task 5** — Build a Custom Intrusion Detection System (IDS) Using Open Source Tools

A full-stack, network-based Intrusion Detection System built with Python (Scapy-powered packet analysis engine) and a premium real-time web dashboard. Simulates Snort/Suricata-style rule matching and visualizes threats on a Kibana-inspired dark dashboard.

---

## 📋 Features

| Feature | Details |
|---|---|
| 🔍 **Packet Capture** | Scapy-based live capture on any network interface |
| 📏 **Rule Engine** | Snort-style `.rules` parsing with threshold tracking |
| 🚨 **Alert Manager** | Deduplication, persistence, severity scoring |
| 📊 **Web Dashboard** | Dark glassmorphism UI — live charts, alert feed |
| 🎭 **Attack Simulators** | Port scan, brute force, SQL injection scripts |
| 📂 **Logging** | Structured JSON + colored console output |

---

## 🏗 Architecture

```
InterVision_IDS/
├── ids_engine/              # Core Python IDS engine
│   ├── ids_engine.py        # Packet capture & orchestration (Scapy)
│   ├── rule_engine.py       # Snort-style rule parser & evaluator
│   ├── alert_manager.py     # Alert dedup, storage, stats
│   └── logger.py            # Colored console + JSON file logging
├── rules/                   # Detection rules (Snort syntax)
│   ├── port_scan.rules      # SYN/NULL/XMAS/FIN/UDP scan detection
│   ├── brute_force.rules    # SSH/FTP/HTTP/RDP/MySQL brute force
│   ├── sql_injection.rules  # UNION SELECT, SQLi, xp_cmdshell, etc.
│   └── dos.rules            # ICMP flood, SYN flood, UDP flood, Slowloris
├── config/
│   └── suricata.yaml        # Suricata-style IDS configuration
├── sim/                     # Attack simulation scripts
│   ├── simulate_port_scan.py
│   ├── simulate_brute_force.py
│   └── simulate_sql_injection.py
├── dashboard/               # Web dashboard
│   ├── index.html           # SPA dashboard UI
│   ├── styles.css           # Glassmorphism dark design system
│   ├── app.js               # Chart.js + live polling logic
│   └── server.py            # Flask REST API
├── logs/
│   └── alerts.json          # Persistent alert storage
├── docs/
│   ├── setup.md             # Installation guide
│   ├── rules.md             # Detection rules reference
│   └── test_results.md      # Simulation test results
└── requirements.txt
```

---

## 🚀 Quick Start

### 1. Install dependencies

```powershell
cd InterVision_IDS
pip install -r requirements.txt
```

### 2. Run the Dashboard Server

```powershell
python dashboard\server.py
```
Open → **http://localhost:5000**

### 3. Simulate Attacks (in new terminal)

```powershell
# Port scan simulation
python sim\simulate_port_scan.py

# Brute force simulation
python sim\simulate_brute_force.py --target both

# SQL injection simulation
python sim\simulate_sql_injection.py
```

### 4. Run the Live IDS Engine (requires Admin)

```powershell
# Run as Administrator:
python ids_engine\ids_engine.py --filter "tcp or udp or icmp"
```

---

## 🔍 Detection Rules

### Port Scan (`rules/port_scan.rules`)
| Rule | SID | Priority |
|---|---|---|
| SYN Port Scan | 1000001 | HIGH |
| NULL Scan | 1000002 | HIGH |
| XMAS Tree Scan | 1000003 | HIGH |
| FIN Scan | 1000004 | HIGH |
| UDP Port Scan | 1000005 | MEDIUM |
| Nmap OS Detection | 1000006 | HIGH |

### Brute Force (`rules/brute_force.rules`)
| Rule | Port | Priority |
|---|---|---|
| SSH Brute Force | 22 | CRITICAL |
| FTP Brute Force | 21 | CRITICAL |
| HTTP Auth Brute Force | 80 | HIGH |
| RDP Brute Force | 3389 | CRITICAL |
| MySQL Brute Force | 3306 | CRITICAL |

### SQL Injection (`rules/sql_injection.rules`)
- UNION SELECT, OR 1=1, DROP TABLE, Stacked Queries
- SLEEP-based blind, WAITFOR DELAY, BENCHMARK
- xp_cmdshell, INTO OUTFILE, information_schema enumeration

### DoS (`rules/dos.rules`)
- ICMP Flood, SYN Flood, UDP Flood
- HTTP GET Flood, Slowloris, DNS Amplification

---

## 📊 Dashboard

| Panel | Description |
|---|---|
| **Stat Cards** | Total alerts, Critical count, High count, Top attacker IP |
| **By Attack Type** | Doughnut chart — port scan / brute force / SQLi / DoS |
| **By Severity** | Doughnut chart — Critical / High / Medium / Low |
| **Top Attacker IPs** | Ranked list with bar visualization |
| **Live Alert Feed** | Sortable, filterable alert table — auto-refreshes every 3s |

---

## 🧪 Tech Stack

- **Packet Capture**: [Scapy](https://scapy.net/) 2.5
- **Rule Syntax**: [Snort](https://www.snort.org/) / [Suricata](https://suricata.io/) compatible
- **Dashboard API**: [Flask](https://flask.palletsprojects.com/) 3.0 + CORS
- **Charts**: [Chart.js](https://www.chartjs.org/) 4.4
- **UI**: Vanilla HTML/CSS/JS — glassmorphism dark theme

---

## 📚 Documentation

- [Setup Guide](docs/setup.md)
- [Detection Rules Reference](docs/rules.md)
- [Test Results](docs/test_results.md)
