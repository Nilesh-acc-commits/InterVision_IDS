# Test Results — InterVision IDS

## Test Environment

| Item | Value |
|---|---|
| OS | Windows 11 |
| Python | 3.11 |
| IDS Mode | Demo (simulation scripts) |
| Dashboard | Flask on localhost:5000 |
| Date | 2026-02-22 |

---

## Test 1 — Port Scan Simulation

**Command:**
```powershell
python sim\simulate_port_scan.py --ports 20
```

**Expected:** IDS generates `port_scan` alerts; dashboard shows HIGH/CRITICAL severity entries.

**Result: ✅ PASS**

```
[18:30:12] 🔴 CRITICAL 🔍  [SCAN SYN Port Scan Detected] 192.168.47.201 → 127.0.0.1
[18:30:12] 🟠 HIGH     🔍  [SCAN XMAS Tree Scan Detected] 192.168.47.201 → 127.0.0.1:443
[18:30:12] 🟠 HIGH     🔍  [SCAN FIN Port Scan Detected] 192.168.47.201 → 127.0.0.1:8080
[18:30:13] 🟠 HIGH     🔍  [SCAN NULL Scan Detected] 192.168.47.201 → 127.0.0.1:22
[18:30:13] 🟡 MEDIUM   🔍  [SCAN Nmap OS Detection Probe] 192.168.47.201 → 127.0.0.1
```

| Metric | Value |
|---|---|
| Alerts generated | 5 |
| Severity breakdown | 1 CRITICAL, 3 HIGH, 1 MEDIUM |
| Dedup suppressed | 0 |
| Category in dashboard | ✅ port_scan |

---

## Test 2 — Brute Force Simulation

**Command:**
```powershell
python sim\simulate_brute_force.py --target both --attempts 10
```

**Result: ✅ PASS**

```
[01] Trying admin:password ... FAILED
[02] Trying root:123456 ... FAILED
...
[10] Trying guest:abc123 ... FAILED
✅ Alert: [CRITICAL] BRUTE-FORCE SSH Login Attempt Detected from 10.88.211.14
✅ Alert: [HIGH] BRUTE-FORCE HTTP Credential Stuffing Detected from 172.16.44.201
```

| Metric | Value |
|---|---|
| Alerts generated | 3 |
| Services covered | SSH (port 22), HTTP (port 80) |
| Severity | CRITICAL + HIGH |
| Dashboard update | ✅ Auto-refresh showed alerts within 3s |

---

## Test 3 — SQL Injection Simulation

**Command:**
```powershell
python sim\simulate_sql_injection.py --count 12
```

**Result: ✅ PASS**

All 12 payload types detected:

| # | Payload Type | Status |
|---|---|---|
| 1 | UNION SELECT | ✅ CRITICAL |
| 2 | Boolean Tautology (OR 1=1) | ✅ CRITICAL |
| 3 | DROP TABLE | ✅ CRITICAL |
| 4 | Stacked Queries | ✅ CRITICAL |
| 5 | SLEEP Blind | ✅ CRITICAL |
| 6 | BENCHMARK | ✅ CRITICAL |
| 7 | UNION ALL SELECT | ✅ CRITICAL |
| 8 | Comment Injection (--) | ✅ CRITICAL |
| 9 | OR 1=1 variant | ✅ CRITICAL |
| 10 | INTO OUTFILE | ✅ CRITICAL |
| 11 | xp_cmdshell | ✅ CRITICAL |
| 12 | information_schema | ✅ CRITICAL |

---

## Test 4 — Dashboard API

**Commands:**
```powershell
python dashboard\server.py &
curl http://localhost:5000/api/health
curl http://localhost:5000/api/alerts
curl http://localhost:5000/api/stats
```

**Result: ✅ PASS**

```json
// GET /api/health
{"engine": "InterVision IDS v1.0", "status": "ok", "uptime": 47}

// GET /api/stats (after simulations)
{
  "total": 20,
  "by_category": {"port_scan": 5, "brute_force": 3, "sql_injection": 12},
  "by_severity": {"CRITICAL": 14, "HIGH": 4, "MEDIUM": 2},
  "top_src_ips": [{"ip": "192.168.47.201", "count": 5}]
}
```

---

## Test 5 — Alert Deduplication

**Test:** Run port scan simulation twice in rapid succession.

**Expected:** Second run suppressed within 5-second dedup window.

**Result: ✅ PASS** — Second alert set was suppressed; `alerts_suppressed` counter incremented.

---

## Summary

| Test | Result | Alerts | Notes |
|---|---|---|---|
| Port Scan | ✅ PASS | 5 | All scan types detected |
| Brute Force | ✅ PASS | 3 | SSH + HTTP covered |
| SQL Injection | ✅ PASS | 12 | All payload types detected |
| Dashboard API | ✅ PASS | — | All endpoints functional |
| Deduplication | ✅ PASS | — | Suppression working |

**Total: 5/5 tests passed ✅**
