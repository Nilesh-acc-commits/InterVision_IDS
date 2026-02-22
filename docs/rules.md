# Detection Rules Reference — InterVision IDS

## Rule Syntax (Snort-style)

```
action proto src_ip src_port direction dst_ip dst_port (options)
```

**Example:**
```
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (
  msg:"BRUTE-FORCE SSH Login Attempt";
  flags:S;
  threshold: type both, track by_src, count 5, seconds 10;
  classtype:attempted-admin;
  sid:2000001;
  rev:4;
  priority:1;
)
```

---

## Variable Groups

| Variable | Default Value |
|---|---|
| `$HOME_NET` | `192.168.0.0/16, 10.0.0.0/8, 127.0.0.0/8` |
| `$EXTERNAL_NET` | `!$HOME_NET` |
| `$HTTP_SERVERS` | `$HOME_NET` |
| `$HTTP_PORTS` | `80` |
| `$SSH_PORTS` | `22` |

---

## Rule Options Reference

| Option | Description | Example |
|---|---|---|
| `msg` | Alert message | `msg:"SCAN Port Scan";` |
| `sid` | Unique rule ID | `sid:1000001;` |
| `rev` | Rule revision | `rev:3;` |
| `priority` | 1=Critical, 2=High, 3=Medium, 4=Low | `priority:1;` |
| `flags` | TCP flag match | `flags:S;` (SYN), `flags:FPU;` (XMAS) |
| `content` | Payload string match | `content:"SELECT";` |
| `nocase` | Case-insensitive content match | `nocase;` |
| `pcre` | Perl-compatible regex | `pcre:"/UNION\s+SELECT/i";` |
| `threshold` | Rate-based detection | `type both, track by_src, count 5, seconds 10` |
| `classtype` | Alert classification | `classtype:web-application-attack;` |
| `itype` | ICMP type match | `itype:8;` (echo request) |
| `dsize` | Packet data size | `dsize:>512;` |

---

## Port Scan Rules (`rules/port_scan.rules`)

| SID | Name | Trigger | Severity |
|---|---|---|---|
| 1000001 | SYN Port Scan | 15+ SYN pkts / 10s from same src | HIGH |
| 1000002 | NULL Scan | 5+ no-flag pkts / 5s | HIGH |
| 1000003 | XMAS Tree Scan | 5+ FIN+PSH+URG pkts / 5s | HIGH |
| 1000004 | FIN Scan | 10+ FIN pkts / 10s | HIGH |
| 1000005 | UDP Port Scan | 20+ UDP pkts / 10s | MEDIUM |
| 1000006 | Nmap OS Detection | SF flag, 0 data | HIGH |
| 1000007 | Horizontal Scan | 20+ SYN to same port / 30s | MEDIUM |

---

## Brute Force Rules (`rules/brute_force.rules`)

| SID | Name | Port | Trigger | Severity |
|---|---|---|---|---|
| 2000001 | SSH Brute Force | 22 | 5 SYN / 10s | CRITICAL |
| 2000002 | FTP Brute Force | 21 | 5 USER / 10s | CRITICAL |
| 2000003 | HTTP Auth | 80 | 5 × 401 / 10s | HIGH |
| 2000004 | RDP Brute Force | 3389 | 5 SYN / 10s | CRITICAL |
| 2000005 | Telnet Brute Force | 23 | 5 SYN / 10s | HIGH |
| 2000006 | MySQL Brute Force | 3306 | 5 conn / 10s | CRITICAL |
| 2000007 | SMTP AUTH | 25 | 10 AUTH / 60s | MEDIUM |
| 2000008 | IMAP Login | 143 | 5 LOGIN / 10s | HIGH |
| 2000009 | HTTP Credential Stuffing | 80 | 10 POST / 30s | HIGH |

---

## SQL Injection Rules (`rules/sql_injection.rules`)

| SID | Attack Type | Signature | Severity |
|---|---|---|---|
| 3000001 | UNION SELECT | `UNION.*SELECT` | CRITICAL |
| 3000002 | Boolean Tautology | `OR.*1=1` | CRITICAL |
| 3000003 | DROP TABLE | `DROP TABLE` | CRITICAL |
| 3000004 | Comment Injection | `--` in URI | HIGH |
| 3000005 | Stacked Queries | `;SELECT\|INSERT\|DROP` | CRITICAL |
| 3000006 | Blind SQLi (SLEEP) | `SLEEP(\d+)` | CRITICAL |
| 3000007 | MSSQL WAITFOR | `WAITFOR DELAY` | CRITICAL |
| 3000008 | MySQL BENCHMARK | `BENCHMARK(` | CRITICAL |
| 3000009 | xp_cmdshell | `xp_cmdshell` | CRITICAL |
| 3000010 | INTO OUTFILE | `INTO OUTFILE` | CRITICAL |
| 3000011 | Schema Enumeration | `information_schema` | HIGH |

---

## DoS Rules (`rules/dos.rules`)

| SID | Attack Type | Protocol | Trigger | Severity |
|---|---|---|---|---|
| 4000001 | ICMP Flood | ICMP | 100 pps | CRITICAL |
| 4000002 | SYN Flood | TCP | 100 SYN/s | CRITICAL |
| 4000003 | UDP Flood | UDP | 100 pps | CRITICAL |
| 4000004 | HTTP GET Flood | TCP/80 | 200 GET / 10s | HIGH |
| 4000005 | Slowloris | TCP/80 | 50 half-open / 30s | HIGH |
| 4000006 | DNS Amplification | UDP/53 | 50 large resp / 10s | HIGH |
| 4000007 | IP Frag Flood | IP | 50 frags / 5s | HIGH |
| 4000008 | LAND Attack | TCP | src_ip = dst_ip | CRITICAL |

---

## Adding Custom Rules

1. Create a `.rules` file in `rules/`
2. Add rules using the syntax above
3. Use SIDs in range `9000000+` for custom rules
4. Restart the IDS engine — rules auto-load on start
