"""
InterVision IDS - Rule Engine
Parses Snort-style .rules files and evaluates rules against packet metadata.
"""

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# Data Structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Rule:
    """Represents a single parsed Snort-style detection rule."""
    raw: str
    action: str           # alert / drop / log
    protocol: str         # tcp / udp / icmp / ip
    src_ip: str
    src_port: str
    direction: str        # -> or <>
    dst_ip: str
    dst_port: str

    # Parsed options
    sid: str = ""
    msg: str = ""
    flags: str = ""
    content: List[str] = field(default_factory=list)
    pcre: str = ""
    threshold_count: int = 0
    threshold_seconds: int = 0
    threshold_track: str = "by_src"
    classtype: str = ""
    priority: int = 3
    rev: int = 1
    nocase: bool = False
    itype: int = -1

    # Derived
    category: str = ""

    @property
    def severity(self) -> str:
        mapping = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
        return mapping.get(self.priority, "LOW")


@dataclass
class PacketInfo:
    """Normalized packet metadata passed to rule evaluator."""
    protocol: str          # TCP / UDP / ICMP / IP
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    flags: str = ""        # TCP flags: S, A, F, R, P, U
    icmp_type: int = -1
    payload: bytes = b""
    size: int = 0


# ─────────────────────────────────────────────────────────────────────────────
# Rule Parser
# ─────────────────────────────────────────────────────────────────────────────

RULE_PATTERN = re.compile(
    r"^(alert|drop|log|pass)\s+"           # action
    r"(tcp|udp|icmp|ip)\s+"                # protocol
    r"(\S+)\s+(\S+)\s+"                    # src_ip  src_port
    r"(->|<>)\s+"                          # direction
    r"(\S+)\s+(\S+)\s+"                    # dst_ip  dst_port
    r"\((.+)\)$",                          # options block
    re.IGNORECASE | re.DOTALL
)

OPTION_MSG      = re.compile(r'msg\s*:\s*"([^"]+)"', re.IGNORECASE)
OPTION_SID      = re.compile(r'\bsid\s*:\s*(\d+)', re.IGNORECASE)
OPTION_REV      = re.compile(r'\brev\s*:\s*(\d+)', re.IGNORECASE)
OPTION_FLAGS    = re.compile(r'\bflags\s*:\s*([A-Z,!]+)', re.IGNORECASE)
OPTION_CONTENT  = re.compile(r'\bcontent\s*:\s*"([^"]+)"', re.IGNORECASE)
OPTION_PCRE     = re.compile(r'\bpcre\s*:\s*"([^"]+)"', re.IGNORECASE)
OPTION_CLASS    = re.compile(r'\bclasstype\s*:\s*([^\s;]+)', re.IGNORECASE)
OPTION_PRIORITY = re.compile(r'\bpriority\s*:\s*(\d)', re.IGNORECASE)
OPTION_ITYPE    = re.compile(r'\bitype\s*:\s*(\d+)', re.IGNORECASE)
OPTION_THRESH   = re.compile(
    r'threshold\s*:\s*type\s+(?:both|limit|threshold)\s*,'
    r'\s*track\s*(by_src|by_dst)\s*,'
    r'\s*count\s*(\d+)\s*,'
    r'\s*seconds\s*(\d+)',
    re.IGNORECASE
)

CLASSTYPE_TO_CATEGORY = {
    "network-scan":           "port_scan",
    "attempted-admin":        "brute_force",
    "attempted-user":         "brute_force",
    "web-application-attack": "sql_injection",
    "denial-of-service":      "dos",
}


def _parse_options(opts_str: str, rule: Rule):
    """Populate rule fields from the options string."""
    m = OPTION_MSG.search(opts_str)
    if m:
        rule.msg = m.group(1)
        # Derive category from category prefix in msg
        prefix = rule.msg.split()[0].lower().rstrip("-")
        for token in ["port_scan", "brute_force", "sql_injection", "dos", "scan", "brute"]:
            if token in prefix:
                rule.category = token
                break

    m = OPTION_SID.search(opts_str)
    if m:
        rule.sid = m.group(1)

    m = OPTION_REV.search(opts_str)
    if m:
        rule.rev = int(m.group(1))

    m = OPTION_FLAGS.search(opts_str)
    if m:
        rule.flags = m.group(1)

    for m in OPTION_CONTENT.finditer(opts_str):
        rule.content.append(m.group(1))

    m = OPTION_PCRE.search(opts_str)
    if m:
        rule.pcre = m.group(1)

    m = OPTION_CLASS.search(opts_str)
    if m:
        classtype = m.group(1).strip(";")
        rule.classtype = classtype
        if not rule.category:
            rule.category = CLASSTYPE_TO_CATEGORY.get(classtype, "unknown")

    m = OPTION_PRIORITY.search(opts_str)
    if m:
        rule.priority = int(m.group(1))

    m = OPTION_ITYPE.search(opts_str)
    if m:
        rule.icmp_type = int(m.group(1))

    m = OPTION_THRESH.search(opts_str)
    if m:
        rule.threshold_track   = m.group(1)
        rule.threshold_count   = int(m.group(2))
        rule.threshold_seconds = int(m.group(3))

    if not rule.category:
        rule.category = "unknown"


def parse_rule(line: str) -> Optional[Rule]:
    """Parse a single rule line. Returns None for comments / blank lines."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    m = RULE_PATTERN.match(line)
    if not m:
        return None

    rule = Rule(
        raw=line,
        action=m.group(1).lower(),
        protocol=m.group(2).lower(),
        src_ip=m.group(3),
        src_port=m.group(4),
        direction=m.group(5),
        dst_ip=m.group(6),
        dst_port=m.group(7),
    )
    _parse_options(m.group(8), rule)
    return rule


def load_rules_file(path: str) -> List[Rule]:
    """Load all rules from a .rules file. Returns list of Rule objects."""
    rules = []
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            try:
                rule = parse_rule(line)
                if rule:
                    rules.append(rule)
            except Exception as e:
                print(f"[RuleEngine] Warning: Could not parse rule at line {i}: {e}")
    return rules


# ─────────────────────────────────────────────────────────────────────────────
# Rule Evaluator
# ─────────────────────────────────────────────────────────────────────────────

class ThresholdTracker:
    """
    Tracks packet counts per (rule_id, tracker_key) within sliding time windows.
    Used to evaluate threshold-based rules.
    """

    def __init__(self):
        # {tracker_key: [(timestamp, ...), ...]}
        self._windows: Dict[str, List[float]] = defaultdict(list)

    def check(self, rule: Rule, pkt: PacketInfo) -> bool:
        """
        Returns True if the threshold condition is met (should trigger alert).
        Maintains a sliding window of packet timestamps.
        """
        if rule.threshold_count == 0:
            return True  # No threshold — always match

        track_key = pkt.src_ip if rule.threshold_track == "by_src" else pkt.dst_ip
        cache_key = f"{rule.sid}|{track_key}"
        now = time.time()
        window_start = now - rule.threshold_seconds

        # Prune old entries
        self._windows[cache_key] = [
            t for t in self._windows[cache_key] if t > window_start
        ]
        self._windows[cache_key].append(now)

        count = len(self._windows[cache_key])
        return count >= rule.threshold_count


def _port_matches(rule_port: str, pkt_port: int) -> bool:
    """Check if a packet port matches a rule port spec (any, number, !number)."""
    rule_port = rule_port.strip()
    if rule_port == "any":
        return True
    if rule_port.startswith("!"):
        try:
            return pkt_port != int(rule_port[1:])
        except ValueError:
            return True
    try:
        return pkt_port == int(rule_port)
    except ValueError:
        return True  # Port groups like $HTTP_PORTS — default to match


def _ip_matches(rule_ip: str, pkt_ip: str) -> bool:
    """Simple IP matching. Handles 'any' and negation."""
    rule_ip = rule_ip.strip()
    if rule_ip == "any":
        return True
    if rule_ip.startswith("$"):
        return True  # Variable groups — treated as wildcard
    if rule_ip.startswith("[") and rule_ip.endswith("]"):
        return True  # CIDR group — simplified to wildcard
    return pkt_ip == rule_ip


def _flags_match(rule_flags: str, pkt_flags: str) -> bool:
    """Check if packet TCP flags match rule flag spec."""
    if not rule_flags:
        return True
    pkt_flags = pkt_flags.upper()

    # Handle "S,!A" style (S set, A NOT set)
    for token in rule_flags.split(","):
        token = token.strip()
        if token.startswith("!"):
            if token[1:] in pkt_flags:
                return False
        else:
            # Special case: flags:0 means no flags
            if token == "0":
                return pkt_flags == ""
            if token not in pkt_flags:
                return False
    return True


def _content_matches(rule_contents: List[str], payload: bytes) -> bool:
    """Check if all content keywords appear in the payload."""
    if not rule_contents:
        return True
    payload_str = payload.decode("utf-8", errors="ignore").upper()
    for content in rule_contents:
        if content.upper() not in payload_str:
            return False
    return True


class RuleEngine:
    """
    Loads rules from files and evaluates them against PacketInfo objects.
    Returns list of (Rule, match_details) for matching rules.
    """

    def __init__(self, rules_dir: str):
        self._rules: List[Rule] = []
        self._threshold = ThresholdTracker()
        self._load_rules(rules_dir)

    def _load_rules(self, rules_dir: str):
        """Load all .rules files from the given directory."""
        rules_path = Path(rules_dir)
        for rules_file in sorted(rules_path.glob("*.rules")):
            loaded = load_rules_file(str(rules_file))
            self._rules.extend(loaded)
            print(f"[RuleEngine] Loaded {len(loaded)} rules from {rules_file.name}")
        print(f"[RuleEngine] Total rules loaded: {len(self._rules)}")

    def evaluate(self, pkt: PacketInfo) -> List[Tuple[Rule, str]]:
        """
        Evaluate all rules against packet. Returns list of (rule, description) for matches.
        """
        matches = []

        for rule in self._rules:
            # Protocol check
            if rule.protocol != "ip" and rule.protocol != pkt.protocol.lower():
                continue

            # IP / port checks
            if not _ip_matches(rule.src_ip, pkt.src_ip):
                continue
            if not _ip_matches(rule.dst_ip, pkt.dst_ip):
                continue
            if not _port_matches(rule.src_port, pkt.src_port):
                continue
            if not _port_matches(rule.dst_port, pkt.dst_port):
                continue

            # TCP flags check
            if rule.flags and pkt.protocol.lower() == "tcp":
                if not _flags_match(rule.flags, pkt.flags):
                    continue

            # ICMP type check
            if rule.icmp_type >= 0 and pkt.protocol.lower() == "icmp":
                if pkt.icmp_type != rule.icmp_type:
                    continue

            # Content check (payload matching)
            if rule.content:
                if not _content_matches(rule.content, pkt.payload):
                    continue

            # Threshold check (sliding window)
            if not self._threshold.check(rule, pkt):
                continue

            matches.append((rule, rule.msg))

        return matches

    @property
    def rule_count(self) -> int:
        return len(self._rules)
