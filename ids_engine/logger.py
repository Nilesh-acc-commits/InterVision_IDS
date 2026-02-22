"""
InterVision IDS - Structured Logger
Provides colored console output and JSON file logging.
"""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from colorama import Fore, Back, Style, init
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False

# Ensure logs directory exists
LOG_DIR = Path(__file__).parent.parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
LOG_FILE = LOG_DIR / "ids_engine.log"

# Severity color map
SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT if COLORAMA_AVAILABLE else "",
    "HIGH":     Fore.RED if COLORAMA_AVAILABLE else "",
    "MEDIUM":   Fore.YELLOW if COLORAMA_AVAILABLE else "",
    "LOW":      Fore.CYAN if COLORAMA_AVAILABLE else "",
    "INFO":     Fore.GREEN if COLORAMA_AVAILABLE else "",
}

SEVERITY_BADGES = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH":     "🟠 HIGH    ",
    "MEDIUM":   "🟡 MEDIUM  ",
    "LOW":      "🔵 LOW     ",
    "INFO":     "🟢 INFO    ",
}

# Category icons
CATEGORY_ICONS = {
    "port_scan":      "🔍",
    "brute_force":    "🔐",
    "sql_injection":  "💉",
    "dos":            "💥",
    "network":        "🌐",
    "unknown":        "❓",
}


class IDSLogger:
    """Structured logger for the InterVision IDS engine."""

    def __init__(self, name: str = "InterVision-IDS"):
        self.name = name
        self._setup_file_logger()

    def _setup_file_logger(self):
        """Configure the underlying Python file logger."""
        self.file_logger = logging.getLogger(self.name)
        self.file_logger.setLevel(logging.DEBUG)

        if not self.file_logger.handlers:
            fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S"
            ))
            self.file_logger.addHandler(fh)

    def _timestamp(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    def _console_print(self, severity: str, category: str, message: str, extra: dict = None):
        """Print colored, formatted line to console."""
        ts = datetime.now().strftime("%H:%M:%S")
        color = SEVERITY_COLORS.get(severity, "")
        reset = Style.RESET_ALL if COLORAMA_AVAILABLE else ""
        badge = SEVERITY_BADGES.get(severity, severity)
        icon = CATEGORY_ICONS.get(category, "❓")

        line = f"{color}[{ts}] {badge} {icon}  {message}{reset}"
        if extra:
            for k, v in extra.items():
                line += f"\n          {Fore.WHITE + Style.DIM if COLORAMA_AVAILABLE else ''}↳ {k}: {v}{reset}"
        print(line)

    def alert(self, severity: str, category: str, rule_name: str,
              src_ip: str, dst_ip: str = None, dst_port: int = None,
              description: str = "", extra: dict = None):
        """Log an IDS alert both to console and file."""
        msg = f"[{rule_name}] {src_ip}"
        if dst_ip:
            msg += f" → {dst_ip}"
        if dst_port:
            msg += f":{dst_port}"
        if description:
            msg += f" | {description}"

        self._console_print(severity, category, msg, extra)

        record = {
            "timestamp": self._timestamp(),
            "type": "alert",
            "severity": severity,
            "category": category,
            "rule": rule_name,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "description": description,
        }
        if extra:
            record["extra"] = extra

        self.file_logger.warning(json.dumps(record))

    def info(self, message: str, category: str = "network"):
        self._console_print("INFO", category, message)
        self.file_logger.info(json.dumps({
            "timestamp": self._timestamp(),
            "type": "info",
            "category": category,
            "message": message,
        }))

    def banner(self):
        """Print the IDS startup banner."""
        banner_text = r"""
  ___       _            __   ___     _
 |_ _|_ __ | |_ ___ _ __ \ \ / (_)___(_) ___  _ __
  | || '_ \| __/ _ \ '__\ \ V /| / __| |/ _ \| '_ \
  | || | | | ||  __/ |    | |  | \__ \ | (_) | | | |
 |___|_| |_|\__\___|_|    |_|  |_|___/_|\___/|_| |_|

        InterVision IDS — Custom Intrusion Detection System
        ════════════════════════════════════════════════════
"""
        if COLORAMA_AVAILABLE:
            print(Fore.CYAN + Style.BRIGHT + banner_text + Style.RESET_ALL)
        else:
            print(banner_text)


# Singleton logger instance
_logger_instance = None


def get_logger() -> IDSLogger:
    """Get or create the singleton IDS logger."""
    global _logger_instance
    if _logger_instance is None:
        _logger_instance = IDSLogger()
    return _logger_instance
