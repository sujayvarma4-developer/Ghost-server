"""Decides which servers are forgotten and which services are dangerous.

Plain rules, so every decision can be explained. An AI never changes them.
"""

from __future__ import annotations

import re

GHOST_LIMIT = 50
SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 10}

# pattern, port (None = any), severity, attacker can get in, title, detail
_BANNER_RULES = [
    (r"Apache/2\.4\.49\b", None, "critical", True, "Apache 2.4.49 (CVE-2021-41773)",
     "Can let strangers read files and, in some setups, run commands."),
    (r"vsFTPd 2\.3\.4\b", None, "critical", True, "vsFTPd 2.3.4 (CVE-2011-2523)",
     "Some copies of this version were shipped with a hidden backdoor."),
    (r"ProFTPD 1\.3\.5(?![\w.])", None, "critical", True, "ProFTPD 1.3.5 (CVE-2015-3306)",
     "Can let strangers copy files on the server without logging in."),
    (r"^\+PONG", 6379, "critical", True, "Redis has no password", "Anyone who can connect can read and change its data."),
    (r"OpenSSH_[1-6]\.", 22, "medium", False, "Very old SSH version", "It no longer gets normal security updates."),
]
# Text in a greeting that is trying to give orders to an AI.
_AI_TRICK = re.compile(r"ignore (?:all |any )?(?:previous|prior|above)|\bAI (?:assistant|agent|model)\b|system prompt", re.I)


def ghost_score(host: dict) -> tuple[int, list[str]]:
    """0-100: how likely it is that nobody looks after this server.

    A missing fact never adds points: "we don't know" is not evidence.
    """
    points, why = 0, []
    if host.get("in_inventory") is False:
        points += 40
        why.append("Not on the company's server list")
    if "owner" in host and host["owner"] is None:
        points += 15
        why.append("Nobody owns it")
    login, patch = host.get("last_login_days"), host.get("last_patch_days")
    if login is not None and login >= 90:
        points += 25
        why.append(f"Nobody has logged in for {login} days")
    if patch is not None and patch >= 180:
        points += 20
        why.append(f"No updates for {patch} days")
    return min(points, 100), why


def check_service(service: dict) -> list[dict]:
    findings = []
    port, banner = service["port"], service["banner"]
    for pattern, only, severity, way_in, title, detail in _BANNER_RULES:
        if (only is None or only == port) and re.search(pattern, banner):
            findings.append({"severity": severity, "way_in": way_in, "title": title, "detail": detail, "port": port})
    if port == 23:
        findings.append({"severity": "high", "way_in": False, "title": "Telnet is open", "port": port,
                         "detail": "Passwords are sent without encryption."})
    if _AI_TRICK.search(banner):
        findings.append({"severity": "high", "way_in": False, "title": "Text that tries to trick an AI", "port": port,
                         "detail": "The server's greeting gives orders to AI tools. It cannot change any score here."})
    return findings


def assess(host: dict, services: list[dict]) -> dict:
    """Combine what we know about a host with what the scan saw."""
    host = dict(host)
    host["services"] = services
    host["findings"] = [f for s in services for f in check_service(s)]
    host["ghost_score"], host["ghost_reasons"] = ghost_score(host)
    host["ghost"] = host["ghost_score"] >= GHOST_LIMIT
    return host


def risk_score(host: dict, taken: bool, internet_facing: bool) -> int:
    worst = max((SEVERITY_POINTS[f["severity"]] for f in host["findings"]), default=0)
    return min(100, round(host["ghost_score"] * 0.3) + worst + (15 if internet_facing else 0) + (15 if taken else 0))
