"""Commands:
  demo   start the practice company and the dashboard
  scan   scan a private network you are allowed to test, and write a report (never changes anything)
  audit  check that the activity log was not edited
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .analyst import AnalystError, ClaudeAnalyst, RulesAnalyst, explain
from .audit import AuditLog
from .engine import Engine, build_state
from .lab import Lab
from .report import html_report
from .scanner import allowed_addresses, scan
from .web import Access, make_server

DATA = Path("ghostserver-data")


def _analyst(name: str):
    return ClaudeAnalyst() if name == "claude" else RulesAnalyst()


def load_environment(path: str) -> dict:
    """Read and check the file that describes a real network."""
    env = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(env, dict) or not isinstance(env.get("hosts"), list):
        raise ValueError("The environment file needs a \"hosts\" list.")
    for host in env["hosts"]:
        if not isinstance(host, dict) or not all(isinstance(host.get(k), str) for k in ("ip", "name", "zone")):
            raise ValueError("Every host needs text values for ip, name and zone.")
        host.setdefault("in_inventory", True)
    names = [h["name"] for h in env["hosts"]]
    if len(set(names)) != len(names) or "internet" in names:
        raise ValueError("Host names must be different from each other, and none can be \"internet\".")
    for n, rule in enumerate(env.setdefault("rules", [])):
        ports = rule.get("ports")
        if not rule.get("from") or not rule.get("to") or not (ports == "any" or isinstance(ports, list)):
            raise ValueError("Every rule needs from, to and ports (a list, or \"any\").")
        rule.setdefault("id", f"rule-{n + 1}")
    for flow in env.setdefault("required_flows", []):
        if flow.get("from") not in names or flow.get("to") not in names or not isinstance(flow.get("port"), int):
            raise ValueError("Every required flow needs from and to (host names) and a port number.")
    return env


def cmd_demo(args) -> int:
    admin = os.environ.get("GHOSTSERVER_ADMIN_CODE") or secrets.token_urlsafe(9)
    viewer = os.environ.get("GHOSTSERVER_VIEWER_CODE") or secrets.token_urlsafe(9)
    if admin == viewer:
        raise ValueError("The admin code and the viewer code must be different.")
    with Lab() as lab:
        engine = Engine(lab, AuditLog(DATA / "audit.jsonl"), _analyst(args.ai))
        engine.scan()
        server = make_server(engine, Access(admin, viewer), args.port)
        engine.start_monitor(args.every)
        print(f"GhostServer {__version__}: practice company (simulated)")
        print(f"  Dashboard:   http://127.0.0.1:{args.port}")
        for role, code in (("admin", admin), ("viewer", viewer)):
            given = os.environ.get(f"GHOSTSERVER_{role.upper()}_CODE")
            print(f"  {role.capitalize() + ' code:':<12} {'(the one you set)' if given else code}")
        print("  Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Stopped.")
        finally:
            engine.stop()
            server.server_close()
    return 0


def cmd_scan(args) -> int:
    if not args.i_have_permission:
        raise ValueError("Only scan networks you own or have written permission to test. If so, add --i-have-permission.")
    addresses = allowed_addresses(args.network)
    env = load_environment(args.environment) if args.environment else {"hosts": [], "rules": []}
    env["hosts"] = [h for h in env["hosts"] if h["ip"] in set(addresses)]
    names = {h["name"] for h in env["hosts"]}
    env["required_flows"] = [f for f in env.get("required_flows", []) if {f["from"], f["to"]} <= names]
    print(f"Scanning {len(addresses)} addresses...", flush=True)
    state = build_state(env, scan(addresses))
    live = [h for h in state["hosts"] if h["services"]]
    if not live:
        print("No server answered, so there is no real result.")
        return 2
    report = explain(_analyst(args.ai), state)
    if not env["rules"]:
        report["headline"] = f"{len(live)} live server{'s' * (len(live) != 1)} found."
        report["explanation"] = "Attack routes were not checked, because no firewall rules were given."
        if state["silent"]:
            report["explanation"] += f" These listed servers did not answer: {', '.join(state['silent'])}."
    view = {**state, "name": args.network, "last_scan": datetime.now().astimezone().isoformat(timespec="seconds"),
            "report": report, "history": []}
    Path(args.html).write_text(html_report(view), encoding="utf-8")
    for host in live:
        print(f"  {host['name']:<20} risk {host['risk']:>3}  {'FORGOTTEN  ' if host['ghost'] else ''}"
              f"ports {', '.join(str(s['port']) for s in host['services'])}")
    print(f"Nothing was changed. Report saved: {Path(args.html).resolve()}")
    return 1 if any(h["ghost"] or any(f["way_in"] for f in h["findings"]) for h in live) else 0


def cmd_audit(args) -> int:
    path = Path(args.file)
    if not path.exists():
        raise ValueError(f"No activity log at {path}")
    log = AuditLog(path)  # raises when the log was edited
    print(f"The log is intact: {len(log.entries())} entries.")
    return 0


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    p = argparse.ArgumentParser(prog="ghostserver", description="Finds forgotten servers and fixes them with admin approval.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="start the practice company and the dashboard")
    demo.add_argument("--port", type=int, default=8765)
    demo.add_argument("--every", type=float, default=30, help="seconds between automatic scans (default 30)")
    real = sub.add_parser("scan", help="scan a private network and write a report")
    real.add_argument("network", help="for example 192.168.1.0/24")
    real.add_argument("--environment", help="JSON file with your server list and firewall rules")
    real.add_argument("--html", default="ghostserver-report.html")
    real.add_argument("--i-have-permission", action="store_true")
    for s in (demo, real):
        s.add_argument("--ai", choices=["rules", "claude"], default="rules", help="who writes the explanation")
    log = sub.add_parser("audit", help="check the activity log")
    log.add_argument("file", nargs="?", default=str(DATA / "audit.jsonl"))
    args = p.parse_args(argv)
    if args.command == "demo" and args.every < 5:
        p.error("--every must be 5 or more")
    try:
        return {"demo": cmd_demo, "scan": cmd_scan, "audit": cmd_audit}[args.command](args)
    except (ValueError, RuntimeError, OSError, AnalystError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
