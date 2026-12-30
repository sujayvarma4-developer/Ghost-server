"""The automatic loop: scan, report, wait for an admin, fix, check, undo if wrong."""

from __future__ import annotations

import copy
import json
import threading
from datetime import datetime

from .analyst import RulesAnalyst, explain
from .audit import AuditLog
from .paths import attack, broken_flows, propose, route_to, short_plan
from .risk import assess, risk_score
from .scanner import scan


class FixError(Exception):
    pass


def build_state(environment: dict, found: dict[str, list[dict]]) -> dict:
    """Turn scan results plus known facts into findings, attack routes and fixes."""
    env = copy.deepcopy(environment)
    env.setdefault("rules", [])
    known = {h["ip"] for h in env.setdefault("hosts", [])}
    has_inventory = bool(known)
    for ip in found:
        if ip not in known:
            env["hosts"].append({"ip": ip, "name": ip, "role": "Unknown", "zone": "unknown",
                                 "in_inventory": False if has_inventory else None})
    env["hosts"] = [assess(h, found.get(h["ip"], [])) for h in env["hosts"]]
    result = attack(env)
    exposed = {r["to"] for r in env["rules"] if r["from"] == "internet"}
    for host in env["hosts"]:
        host["taken"] = host["name"] in result["taken"]
        live = bool(host["services"])
        host["risk"] = risk_score(host, host["taken"], host["zone"] in exposed) if live else 0
    result["routes"] = {name: route_to(result, name) for name in result["critical"]}
    # Servers we expected to hear from. While any are silent, "no attack route" proves nothing.
    silent = [h["name"] for h in env["hosts"] if not h["services"] and not h.get("retired")]
    return {"env": env, "silent": silent, "hosts": env["hosts"], "attack": result, "fixes": propose(env), "plan": short_plan(env)}


class Engine:
    def __init__(self, network, audit: AuditLog, analyst=None):
        self.network, self.audit = network, audit
        self.analyst = analyst or RulesAnalyst()
        self.lock = threading.RLock()  # one scan or fix at a time
        self.state: dict = {}
        self.history: list[dict] = []  # fixes that were decided on
        self.rejected: set[str] = set()
        self.report: dict = {}
        self._open: set[tuple[str, int]] = set()  # what the last scan saw
        self.last_scan = ""
        self.scan_error = ""
        self._explained = ""
        self._stop = threading.Event()

    # --- scanning ------------------------------------------------------------

    def _look(self) -> dict:
        env = self.network.environment
        found = scan([h["ip"] for h in env["hosts"]], self.network.port_offset, self.network.scan_timeout,
                     frozenset(self._open))
        self._open = {(ip, s["port"]) for ip, services in found.items() for s in services}
        return build_state(env, found)

    def scan(self, actor: str = "automatic") -> dict:
        with self.lock:
            self.state = self._look()
            self.last_scan = datetime.now().astimezone().isoformat(timespec="seconds")
            self.scan_error = ""
            # Explain (and log) only when something changed: a Claude call costs money.
            now = json.dumps([self.state["attack"], self.state["fixes"], self.state["hosts"], self.state["silent"]], sort_keys=True)
            if now != self._explained:
                self._explained = now
                self._explain(now)
                ghosts = sum(h["ghost"] and bool(h["services"]) for h in self.state["hosts"])
                self.audit.add(actor, "Scan found a change",
                               f"{ghosts} forgotten servers, {len(self.state['attack']['taken'])} servers at risk")
            return self.state

    def _explain(self, wanted: str) -> None:
        self.report = explain(RulesAnalyst(), self.state)
        if isinstance(self.analyst, RulesAnalyst):
            return
        # A real AI model can take a minute, so show the rules' text until it answers.
        self.report["problem"] = f"Waiting for {self.analyst.name}..."
        state = self.state

        def ask():
            answer = explain(self.analyst, state)
            with self.lock:
                if self._explained == wanted:  # the network has not changed since
                    self.report = answer

        threading.Thread(target=ask, daemon=True).start()

    def start_monitor(self, seconds: float) -> None:
        def loop():
            while not self._stop.wait(seconds):
                try:
                    self.scan()
                except Exception as exc:  # keep watching, but show the problem
                    self.scan_error = f"{type(exc).__name__}: {exc}"

        threading.Thread(target=loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    # --- admin decisions -------------------------------------------------------

    def _find(self, fix_id: str) -> dict:
        fix = next((f for f in self.state.get("fixes", []) if f["id"] == fix_id), None)
        if fix is None:
            raise FixError("This fix is no longer needed or does not exist.")
        return fix

    def reject(self, fix_id: str, actor: str) -> None:
        with self.lock:
            fix = self._find(fix_id)
            self.rejected.add(fix_id)
            self.audit.add(actor, "Rejected a fix", fix["title"])

    def approve(self, fix_id: str, actor: str) -> dict:
        """Run one approved fix, then scan again to prove it worked."""
        with self.lock:
            self.scan(actor)  # the network may have changed since the admin looked
            fix = self._find(fix_id)
            if fix_id in self.rejected:
                raise FixError("This fix was rejected. Reconsider it first.")
            up_before = {(h["name"], s["port"]) for h in self.state["hosts"] for s in h["services"]}
            snap = self.network.snapshot()
            self.audit.add(actor, "Approved a fix", fix["title"])
            problem = ""
            try:
                self.network.apply(fix)
                problem = self._check(fix, up_before)
            except Exception as exc:
                problem = f"The fix stopped with an error ({type(exc).__name__}: {exc})"
            record = {**fix, "by": actor, "time": datetime.now().astimezone().isoformat(timespec="seconds"),
                      "status": "fixed", "problem": problem, "_snap": snap}
            if problem:
                self.network.restore(snap)
                record["status"] = "undone"
                self.audit.add("automatic", "Undid a fix", f"{fix['title']}: {problem}")
            else:
                self.audit.add("automatic", "Checked a fix: it worked", fix["title"])
            self.history.insert(0, record)
            self.scan(actor)
            return record

    def _check(self, fix: dict, up_before: set) -> str:
        """Return "" if the fix worked and harmed nothing, else what went wrong."""
        seen = self._look()
        up = {(h["name"], s["port"]) for h in seen["hosts"] for s in h["services"]}
        if fix["kind"] == "retire":
            expected_down = {x for x in up_before if x[0] == fix["host"]}
        elif fix["kind"] == "close_port":
            expected_down = {(fix["host"], fix["port"])}
        else:
            expected_down = set()
        if expected_down & up:
            return "The service is still answering"
        lost = up_before - up - expected_down
        if lost:
            return "Other services stopped answering: " + ", ".join(f"{n}:{p}" for n, p in sorted(lost))
        if any(f["id"] == fix["id"] for f in seen["fixes"]):
            return "The problem is still there"
        broken = broken_flows(seen["env"])
        return "Business traffic is blocked: " + "; ".join(broken) if broken else ""

    def undo(self, actor: str) -> None:
        """Undo the most recent fix that is still in place."""
        with self.lock:
            record = next((r for r in self.history if r["status"] == "fixed"), None)
            if record is None:
                raise FixError("There is nothing to undo.")
            self.network.restore(record["_snap"])
            record["status"] = "undone"
            record["problem"] = f"Undone by {actor}"
            self.audit.add(actor, "Undid a fix", record["title"])
            self.scan(actor)

    def reconsider(self, fix_id: str, actor: str) -> None:
        with self.lock:
            fix = self._find(fix_id)
            self.rejected.discard(fix_id)
            self.audit.add(actor, "Reopened a rejected fix", fix["title"])

    def reset(self, actor: str) -> None:
        with self.lock:
            self.network.reset()
            self.history.clear()
            self.rejected.clear()
            self.audit.add(actor, "Reset the practice network")
            self.scan(actor)

    def view(self) -> dict:
        """What the dashboard shows."""
        with self.lock:
            env = self.state["env"]
            return {
                "name": env.get("name", ""), "last_scan": self.last_scan, "scan_error": self.scan_error,
                "hosts": self.state["hosts"], "silent": self.state["silent"], "attack": self.state["attack"], "plan": self.state["plan"],
                "fixes": [{**f, "rejected": f["id"] in self.rejected} for f in self.state["fixes"]],
                "history": [{k: v for k, v in r.items() if k != "_snap"} for r in self.history],
                "report": self.report, "audit": self.audit.entries()[-40:][::-1], "audit_ok": self.audit.verify(),
            }
