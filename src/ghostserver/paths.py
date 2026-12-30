"""Works out how far an attacker could get, and which fixes stop them best.

The attacker starts on the internet. They can take a server when the firewall
lets them reach an open service AND that service is either dangerous or accepts
a password they already found. This repeats until nothing new falls.
"""

from __future__ import annotations

import copy

LOGIN_PORTS = {22, 445, 3306, 3389, 5432}
DISRUPTION = {"low": 0, "medium": 1, "high": 2}


def _allowed(env: dict, source: dict | None, target: dict, port: int) -> bool:
    if source is not None and source["name"] == target["name"]:
        return False
    names = {"internet"} if source is None else {source["zone"], source["name"]}
    return any(
        rule["from"] in names and rule["to"] in (target["zone"], target["name"])
        and (rule["ports"] == "any" or port in rule["ports"])
        for rule in env["rules"]
    )


def attack(env: dict) -> dict:
    """Return {"steps", "taken", "critical"}. Hosts need services and findings."""
    hosts = env["hosts"]
    taken: set[str] = set()
    loot: dict[str, str] = {}  # password -> server it was found on
    reached: list[dict | None] = [None]  # None = the internet
    steps = []
    progress = True
    while progress:
        progress = False
        for target in hosts:
            step = None if target["name"] in taken else _way_in(env, reached, target, loot)
            if step:
                taken.add(target["name"])
                steps.append(step)
                reached.append(target)
                for password in target.get("holds", []):
                    loot.setdefault(password, target["name"])
                progress = True
    return {"steps": steps, "taken": [s["to"] for s in steps],
            "critical": [h["name"] for h in hosts if h.get("critical") and h["name"] in taken]}


def _way_in(env: dict, reached: list, target: dict, loot: dict) -> dict | None:
    for source in reached:
        for service in target["services"]:
            port = service["port"]
            if not _allowed(env, source, target, port):
                continue
            base = {"from": source["name"] if source else "internet", "to": target["name"], "port": port}
            for finding in target["findings"]:
                if finding["way_in"] and finding["port"] == port:
                    return {**base, "how": finding["title"]}
            if port in LOGIN_PORTS:
                for password in target.get("accepts", []):
                    if password in loot:
                        return {**base, "how": f"Stolen password “{password}” from {loot[password]}"}
    return None


def route_to(result: dict, name: str) -> list[dict]:
    """The chain of steps from the internet to one server."""
    by_target = {s["to"]: s for s in result["steps"]}
    route = []
    while name != "internet":
        route.append(by_target[name])
        name = by_target[name]["from"]
    return route[::-1]


# --- fixes ---------------------------------------------------------------------


def change_environment(env: dict, fix: dict) -> None:
    """Apply a fix to the network data. Also used to try a fix out before proposing it."""
    hosts = {h["name"]: h for h in env["hosts"]}
    if fix["kind"] == "retire":
        hosts[fix["host"]].update(retired=True, services=[], findings=[])
    elif fix["kind"] == "close_port":
        host = hosts[fix["host"]]
        for field in ("services", "findings"):
            host[field] = [x for x in host.get(field, []) if x["port"] != fix["port"]]
    elif fix["kind"] == "separate":
        rule = next(r for r in env["rules"] if r["id"] == fix["rule"])
        env["rules"].remove(rule)
        for flow in env.get("required_flows", []):  # keep only what the business needs
            if hosts[flow["from"]]["zone"] == rule["from"] and hosts[flow["to"]]["zone"] == rule["to"]:
                env["rules"].append({"id": f"keep-{flow['from']}-{flow['to']}-{flow['port']}", "from": flow["from"],
                                     "to": flow["to"], "ports": [flow["port"]]})
    elif fix["kind"] == "change_password":
        # The old password stops working everywhere, so stolen copies are useless.
        for host in env["hosts"]:
            for field in ("holds", "accepts"):
                host[field] = [p for p in host.get(field, []) if p != fix["password"]]
    else:
        raise ValueError(f"Unknown fix: {fix['kind']}")


def broken_flows(env: dict) -> list[str]:
    """Business traffic that would no longer work. Hosts need services."""
    hosts = {h["name"]: h for h in env["hosts"]}
    broken = []
    for flow in env.get("required_flows", []):
        source, target = hosts[flow["from"]], hosts[flow["to"]]
        port_open = any(s["port"] == flow["port"] for s in target["services"])
        if not source["services"] or not port_open or not _allowed(env, source, target, flow["port"]):
            broken.append(f"{flow['from']} to {flow['to']} on port {flow['port']}")
    return broken


def _candidates(env: dict):
    for host in env["hosts"]:
        name = host["name"]
        if host["ghost"] and host["services"]:
            yield {"id": f"retire:{name}", "kind": "retire", "host": name, "disruption": "low",
                   "title": f"Shut down {name}", "why": "; ".join(host["ghost_reasons"]) + ".",
                   "manual": f"Take a backup of {name}, then power it off and remove its DNS and firewall entries."}
        for finding in host["findings"]:
            if finding["port"] == 23 or finding["way_in"] and not host["ghost"]:
                yield {"id": f"close_port:{name}:{finding['port']}", "kind": "close_port", "host": name,
                       "port": finding["port"], "disruption": "low" if host["ghost"] else "high",
                       "title": f"Close port {finding['port']} on {name}", "why": f"{finding['title']}. {finding['detail']}",
                       "manual": f"Stop the service on port {finding['port']} of {name} and block the port in the firewall."}
        if host["ghost"]:  # even after a shutdown: someone may already have copied the password
            for password in host.get("holds", []):
                yield {"id": f"change_password:{password}", "kind": "change_password", "password": password,
                       "disruption": "medium", "title": f"Change the “{password}” password",
                       "why": f"A copy was stored on the forgotten server {name}.",
                       "manual": f"Create a new password for {password} and update every system that uses it."}
    for rule in env["rules"]:
        if rule["ports"] == "any" and rule["from"] != rule["to"] and rule["from"] != "internet":
            yield {"id": f"separate:{rule['id']}", "kind": "separate", "rule": rule["id"], "disruption": "medium",
                   "title": f"Separate the {rule['from']} and {rule['to']} networks",
                   "why": f"Every server in {rule['from']} can reach every server in {rule['to']}.",
                   "manual": f"Replace the open firewall rule {rule['id']} with only the traffic the business needs."}


def propose(env: dict) -> list[dict]:
    """Every useful fix, best first. Each is tried on a copy of the network first."""
    now = attack(env)
    fixes, seen = [], set()
    for fix in _candidates(env):
        if fix["id"] in seen:
            continue
        seen.add(fix["id"])
        trial = copy.deepcopy(env)
        change_environment(trial, fix)
        if broken_flows(trial):
            continue  # never suggest something that stops the business
        then = attack(trial)
        fixes.append({**fix, "before": len(now["taken"]), "after": len(then["taken"]),
                      "critical_before": len(now["critical"]), "critical_after": len(then["critical"])})
    fixes.sort(key=lambda f: (f["critical_after"], f["after"], DISRUPTION[f["disruption"]], f["id"]))
    return fixes


def short_plan(env: dict) -> list[str]:
    """A few fixes that together keep the attacker out.

    Picks the best fix each time, so it is short but not always the shortest possible.
    """
    env, plan = copy.deepcopy(env), []
    while attack(env)["taken"]:
        best = next(iter(propose(env)), None)
        if best is None or (best["critical_after"], best["after"]) >= (best["critical_before"], best["before"]):
            break
        plan.append(best["id"])
        change_environment(env, best)
    return plan
