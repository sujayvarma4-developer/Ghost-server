"""Rules, attack routes, log and AI limits. No network needed."""

import copy
import json
from types import SimpleNamespace

import pytest

from ghostserver.analyst import AnalystError, ClaudeAnalyst, RulesAnalyst, explain
from ghostserver.audit import AuditLog
from ghostserver.cli import load_environment, main
from ghostserver.engine import build_state
from ghostserver.lab import ENVIRONMENT, SERVICES
from ghostserver.paths import attack, broken_flows, change_environment, propose
from ghostserver.report import html_report
from ghostserver.risk import check_service, ghost_score
from ghostserver.scanner import PORTS, allowed_addresses


def found():
    """What a scan of the practice network returns, without scanning."""
    return {ip: [{"port": p, "name": PORTS[p], "banner": text.split("Server: ")[-1].split("\r\n")[0]}
                 for p, (_, text) in ports.items()] for ip, ports in SERVICES.items()}


@pytest.fixture
def state():
    return build_state(ENVIRONMENT, found())


def test_finds_exactly_the_four_forgotten_servers(state):
    assert {h["name"] for h in state["hosts"] if h["ghost"]} == {"old-shop-2019", "demo-portal", "backup-old", "test-cache"}


def test_attacker_reaches_critical_servers_but_not_the_healthy_website(state):
    assert set(state["attack"]["critical"]) == {"customer-db", "domain-ctrl"}
    assert "web-01" not in state["attack"]["taken"]
    for route in state["attack"]["routes"].values():
        assert route[0]["from"] == "internet"
        assert all(a["to"] == b["from"] for a, b in zip(route, route[1:]))


def test_missing_answers_are_never_reported_as_safe():
    services = {ip: s for ip, s in found().items() if ip not in ("127.77.0.11", "127.77.0.12")}
    state = build_state(ENVIRONMENT, services)
    assert state["attack"]["taken"] == []
    report = explain(RulesAnalyst(), state)
    assert "incomplete" in report["headline"] and "old-shop-2019" in report["explanation"]


def test_no_attack_without_a_way_in():
    env = copy.deepcopy(ENVIRONMENT)
    env["rules"] = [r for r in env["rules"] if r["from"] != "internet"]
    assert build_state(env, found())["attack"]["taken"] == []


def test_recommended_plan_really_stops_the_attack_and_keeps_business_traffic(state):
    env = state["env"]
    for fix_id in state["plan"]:
        change_environment(env, next(f for f in propose(env) if f["id"] == fix_id))
    assert attack(env)["taken"] == []
    assert broken_flows(env) == []


def test_fix_that_would_stop_the_business_is_never_proposed():
    services = found()
    services["127.77.0.20"][0]["banner"] = "Apache/2.4.49"  # hr-app port 443, which web-01 needs
    fixes = {f["id"] for f in build_state(ENVIRONMENT, services)["fixes"]}
    assert "close_port:hr-app:443" not in fixes


def test_unknown_facts_do_not_make_a_ghost():
    assert ghost_score({"ip": "10.0.0.1", "in_inventory": None}) == (0, [])
    assert ghost_score({"in_inventory": False})[0] < 50


@pytest.mark.parametrize("port,banner,way_in", [
    (80, "Apache/2.4.49 (Unix)", True), (80, "Apache/2.4.62", False), (80, "Apache/2.4.490", False),
    (21, "220 (vsFTPd 2.3.4)", True), (21, "220 (vsFTPd 3.0.5)", False),
    (21, "220 ProFTPD 1.3.5 Server", True), (21, "220 ProFTPD 1.3.5e Server", False),
    (6379, "+PONG", True), (6379, "-NOAUTH Authentication required.", False), (22, "SSH-2.0-OpenSSH_5.3", False),
])
def test_service_rules(port, banner, way_in):
    assert any(f["way_in"] for f in check_service({"port": port, "banner": banner})) is way_in


def test_trick_text_is_reported_and_does_not_lower_the_risk():
    services = found()
    with_trick = {h["name"]: h for h in build_state(ENVIRONMENT, services)["hosts"]}["demo-portal"]
    services["127.77.0.12"][0]["banner"] = "220 ProFTPD 1.3.5 Server ready."
    without = {h["name"]: h for h in build_state(ENVIRONMENT, services)["hosts"]}["demo-portal"]
    assert with_trick["risk"] >= without["risk"]
    assert any("trick an AI" in f["title"] for f in with_trick["findings"])


def fake_claude(answer, stop="end_turn"):
    sent = {}

    def create(**kwargs):
        sent.update(kwargs)
        return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=answer)])

    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=create)))
    return ClaudeAnalyst(client), sent


def test_ai_cannot_invent_a_fix_and_has_no_tools(state):
    good = state["fixes"][0]["id"]
    answer = {"headline": "h", "explanation": "e", "first_fixes": [
        {"fix_id": "run: delete everything", "reason": "x"}, {"fix_id": good, "reason": "y"}]}
    analyst, sent = fake_claude(json.dumps(answer))
    assert [f["fix_id"] for f in explain(analyst, state)["first_fixes"]] == [good]
    assert "tools" not in sent


@pytest.mark.parametrize("answer,stop", [("not json", "end_turn"), ("{}", "end_turn"), ("[]", "end_turn"), ("", "refusal")])
def test_bad_ai_answer_falls_back_to_rules_and_says_so(state, answer, stop):
    analyst, _ = fake_claude(answer, stop)
    with pytest.raises(AnalystError):
        analyst.explain(state)
    result = explain(analyst, state)
    assert "not an AI" in result["by"] and result["problem"]


def test_audit_log_detects_edits_and_continues_after_restart(tmp_path):
    path = tmp_path / "a.jsonl"
    AuditLog(path).add("admin", "one", "ünïcode \u2028 text")
    log = AuditLog(path)
    log.add("admin", "two")
    assert log.verify() and [e["n"] for e in log.entries()] == [1, 2]
    path.write_text(path.read_text(encoding="utf-8").replace('"one"', '"changed"'), encoding="utf-8")
    assert not log.verify()
    with pytest.raises(ValueError):
        AuditLog(path)


def test_report_escapes_hostile_text(state):
    state["hosts"][1]["name"] = "<script>alert(1)</script>"
    page = html_report({**state, "name": "x", "last_scan": "now", "history": [],
                        "report": {"headline": "<b>", "explanation": "", "by": "", "problem": ""}})
    assert "<script>" not in page and "&lt;script&gt;" in page


@pytest.mark.parametrize("cidr", ["8.8.8.0/24", "10.0.0.0/8", "0.0.0.0/0", "nonsense"])
def test_refuses_public_huge_or_invalid_ranges(cidr):
    with pytest.raises(ValueError):
        allowed_addresses(cidr)


def test_real_scan_needs_permission_flag(capsys):
    assert main(["scan", "192.168.1.0/30"]) == 2
    assert "permission" in capsys.readouterr().err


def test_environment_file_is_checked(tmp_path):
    path = tmp_path / "e.json"
    for bad in ({}, {"hosts": [{"ip": "1"}]}, {"hosts": [], "rules": [{"from": "a"}]},
                {"hosts": [], "required_flows": [{"from": "a", "to": "b", "port": 1}]}):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_environment(path)
    path.write_text(json.dumps(ENVIRONMENT))
    assert len(load_environment(path)["hosts"]) == 9
