"""End to end: real sockets, real fixes, real web requests, all on this computer."""

import http.client
import json
import threading

import pytest

from ghostserver import scanner
from ghostserver.audit import AuditLog
from ghostserver.engine import Engine, FixError
from ghostserver.lab import Lab
from ghostserver.web import Access, make_server


@pytest.fixture(scope="module")
def lab():
    with Lab() as running:
        yield running


@pytest.fixture
def engine(lab, tmp_path):
    lab.reset()
    engine = Engine(lab, AuditLog(tmp_path / "audit.jsonl"))
    engine.scan()
    return engine


@pytest.fixture
def web(engine):
    server = make_server(engine, Access("admin-code", "viewer-code"), 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def call(method, path, body=None, cookie="", **headers):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        sent = {"Content-Type": "application/json", "Cookie": cookie, **{k.replace("_", "-"): v for k, v in headers.items()}}
        conn.request(method, path, None if body is None else json.dumps(body), sent)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, data, (r.getheader("Set-Cookie") or "").split(";")[0]

    yield call
    server.shutdown()
    server.server_close()


def names_up(engine):
    return {h["name"] for h in engine.state["hosts"] if h["services"]}


def test_plan_from_scan_to_safe(engine):
    assert len(names_up(engine)) == 9 and len(engine.state["attack"]["taken"]) == 8
    for fix_id in list(engine.state["plan"]):
        assert engine.approve(fix_id, "admin")["status"] == "fixed"
    assert engine.state["attack"]["taken"] == []
    assert names_up(engine) == {"web-01", "hr-app", "file-01", "backup-old", "test-cache", "customer-db", "domain-ctrl"}


def test_scanning_alone_never_changes_the_network(engine):
    before = engine.network.snapshot()
    engine.scan()
    assert engine.network.snapshot() == before


def test_missed_answers_are_checked_again(engine, monkeypatch):
    """The quick looks see nothing, as on a very busy computer."""
    real, patient = scanner._check, []

    async def busy(ip, port, offset, timeout, limit):
        if timeout < 1:
            return None
        patient.append((ip, port))
        return await real(ip, port, offset, timeout, limit)

    monkeypatch.setattr(scanner, "_check", busy)
    engine.scan()
    assert len(names_up(engine)) == 9 and len(patient) == 15


def test_server_that_really_stops_is_reported_not_called_safe(engine):
    for ip, port in [k for k in engine.network._listeners if k[0] in ("127.77.0.11", "127.77.0.12")]:
        engine.network._close(ip, port)
    engine.scan()
    assert engine.state["silent"] == ["old-shop-2019", "demo-portal"]
    assert "incomplete" in engine.report["headline"]


def test_undo_brings_the_server_back(engine):
    engine.approve("retire:old-shop-2019", "admin")
    assert "old-shop-2019" not in names_up(engine)
    engine.undo("admin")
    assert "old-shop-2019" in names_up(engine)
    with pytest.raises(FixError):
        engine.undo("admin")


def test_fix_that_harms_another_server_is_undone(engine, monkeypatch):
    real = engine.network.apply

    def clumsy(fix):
        real(fix)
        engine.network._close("127.77.0.21", 445)

    monkeypatch.setattr(engine.network, "apply", clumsy)
    result = engine.approve("retire:old-shop-2019", "admin")
    assert result["status"] == "undone" and "file-01:445" in result["problem"]
    assert len(names_up(engine)) == 9


@pytest.mark.parametrize("broken", ["nothing", "crash"])
def test_fix_that_does_not_work_is_never_called_fixed(engine, monkeypatch, broken):
    def apply(_fix):
        if broken == "crash":
            raise OSError("no")

    monkeypatch.setattr(engine.network, "apply", apply)
    assert engine.approve("retire:old-shop-2019", "admin")["status"] == "undone"


def test_rejected_or_unknown_fix_cannot_run(engine):
    engine.reject("retire:old-shop-2019", "admin")
    for fix_id in ("retire:old-shop-2019", "retire:web-01", "rm -rf /"):
        with pytest.raises(FixError):
            engine.approve(fix_id, "admin")
    assert len(names_up(engine)) == 9
    engine.reconsider("retire:old-shop-2019", "admin")
    assert engine.approve("retire:old-shop-2019", "admin")["status"] == "fixed"


def test_only_admin_can_approve(engine, web):
    fix = {"fix": "retire:old-shop-2019"}
    assert web("GET", "/api/state")[0] == 401
    assert web("POST", "/api/approve", fix)[0] == 401
    _, _, viewer = web("POST", "/api/sign-in", {"code": "viewer-code"})
    assert web("GET", "/api/state", cookie=viewer)[0] == 200
    for action in ("approve", "reject", "reconsider", "undo", "reset", "scan"):
        assert web("POST", f"/api/{action}", fix, cookie=viewer)[0] == 403
    assert engine.history == []
    _, _, admin = web("POST", "/api/sign-in", {"code": "admin-code"})
    status, data, _ = web("POST", "/api/approve", fix, cookie=admin)
    assert status == 200 and json.loads(data)["history"][0]["status"] == "fixed"
    assert web("GET", "/report.html", cookie=admin)[0] == 200
    web("POST", "/api/sign-out", {}, cookie=admin)
    assert web("GET", "/api/state", cookie=admin)[0] == 401


def test_other_websites_cannot_send_requests(web):
    _, _, admin = web("POST", "/api/sign-in", {"code": "admin-code"})
    assert web("POST", "/api/reset", {}, cookie=admin, Content_Type="text/plain")[0] == 403
    assert web("POST", "/api/reset", {}, cookie=admin, Host="evil.example")[0] == 403
    assert web("GET", "/api/state", cookie=admin, Host="evil.example")[0] == 403
    assert web("GET", "/../cli.py", cookie=admin)[0] == 404


def test_guessing_codes_is_slowed_down(web):
    assert [web("POST", "/api/sign-in", {"code": "x"})[0] for _ in range(5)] == [401] * 5
    assert web("POST", "/api/sign-in", {"code": "admin-code"})[0] == 429
