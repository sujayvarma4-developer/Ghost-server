"""A one-page HTML report. Everything from the network is escaped."""

from __future__ import annotations

from html import escape as e

_STYLE = """body{font:16px/1.5 system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#18212b}
h1{margin-bottom:4px}h2{margin-top:36px}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:8px;border-bottom:1px solid #d5dbe1;vertical-align:top}small{color:#556270}"""


def _rows(rows: list[list]) -> str:
    return "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in row) + "</tr>" for row in rows)


def _table(heads: list[str], rows: list[list], empty: str) -> str:
    if not rows:
        return f"<p>{e(empty)}</p>"
    return f"<table><tr>{''.join(f'<th>{e(h)}</th>' for h in heads)}</tr>{_rows(rows)}</table>"


def html_report(view: dict) -> str:
    report = view["report"]
    live = sorted((h for h in view["hosts"] if h["services"]), key=lambda h: -h["risk"])
    ghosts = [[h["name"], h["ip"], h["risk"], "; ".join(h["ghost_reasons"])] for h in live if h["ghost"]]
    findings = [[h["name"], f["port"], f["severity"], f["title"], f["detail"]] for h in live for f in h["findings"]]
    steps = [[n, s["from"], s["to"], s["port"], s["how"]] for n, s in enumerate(view["attack"]["steps"], 1)]
    fixes = [[f["title"], f["why"], f["manual"], f"{f['before']} to {f['after']}"] for f in view["fixes"]]
    done = [[r["time"], r["title"], r["status"], r["by"], r["problem"]] for r in view["history"]]
    note = f"<p><small>{e(report['problem'])}</small></p>" if report["problem"] else ""
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>GhostServer report</title><style>{_STYLE}</style>
<h1>GhostServer report</h1><small>{e(view['name'])}. Scanned {e(view['last_scan'])}.</small>
<h2>{e(report['headline'])}</h2><p>{e(report['explanation'])}</p><p><small>Written by: {e(report['by'])}</small></p>{note}
<h2>Forgotten servers</h2>{_table(['Server', 'Address', 'Risk (0-100)', 'Why'], ghosts, 'None found.')}
<h2>Dangerous services</h2>{_table(['Server', 'Port', 'Severity', 'Problem', 'Detail'], findings, 'None found.')}
<h2>How an attacker could move</h2>{_table(['Step', 'From', 'To', 'Port', 'How'], steps, 'No route from the internet was found.')}
<h2>Suggested fixes</h2>{_table(['Fix', 'Why', 'How to do it', 'Servers at risk'], fixes, 'Nothing to fix.')}
<h2>Fixes already made</h2>{_table(['Time', 'Fix', 'Result', 'Approved by', 'Note'], done, 'None yet.')}
<p><small>Versions come from each service's own greeting. A supplier may have patched it without changing the version, so
confirm before acting. No finding does not prove that a server is safe.</small></p></html>"""
