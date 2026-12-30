"use strict";
// Text from scanned servers may be hostile, so it is only ever set as text, never as HTML.
const $ = (id) => document.getElementById(id);
let busy = false;
let role = "";

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}
function svg(tag, attrs = {}, text = "") {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  node.textContent = text;
  return node;
}

async function call(path, body) {
  const options = body === undefined ? {} :
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const response = await fetch(path, options);
  const data = await response.json();
  if (response.status === 401 && path !== "/api/sign-in") showSignIn();
  if (!response.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

function showSignIn() {
  $("app").hidden = true;
  $("sign-in").hidden = false;
  $("code").focus();
}

function confirmFirst(title, text, yes) {
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-yes").textContent = yes;
  const dialog = $("confirm");
  dialog.returnValue = "no";
  dialog.showModal();
  return new Promise((done) => dialog.addEventListener("close", () => done(dialog.returnValue === "yes"), { once: true }));
}

function lockButtons(locked) {
  document.querySelectorAll("#app button").forEach((b) => (b.disabled = locked));
}

async function act(path, body, working, done) {
  busy = true;
  $("message").textContent = working;
  lockButtons(true);
  let message;
  try {
    const view = await call(path, body);
    message = done(view);
    draw(view);
  } catch (error) {
    message = error.message;
    try { draw(await call("/api/state")); } catch { /* signed out, or the server stopped */ }
  }
  busy = false;
  lockButtons(false);
  $("message").textContent = message;
}

function drawMap(view) {
  const map = $("map");
  const marker = svg("marker", { id: "tip", viewBox: "0 0 8 8", refX: 7, refY: 4, markerWidth: 7, markerHeight: 7, orient: "auto" });
  marker.append(svg("path", { d: "M0 0L8 4L0 8z" }));
  const defs = svg("defs");
  defs.append(marker);
  map.replaceChildren(defs);
  const zones = [["internet", "Internet"], ["dmz", "Public servers"], ["servers", "Internal servers"], ["restricted", "Critical servers"]];
  const place = {};
  const W = 160, H = 54;
  zones.forEach(([zone, label], column) => {
    const x = 14 + column * 224;
    map.append(svg("text", { x, y: 24, class: "zone" }, label));
    const hosts = zone === "internet" ? [{ name: "internet", label: "Attacker", role: "Starts here" }] : view.hosts.filter((h) => h.zone === zone);
    const gap = 420 / hosts.length;
    hosts.forEach((h, i) => { place[h.name] = { x, y: 40 + gap * i + gap / 2 - H / 2, host: h }; });
  });
  for (const step of view.attack.steps) {
    const a = place[step.from], b = place[step.to];
    if (!a || !b) continue;
    const same = a.x === b.x;
    const x1 = a.x + W, y1 = a.y + H / 2, x2 = same ? b.x + W : b.x, y2 = b.y + H / 2;
    map.append(svg("path", { d: `M${x1} ${y1}C${x1 + 32} ${y1} ${x2 + (same ? 32 : -32)} ${y2} ${x2} ${y2}`, "marker-end": "url(#tip)" }));
  }
  for (const { x, y, host } of Object.values(place)) {
    const off = host.services && !host.services.length;
    const group = svg("g", { class: [host.taken || host.name === "internet" ? "taken" : "", host.ghost ? "ghost" : "", off ? "off" : ""].join(" ") });
    group.append(svg("rect", { x, y, width: W, height: H, rx: 6 }),
      svg("text", { x: x + 12, y: y + 23 }, host.label || host.name),
      svg("text", { x: x + 12, y: y + 42, class: "sub" }, off ? (host.retired ? "Shut down" : "Not answering") : host.role));
    map.append(group);
  }
  $("steps").replaceChildren(...view.attack.steps.map((s) => el("li", {}, `${s.from} to ${s.to} (port ${s.port}): ${s.how}`)));
}

function fixItem(fix, planned) {
  const item = el("li", {}, el("strong", { textContent: fix.title }));
  if (planned > 0) item.append(el("span", { className: "tag", textContent: ` Recommended, step ${planned}` }));
  item.append(el("p", { textContent: fix.why }));
  const effect = fix.after < fix.before ? `Servers at risk: ${fix.before} to ${fix.after}.` : "Does not change the attack routes, but is still worth doing.";
  item.append(el("p", { className: "effect", textContent: `${effect} Chance of disruption: ${fix.disruption}.` }));
  if (role !== "admin") return item;
  if (fix.rejected) {
    item.append(el("button", { textContent: "Reconsider", onclick: () => act("/api/reconsider", { fix: fix.id }, "Saving...", () => `Reopened: ${fix.title}`) }));
    return item;
  }
  item.append(
    el("button", { textContent: "Approve and fix", className: planned === 1 ? "primary" : "", onclick: async () => {
      if (!await confirmFirst(`${fix.title}?`, `${fix.why} GhostServer will make this change now, scan again to check it, and undo it if something breaks.`, "Approve and fix")) return;
      act("/api/approve", { fix: fix.id }, `Working on it: ${fix.title}...`, (view) => {
        const last = view.history[0];
        return last.status === "fixed" ? `Fixed and checked: ${last.title}` : `Undone: ${last.title}. ${last.problem}`;
      });
    } }),
    el("button", { textContent: "Reject", onclick: () => act("/api/reject", { fix: fix.id }, "Saving...", () => `Rejected: ${fix.title}`) }));
  return item;
}

function hostRow(h) {
  const name = el("td", {}, h.name, el("small", { textContent: `${h.role}, ${h.ip}` }));
  if (h.ghost) name.append(el("span", { className: "tag", textContent: "Forgotten" }));
  const facts = el("ul", {}, ...h.findings.map((f) => el("li", { className: f.severity === "medium" ? "" : "high", textContent: `${f.title}. ${f.detail}` })),
    ...h.ghost_reasons.map((r) => el("li", { textContent: r })));
  return el("tr", {}, name, el("td", { className: h.risk >= 60 ? "risk high" : "risk", textContent: h.risk }),
    el("td", {}, h.services.map((s) => `${s.port} ${s.name}`).join(", ") || "None"),
    facts.children.length ? el("td", {}, facts) : el("td", { textContent: h.retired ? "Shut down" : h.services.length ? "Nothing found" : "Did not answer" }));
}

function draw(view) {
  role = view.role;
  $("sign-in").hidden = true;
  $("app").hidden = false;
  document.querySelectorAll(".admin").forEach((n) => (n.hidden = role !== "admin"));
  $("network").textContent = view.name;
  $("scanned").textContent = view.scan_error ? `Automatic scan failed: ${view.scan_error}` : `Last scan ${new Date(view.last_scan).toLocaleTimeString()}, signed in as ${role}`;
  $("headline").textContent = view.report.headline;
  $("explanation").textContent = view.report.explanation;
  $("by").textContent = `Explanation written by: ${view.report.by}. ${view.report.problem}`;
  drawMap(view);
  const step = (f) => view.plan.indexOf(f.id) + 1;
  const order = (f) => (f.rejected ? 1000 : 0) + (step(f) || 100);
  const fixes = view.fixes.map((f, i) => [f, i]).sort(([a, i], [b, j]) => order(a) - order(b) || i - j).map(([f]) => f);
  $("fixes").replaceChildren(...(fixes.length ? fixes.map((f) => fixItem(f, step(f))) : [el("li", { textContent: view.silent.length ? "No fixes can be suggested while servers are not answering." : "Nothing to approve." })]));
  $("hosts").replaceChildren(...[...view.hosts].sort((a, b) => b.risk - a.risk).map(hostRow));
  $("history").replaceChildren(...(view.history.length ? view.history.map((r) => el("li", {}, el("strong", { textContent: r.title }),
    el("p", { className: r.status === "fixed" ? "fixed" : "high", textContent: r.status === "fixed" ? `Fixed and checked. Approved by ${r.by}.` : `Undone. ${r.problem}` }))) :
    [el("li", { textContent: "No fixes yet." })]));
  $("undo").hidden = !view.history.some((r) => r.status === "fixed");
  $("audit-ok").textContent = view.audit_ok ? "The log is intact." : "Warning: the log file was edited.";
  $("audit").replaceChildren(...view.audit.map((a) => el("li", { textContent: `${new Date(a.time).toLocaleTimeString()}  ${a.actor}: ${a.action}${a.detail ? `. ${a.detail}` : ""}` })));
}

$("sign-in-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("sign-in-error").textContent = "";
  try {
    await call("/api/sign-in", { code: $("code").value });
    $("code").value = "";
    draw(await call("/api/state"));
  } catch (error) {
    $("sign-in-error").textContent = error.message;
  }
});
$("scan").onclick = () => act("/api/scan", {}, "Scanning...", () => "Scan finished.");
$("undo").onclick = async () => {
  if (await confirmFirst("Undo the last fix?", "The network goes back to how it was before that fix, so the risk returns.", "Undo fix"))
    act("/api/undo", {}, "Undoing...", () => "The last fix was undone.");
};
$("reset").onclick = async () => {
  if (await confirmFirst("Reset the practice network?", "All nine practice servers start again and every fix is removed. The activity log is kept.", "Reset"))
    act("/api/reset", {}, "Resetting...", () => "The practice network was reset.");
};
$("sign-out").onclick = async () => { try { await call("/api/sign-out", {}); } finally { showSignIn(); } };

async function refresh() {
  try {
    const view = await call("/api/state");
    if (!busy && !$("confirm").open) draw(view);
  } catch (error) {
    if (!$("app").hidden) $("message").textContent = "GhostServer is not answering. Is it still running?";
  }
}
refresh();
setInterval(() => { if (!$("app").hidden && !busy && !$("confirm").open) refresh(); }, 10000);
