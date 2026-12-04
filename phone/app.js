const $ = s => document.querySelector(s), K = "authdev";
let tok = null, timer = null;
try { tok = localStorage.getItem(K); } catch {}
async function api(path, method = "GET", body) {
  try {
    const r = await fetch("/api/" + path, { method, cache: "no-store",
      headers: { "Content-Type": "application/json", ...(tok ? { Authorization: "Bearer " + tok } : {}) }, body: body && JSON.stringify(body) });
    let d = {}; try { d = await r.json(); } catch {}
    return { ok: r.ok, status: r.status, d };
  } catch { return { ok: false, status: 0, d: { error: "Network error." } }; }
}
function screen(linked) {
  $("#link").hidden = linked; $("#app").hidden = !linked; clearInterval(timer);
  if (linked) { tick(); timer = setInterval(tick, 2500); }
}
function forget() { tok = null; try { localStorage.removeItem(K); } catch {} screen(false); }
async function tick() {
  if (document.hidden) return;
  const { ok, status, d } = await api("device/pending");
  if (status === 401) return forget();
  if (!ok) return;
  $("#acct").textContent = d.user; render(d.requests);
}
function render(list) {
  const box = $("#reqs"); box.replaceChildren(); $("#idle").hidden = list.length > 0;
  for (const q of list) {
    const c = document.createElement("div"); c.className = "req";
    const h = document.createElement("h2"); h.textContent = q.kind === "reset" ? "Password reset request" : "Sign-in request";
    const p = document.createElement("p"); p.className = "sub";
    p.textContent = "Tap the number shown on your login screen. If you didn’t try to sign in, tap Deny.";
    const row = document.createElement("div"); row.className = "opts";
    for (const n of q.options) { const b = document.createElement("button"); b.textContent = n; b.onclick = () => respond(q.pid, true, n); row.append(b); }
    const deny = document.createElement("button"); deny.className = "ghost"; deny.textContent = "Deny"; deny.onclick = () => respond(q.pid, false, "");
    c.append(h, p, row, deny); box.append(c);
  }
}
async function respond(pid, approve, choice) {
  $("#reqs").querySelectorAll("button").forEach(b => b.disabled = true);
  await api("device/respond", "POST", { pid, approve, choice }); tick();
}
$("#lf").onsubmit = async e => {
  e.preventDefault();
  const { ok, d } = await api("device/enroll", "POST", { code: $("#code").value, name: $("#dname").value });
  if (!ok) return $("#lmsg").textContent = d.error || "Failed.";
  tok = d.token;
  try { localStorage.setItem(K, tok); } catch { return $("#lmsg").textContent = "Storage is blocked (private mode?)."; }
  $("#code").value = ""; $("#lmsg").textContent = ""; screen(true);
};
$("#unlink").onclick = async () => { await api("device/unlink", "POST", {}); forget(); };
document.addEventListener("visibilitychange", () => { if (!document.hidden && tok) tick(); });
screen(!!tok);
