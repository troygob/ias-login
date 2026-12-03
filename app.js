const $ = s => document.querySelector(s);
let mode = "login", csrf = "", kind = "email";
function refresh() {
  const reg = mode === "register", i = $("#email");
  $("#idl").textContent = !reg ? "Email or username" : kind === "email" ? "Email" : "Username";
  i.type = reg && kind === "email" ? "email" : "text";
  i.placeholder = reg && kind === "username" ? "3–32 letters, numbers, . _ -" : "";
  $("#tEmail").className = kind === "email" ? "on" : ""; $("#tUser").className = kind === "username" ? "on" : "";
}
$("#tEmail").onclick = () => { kind = "email"; refresh(); };
$("#tUser").onclick = () => { kind = "username"; refresh(); };
async function api(path, method = "GET", body) {
  try {
    const r = await fetch("/api/" + path, { method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: body && JSON.stringify(body) });
    let d = {}; try { d = await r.json(); } catch {}
    return { ok: r.ok, d };
  } catch { return { ok: false, d: { error: "Network error." } }; }
}
function say(t, ok) { const m = $("#msg"); m.textContent = t || ""; m.className = "msg" + (ok ? " ok" : ""); }
function view(email) { $("#auth").hidden = !!email; $("#home").hidden = !email; if (email) $("#who").textContent = email; }
function setMode(m) {
  mode = m; const reg = m === "register";
  $("#title").textContent = reg ? "Create account" : "Welcome back";
  $("#sub").textContent = reg ? "Use a strong, unique password" : "Sign in to continue";
  $("#go").textContent = reg ? "Create account" : "Sign in";
  $("#swt").textContent = reg ? "Have an account?" : "No account?";
  $("#swb").textContent = reg ? "Sign in" : "Create one";
  $("#pw").autocomplete = reg ? "new-password" : "current-password";
  $("#meter").hidden = !reg; $("#seg").hidden = !reg; refresh(); say("");
}
$("#swb").onclick = () => setMode(mode === "login" ? "register" : "login");
$("#pw").oninput = e => {
  const v = e.target.value; let s = 0;
  if (v.length >= 12) s++; if (v.length >= 16) s++;
  if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++; if (/\d/.test(v)) s++; if (/[^A-Za-z0-9]/.test(v)) s++;
  const b = $("#bar"); b.style.width = (s * 20) + "%"; b.style.background = s < 3 ? "var(--bad)" : s < 5 ? "var(--ac)" : "var(--ok)";
};
$("#form").onsubmit = async e => {
  e.preventDefault(); const btn = $("#go"); btn.disabled = true; say("");
  const { ok, d } = await api(mode, "POST", { email: $("#email").value, password: $("#pw").value, type: kind });
  btn.disabled = false;
  if (!ok) return say(d.error || "Something went wrong.");
  $("#pw").value = "";
  if (mode === "register") { setMode("login"); return say(d.message, true); }
  csrf = d.csrf; view($("#email").value.trim().toLowerCase());
};
$("#out").onclick = async () => { await api("logout", "POST", {}); csrf = ""; $("#email").value = ""; view(null); setMode("login"); };
(async () => { const { ok, d } = await api("me"); if (ok) { csrf = d.csrf; view(d.email); } })();
