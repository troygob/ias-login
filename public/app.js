const $ = s => document.querySelector(s);
let mode = "login", csrf = "", kind = "email", chal = "", timer = null, busy = false;
async function api(path, method = "GET", body) {
  try {
    const r = await fetch("/api/" + path, { method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: body && JSON.stringify(body) });
    let d = {}; try { d = await r.json(); } catch {}
    return { ok: r.ok, d };
  } catch { return { ok: false, d: { error: "Network error." } }; }
}
function say(t, ok) { const m = $("#msg"); m.textContent = t || ""; m.className = "msg" + (ok ? " ok" : ""); }
function show(id) { for (const x of ["auth", "mfa", "home", "reset"]) $("#" + x).hidden = x !== id; }
function refresh() {
  const reg = mode === "register", i = $("#email");
  $("#idl").textContent = !reg ? "Email or username" : kind === "email" ? "Email" : "Username";
  i.type = reg && kind === "email" ? "email" : "text";
  i.placeholder = reg && kind === "username" ? "3–32 letters, numbers, . _ -" : "";
  $("#tEmail").className = kind === "email" ? "on" : ""; $("#tUser").className = kind === "username" ? "on" : "";
}
$("#tEmail").onclick = () => { kind = "email"; refresh(); };
$("#tUser").onclick = () => { kind = "username"; refresh(); };
function setMode(m) {
  mode = m; const reg = m === "register";
  $("#title").textContent = reg ? "Create account" : "Welcome back";
  $("#sub").textContent = reg ? "Use a strong, unique password" : "Sign in to continue";
  $("#go").textContent = reg ? "Create account" : "Sign in";
  $("#swt").textContent = reg ? "Have an account?" : "No account?";
  $("#swb").textContent = reg ? "Sign in" : "Create one";
  $("#pw").autocomplete = reg ? "new-password" : "current-password";
  $("#meter").hidden = !reg; $("#seg").hidden = !reg; $("#fgtp").hidden = reg; refresh(); say("");
}
$("#swb").onclick = () => setMode(mode === "login" ? "register" : "login");
$("#pw").oninput = e => {
  const v = e.target.value; let s = 0;
  if (v.length >= 12) s++; if (v.length >= 16) s++;
  if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++; if (/\d/.test(v)) s++; if (/[^A-Za-z0-9]/.test(v)) s++;
  const b = $("#bar"); b.style.width = (s * 20) + "%"; b.style.background = s < 3 ? "var(--bad)" : s < 5 ? "var(--ac)" : "var(--ok)";
};

// ----- signed-in home + 2-step settings -----
function tfa(n) {
  $("#tstat").textContent = n ? "2-step approval is ON (" + n + " phone" + (n > 1 ? "s" : "") + ")" : "2-step approval is OFF";
  $("#toff").hidden = !n; $("#tpw").hidden = true; $("#toff").textContent = "Turn off 2-step approval";
}
async function home(email) {
  show("home"); $("#who").textContent = email; $("#tout").hidden = true; $("#hmsg").textContent = "";
  const { ok, d } = await api("me"); if (ok) { csrf = d.csrf; tfa(d.devices); }
}
function out(t) { const o = $("#tout"); o.textContent = t; o.hidden = false; }
$("#tadd").onclick = async () => {
  const { ok, d } = await api("2fa/code", "POST", {});
  ok ? out("On your phone open the authenticator site, tap “Link this phone” and enter:\n\n" + d.code + "\n\nValid for 5 minutes, works once.") : ($("#hmsg").textContent = d.error || "Failed.");
};
$("#trec").onclick = async () => {
  const { ok, d } = await api("2fa/recovery", "POST", {});
  ok ? out("Save these somewhere safe. Each works once, and this list replaces any older one:\n\n" + d.codes.join("\n")) : ($("#hmsg").textContent = d.error || "Failed.");
};
$("#toff").onclick = async () => {
  if ($("#tpw").hidden) { $("#tpw").hidden = false; $("#toff").textContent = "Confirm turn off"; return; }
  const { ok, d } = await api("2fa/disable", "POST", { password: $("#tpw").value });
  $("#tpw").value = ""; if (ok) { tfa(0); out("2-step approval is off."); } else $("#hmsg").textContent = d.error || "Failed.";
};
$("#out").onclick = async () => { await api("logout", "POST", {}); csrf = ""; $("#email").value = ""; show("auth"); setMode("login"); };

// ----- second step: wait for approval on the phone -----
function stop() { clearInterval(timer); timer = null; chal = ""; }
function done(d) { stop(); csrf = d.csrf; home($("#email").value.trim().toLowerCase()); }
function startMfa(c, n) {
  chal = c; $("#num").textContent = n; $("#mmsg").textContent = "Waiting for approval…"; $("#mmsg").className = "msg ok";
  $("#rform").hidden = true; show("mfa");
  timer = setInterval(async () => {
    if (busy || !chal) return; busy = true;
    const { d } = await api("login/poll", "POST", { challenge: chal }); busy = false;
    if (d.csrf) return done(d);
    if (d.status === "expired" || d.status === "denied") {
      stop(); show("auth"); say(d.status === "denied" ? "Sign-in was denied on your phone." : "Request expired. Please sign in again.");
    }
  }, 2000);
}
$("#rec").onclick = () => { $("#rform").hidden = !$("#rform").hidden; };
$("#rform").onsubmit = async e => {
  e.preventDefault();
  const { ok, d } = await api("login/recover", "POST", { challenge: chal, code: $("#rcode").value });
  $("#rcode").value = "";
  if (ok && d.csrf) return done(d);
  $("#mmsg").textContent = d.error || "Failed."; $("#mmsg").className = "msg";
};
$("#mcancel").onclick = () => { stop(); show("auth"); setMode("login"); };

$("#form").onsubmit = async e => {
  e.preventDefault(); const btn = $("#go"); btn.disabled = true; say("");
  const { ok, d } = await api(mode, "POST", { email: $("#email").value, password: $("#pw").value, type: kind });
  btn.disabled = false;
  if (!ok) return say(d.error || "Something went wrong.");
  $("#pw").value = "";
  if (mode === "register") { setMode("login"); return say(d.message, true); }
  if (d.mfa) return startMfa(d.challenge, d.number);
  csrf = d.csrf; home($("#email").value.trim().toLowerCase());
};
(async () => { const { ok, d } = await api("me"); if (ok) { csrf = d.csrf; home(d.email); } })();

// ----- forgot password -----
let rtok = "", rchal = "";
function rmsg(t, ok) { const m = $("#rmsg"); m.textContent = t || ""; m.className = "msg" + (ok ? " ok" : ""); }
function rshow(step) { $("#r1").hidden = step !== 1; $("#rwait").hidden = step !== 2; $("#r2").hidden = step !== 3; }
function rstop() { stop(); rchal = ""; }
$("#fgt").onclick = () => { show("reset"); rshow(1); $("#rclab").hidden = true; $("#rrc").textContent = "Use a recovery code"; rmsg("Enter your email or username, then verify it’s you.", true); };
$("#rback").onclick = () => { rstop(); rtok = ""; show("auth"); setMode("login"); };
$("#rph").onclick = async () => {
  const { ok, d } = await api("reset/phone", "POST", { email: $("#rid").value });
  if (!ok) return rmsg(d.error || "Failed.");
  rchal = d.challenge; $("#rnum").textContent = d.number; rshow(2); rmsg("Waiting for approval on your phone…", true);
  timer = setInterval(async () => {
    if (busy || !rchal) return; busy = true;
    const { d: x } = await api("reset/poll", "POST", { challenge: rchal }); busy = false;
    if (x.token) { rstop(); rtok = x.token; rshow(3); rmsg("Approved. Choose a new password.", true); }
    else if (x.status === "expired" || x.status === "denied") {
      rstop(); rshow(1); rmsg(x.status === "denied" ? "Denied on your phone." : "No approval received. If this account has a linked phone, try again or use a recovery code.");
    }
  }, 2000);
};
$("#rrc").onclick = async () => {
  if ($("#rclab").hidden) { $("#rclab").hidden = false; $("#rrc").textContent = "Verify code"; return; }
  const { ok, d } = await api("reset/recover", "POST", { email: $("#rid").value, code: $("#rcd").value });
  $("#rcd").value = "";
  if (ok && d.token) { rtok = d.token; rshow(3); rmsg("Code accepted. Choose a new password.", true); } else rmsg(d.error || "Failed.");
};
$("#r2").onsubmit = async e => {
  e.preventDefault();
  const { ok, d } = await api("reset/finish", "POST", { token: rtok, password: $("#rnp").value });
  $("#rnp").value = "";
  if (!ok) return rmsg(d.error || "Failed.");
  rtok = ""; show("auth"); setMode("login"); say("Password updated. Sign in with your new password.", true);
};
