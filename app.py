"""Secure login backend. Python stdlib only (no dependencies). Run: python app.py"""
import os, re, json, random, hmac, hashlib, secrets, sqlite3, time, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

os.umask(0o077)  # DB / pepper files readable by owner only
BASE = Path(__file__).resolve().parent
PUB = BASE / "public"
DB = os.environ.get("DB_PATH", str(BASE / "auth.db"))
PORT = int(os.environ.get("PORT", 8000))
BIND = os.environ.get("BIND", "127.0.0.1")
SECURE = os.environ.get("COOKIE_SECURE") == "1"          # set to 1 behind HTTPS
ORIGINS = [o.strip().rstrip("/") for o in os.environ.get("ALLOWED_ORIGINS", f"http://127.0.0.1:{PORT},http://localhost:{PORT}").split(",") if o.strip()]
HOSTS = {urlparse(o).netloc for o in ORIGINS}
BEHIND_PROXY = os.environ.get("BEHIND_PROXY") == "1"
IDLE, ABSOLUTE, MAX_FAILS, LOCK = 1800, 43200, 5, 900     # seconds
COOKIE = "__Host-sid" if SECURE else "sid"

def _pepper():
    if os.environ.get("PEPPER"): return os.environ["PEPPER"].encode()
    p = BASE / ".pepper"
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
    return p.read_bytes()
PEPPER = _pepper()

# ---------- Confidentiality: password hashing (HMAC pepper + scrypt + per-user salt) ----------
def _kdf(pw, salt):
    pre = hmac.new(PEPPER, pw.encode(), hashlib.sha256).digest()
    return hashlib.scrypt(pre, salt=salt, n=2**15, r=8, p=1, maxmem=64*1024*1024, dklen=32)
def hash_pw(pw):
    s = secrets.token_bytes(16); return f"{s.hex()}${_kdf(pw, s).hex()}"
def verify(pw, stored):
    s, h = stored.split("$"); return hmac.compare_digest(_kdf(pw, bytes.fromhex(s)).hex(), h)
DUMMY = hash_pw("timing-equalizer")  # same work for unknown users -> no enumeration via timing

COMMON = {"password1234", "123456789012", "qwertyuiop12", "letmein12345", "administrator"}
def weak(pw, email):
    if not 12 <= len(pw) <= 128: return "Password must be 12-128 characters."
    if sum(bool(re.search(p, pw)) for p in ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]")) < 3:
        return "Use at least 3 of: lowercase, uppercase, digits, symbols."
    local = email.split("@")[0]
    if pw.lower() in COMMON or (len(local) >= 4 and local in pw.lower()): return "Password is too easy to guess."

def norm(e, kind=None):
    """Accepts an email or a username. kind='email'|'username' forces one type (used at signup)."""
    if not isinstance(e, str): return None
    e = e.strip().lower()
    if len(e) > 254: return None
    is_email = bool(re.fullmatch(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", e))
    is_user = bool(re.fullmatch(r"[a-z0-9_.\-]{3,32}", e))  # no "@", so it can never collide with an email
    if kind == "email": return e if is_email else None
    if kind == "username": return e if is_user else None
    return e if is_email or is_user else None

# ---------- Storage (parameterised queries only -> no SQL injection) ----------
def conn():
    c = sqlite3.connect(DB, timeout=10); c.execute("PRAGMA foreign_keys=ON"); return c
with conn() as c:
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL,
        fails INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf TEXT NOT NULL, created INTEGER NOT NULL, last INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token TEXT UNIQUE NOT NULL, name TEXT, created INTEGER, last INTEGER);
    CREATE TABLE IF NOT EXISTS enroll(code TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, exp INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, pid TEXT UNIQUE NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        num TEXT NOT NULL, opts TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL, ip TEXT, kind TEXT NOT NULL DEFAULT 'login');
    CREATE TABLE IF NOT EXISTS resettok(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, exp INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS recovery(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, event TEXT, ip TEXT, detail TEXT, prev TEXT, hash TEXT);
    """)

with conn() as c:   # migrate databases created before password reset existed
    try: c.execute("ALTER TABLE challenges ADD COLUMN kind TEXT NOT NULL DEFAULT 'login'")
    except sqlite3.OperationalError: pass

# ---------- Accountability / Integrity: tamper-evident hash-chained audit log ----------
ALOCK = threading.Lock()
def audit(db, event, ip, email=""):
    d = hashlib.sha256(email.encode()).hexdigest()[:12] if email else ""
    with ALOCK:
        r = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev, ts = (r[0] if r else "0" * 64), int(time.time())
        h = hashlib.sha256(f"{prev}|{ts}|{event}|{ip}|{d}".encode()).hexdigest()
        db.execute("INSERT INTO audit(ts,event,ip,detail,prev,hash) VALUES(?,?,?,?,?,?)", (ts, event, ip, d, prev, h))
        db.commit()

# ---------- Availability: rate limiting, body caps, timeouts ----------
CH_TTL = 90                      # seconds a login approval request stays valid
ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # no look-alike characters
def hh(x): return hmac.new(PEPPER, x.encode(), hashlib.sha256).hexdigest()   # keyed hash for tokens and codes
def bump(db, uid, now):          # count a failed attempt, lock the account after MAX_FAILS
    f = db.execute("SELECT fails FROM users WHERE id=?", (uid,)).fetchone()[0] + 1
    lock = now + LOCK if f >= MAX_FAILS else 0
    db.execute("UPDATE users SET fails=?,locked=? WHERE id=?", (0 if lock else f, lock, uid)); db.commit()

HITS = {}
def limited(ip, key, limit, window):
    now = time.time(); q = [t for t in HITS.get((ip, key), []) if now - t < window]
    hit = len(q) >= limit
    if not hit: q.append(now)
    HITS[(ip, key)] = q
    if len(HITS) > 10000: HITS.clear()
    return hit

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; manifest-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()", "Cache-Control": "no-store",
}
if SECURE: HEADERS["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
STATIC = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"), "/app.js": ("app.js", "text/javascript"),
          "/phone/": ("../phone/index.html", "text/html"), "/phone/style.css": ("../phone/style.css", "text/css"),
          "/phone/app.js": ("../phone/app.js", "text/javascript"), "/phone/icon.svg": ("../phone/icon.svg", "image/svg+xml"),
          "/phone/manifest.webmanifest": ("../phone/manifest.webmanifest", "application/manifest+json")}
GENERIC = "Invalid credentials, or too many attempts. Try again later."

class H(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "srv", "", 10
    def log_message(self, *a): pass
    def handle(self):
        try: super().handle()
        except (ConnectionError, TimeoutError): pass
    def send(self, code, obj=None, raw=None, ctype="application/json", cookie=None):
        b = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        for k, v in HEADERS.items(): self.send_header(k, v)
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(b)
    def pre(self, post, key="auth", lim=30):
        ip = self.client_address[0]
        if not BEHIND_PROXY and self.headers.get("Host") not in HOSTS: self.send(400, {"error": "Bad host"}); return None
        if limited(ip, "all", 600, 60) or (post and limited(ip, key, lim, 60)):
            self.send(429, {"error": "Too many requests."}); return None
        if post and self.headers.get("Origin") not in ORIGINS: self.send(403, {"error": "Forbidden"}); return None
        return ip
    def body(self):
        if not self.headers.get("Content-Type", "").startswith("application/json"): return None
        try:
            n = int(self.headers.get("Content-Length", ""))
            if not 0 < n <= 4096: return None
            d = json.loads(self.rfile.read(n)); return d if isinstance(d, dict) else None
        except Exception: return None
    def session(self, db):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE and v:
                now = int(time.time())
                r = db.execute("SELECT s.id,s.csrf,u.email,s.created,s.last,s.user_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?",
                               (hashlib.sha256(v.encode()).hexdigest(),)).fetchone()
                if r and now - r[4] < IDLE and now - r[3] < ABSOLUTE:
                    db.execute("UPDATE sessions SET last=? WHERE id=?", (now, r[0])); db.commit(); return r
                if r: db.execute("DELETE FROM sessions WHERE id=?", (r[0],)); db.commit()
        return None
    def cookie(self, v, age): return f"{COOKIE}={v}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}" + ("; Secure" if SECURE else "")

    def start_session(self, db, uid, email, ip):
        now = int(time.time())
        db.execute("UPDATE users SET fails=0,locked=0 WHERE id=?", (uid,))
        db.execute("DELETE FROM sessions WHERE created<? OR last<?", (now - ABSOLUTE, now - IDLE))
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)  # fresh session id on every login (anti-fixation)
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (hashlib.sha256(sid.encode()).hexdigest(), uid, csrf, now, now)); db.commit()
        audit(db, "login_ok", ip, email)
        return self.send(200, {"ok": True, "csrf": csrf}, cookie=self.cookie(sid, ABSOLUTE))
    def challenge(self, db, uid, email, ip, now, kind="login"):
        db.execute("DELETE FROM challenges WHERE created<?", (now - 600,))
        db.execute("DELETE FROM challenges WHERE user_id=? AND status='pending'", (uid,))   # one pending request at a time
        cid, pid, opts = secrets.token_urlsafe(32), secrets.token_urlsafe(12), []
        while len(opts) < 3:
            x = str(secrets.randbelow(90) + 10)
            if x not in opts: opts.append(x)
        num = opts[0]; random.SystemRandom().shuffle(opts)
        db.execute("INSERT INTO challenges(id,pid,user_id,num,opts,status,created,ip,kind) VALUES(?,?,?,?,?,?,?,?,?)", (hh(cid), pid, uid, num, json.dumps(opts), "pending", now, ip, kind)); db.commit()
        audit(db, "mfa_challenge", ip, email)
        return self.send(200, {"mfa": True, "challenge": cid, "number": num})
    def reset_token(self, db, uid, email, ip, now):   # short-lived, single-use permission to choose a new password
        t = secrets.token_urlsafe(32)
        db.execute("DELETE FROM resettok WHERE user_id=? OR exp<?", (uid, now))
        db.execute("INSERT INTO resettok VALUES(?,?,?)", (hh(t), uid, now + 600)); db.commit()
        audit(db, "reset_authorized", ip, email); return self.send(200, {"token": t})
    def ch(self, db, cid):
        if not isinstance(cid, str) or len(cid) > 100: return None
        return db.execute("SELECT c.id,c.user_id,c.status,c.created,u.email,u.locked,c.kind FROM challenges c JOIN users u ON u.id=c.user_id WHERE c.id=?", (hh(cid),)).fetchone()
    def dev(self, db):   # phone authenticates with its device token (Authorization: Bearer ...)
        a = self.headers.get("Authorization", "")
        if not a.startswith("Bearer ") or len(a) > 200: return None
        r = db.execute("SELECT d.id,d.user_id,u.email FROM devices d JOIN users u ON u.id=d.user_id WHERE d.token=?", (hh(a[7:]),)).fetchone()
        if r: db.execute("UPDATE devices SET last=? WHERE id=?", (int(time.time()), r[0])); db.commit()
        return r
    def auth(self, db):  # logged-in browser session + CSRF token
        s = self.session(db)
        if s and hmac.compare_digest(s[1], self.headers.get("X-CSRF-Token", "")): return s
        self.send(401, {"error": "Not authenticated"})

    def do_GET(self):
        if not self.pre(False): return
        p = urlparse(self.path).path
        if p in STATIC:
            f, t = STATIC[p]; return self.send(200, raw=(PUB / f).read_bytes(), ctype=t)
        if p == "/api/me":
            db = conn()
            try:
                s = self.session(db)
                n = db.execute("SELECT COUNT(*) FROM devices WHERE user_id=?", (s[5],)).fetchone()[0] if s else 0
            finally: db.close()
            return self.send(200, {"email": s[2], "csrf": s[1], "devices": n}) if s else self.send(401, {"error": "Not authenticated"})
        if p == "/api/device/pending":
            db = conn()
            try:
                dv, now = self.dev(db), int(time.time())
                if not dv: return self.send(401, {"error": "Unauthorized"})
                rows = db.execute("SELECT pid,opts,created,kind FROM challenges WHERE user_id=? AND status='pending' AND created>?", (dv[1], now - CH_TTL)).fetchall()
                return self.send(200, {"user": dv[2], "requests": [{"pid": r[0], "options": json.loads(r[1]), "kind": r[3]} for r in rows]})
            finally: db.close()
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        ip = self.pre(True, "poll", 300) if urlparse(self.path).path in ("/api/login/poll", "/api/device/respond", "/api/reset/poll") else self.pre(True)
        if not ip: return
        d = self.body()
        if d is None: return self.send(400, {"error": "Bad request"})
        p, db, now = urlparse(self.path).path, conn(), int(time.time())
        try:
            if p == "/api/register":
                kind = d.get("type")
                email, pw = (norm(d.get("email"), kind) if kind in ("email", "username") else None), d.get("password")
                if not email or not isinstance(pw, str):
                    return self.send(400, {"error": "Enter a valid email, or a username of 3-32 letters, numbers, . _ -"})
                m = weak(pw, email)
                if m: return self.send(400, {"error": m})
                try:
                    db.execute("INSERT INTO users(email,pw,created) VALUES(?,?,?)", (email, hash_pw(pw), now)); db.commit()
                    audit(db, "register", ip, email)
                except sqlite3.IntegrityError: audit(db, "register_dup", ip, email)
                # identical reply either way -> no account enumeration (add email verification in production)
                return self.send(201, {"ok": True, "message": "Registration received. You can now sign in."})
            if p == "/api/login":
                email, pw = norm(d.get("email")), d.get("password")
                if not email or not isinstance(pw, str) or len(pw) > 128: return self.send(401, {"error": GENERIC})
                u = db.execute("SELECT id,pw,fails,locked FROM users WHERE email=?", (email,)).fetchone()
                ok = verify(pw, u[1] if u else DUMMY)
                if not u or u[3] > now or not ok:
                    if u and u[3] <= now:
                        f = u[2] + 1; lock = now + LOCK if f >= MAX_FAILS else 0
                        db.execute("UPDATE users SET fails=?,locked=? WHERE id=?", (0 if lock else f, lock, u[0])); db.commit()
                    audit(db, "login_fail", ip, email); return self.send(401, {"error": GENERIC})
                if db.execute("SELECT 1 FROM devices WHERE user_id=? LIMIT 1", (u[0],)).fetchone():
                    return self.challenge(db, u[0], email, ip, now)   # password OK -> second step required
                return self.start_session(db, u[0], email, ip)
            if p == "/api/logout":
                s = self.session(db)
                if s and hmac.compare_digest(s[1], self.headers.get("X-CSRF-Token", "")):
                    db.execute("DELETE FROM sessions WHERE id=?", (s[0],)); db.commit(); audit(db, "logout", ip, s[2])
                return self.send(200, {"ok": True}, cookie=self.cookie("", 0))
            if p == "/api/login/poll":
                r = self.ch(db, d.get("challenge"))
                if not r or r[6] != "login" or now - r[3] > CH_TTL:
                    if r and r[6] == "login": db.execute("DELETE FROM challenges WHERE id=?", (r[0],)); db.commit()
                    return self.send(200, {"status": "expired"})
                if r[2] == "pending": return self.send(200, {"status": "pending"})
                db.execute("DELETE FROM challenges WHERE id=?", (r[0],)); db.commit()   # one-time use
                if r[2] == "approved" and r[5] <= now: return self.start_session(db, r[1], r[4], ip)
                return self.send(200, {"status": "denied"})
            if p == "/api/login/recover":
                r, code = self.ch(db, d.get("challenge")), d.get("code")
                if not r or r[6] != "login" or r[2] != "pending" or r[5] > now or now - r[3] > CH_TTL or not isinstance(code, str): return self.send(401, {"error": GENERIC})
                if db.execute("UPDATE recovery SET used=1 WHERE user_id=? AND hash=? AND used=0", (r[1], hh(re.sub(r"[^A-Z0-9]", "", code.upper())))).rowcount:
                    db.execute("DELETE FROM challenges WHERE id=?", (r[0],)); db.commit(); audit(db, "recovery_used", ip, r[4])
                    return self.start_session(db, r[1], r[4], ip)
                bump(db, r[1], now); audit(db, "recovery_fail", ip, r[4]); return self.send(401, {"error": GENERIC})
            if p == "/api/device/respond":
                dv = self.dev(db)
                if not dv: return self.send(401, {"error": "Unauthorized"})
                r = db.execute("SELECT id,num,created FROM challenges WHERE pid=? AND user_id=? AND status='pending'", (str(d.get("pid"))[:40], dv[1])).fetchone()
                if not r or now - r[2] > CH_TTL: return self.send(410, {"error": "Request expired."})
                if d.get("approve") is True and d.get("choice") == r[1]: st = "approved"
                else:
                    st = "denied"
                    if d.get("approve") is True: bump(db, dv[1], now)   # picked the wrong number
                db.execute("UPDATE challenges SET status=? WHERE id=?", (st, r[0])); db.commit(); audit(db, "mfa_" + st, ip, dv[2])
                return self.send(200, {"status": st})
            if p == "/api/device/enroll":
                code = hh(re.sub(r"[^A-Z0-9]", "", str(d.get("code", "")).upper()))
                r = db.execute("SELECT user_id FROM enroll WHERE code=? AND exp>?", (code, now)).fetchone()
                if not r: audit(db, "enroll_fail", ip); return self.send(401, {"error": "Invalid or expired code."})
                tok = secrets.token_urlsafe(32)
                db.execute("DELETE FROM enroll WHERE code=?", (code,))
                db.execute("INSERT INTO devices(user_id,token,name,created,last) VALUES(?,?,?,?,?)", (r[0], hh(tok), str(d.get("name") or "Phone")[:40], now, now)); db.commit()
                audit(db, "device_enrolled", ip); return self.send(200, {"token": tok})
            if p == "/api/device/unlink":
                dv = self.dev(db)
                if dv: db.execute("DELETE FROM devices WHERE id=?", (dv[0],)); db.commit(); audit(db, "device_unlinked", ip, dv[2])
                return self.send(200, {"ok": True})
            if p in ("/api/2fa/code", "/api/2fa/recovery", "/api/2fa/disable"):
                s = self.auth(db)
                if not s: return
                if p == "/api/2fa/code":
                    code = "".join(secrets.choice(ALPHA) for _ in range(8))
                    db.execute("DELETE FROM enroll WHERE exp<? OR user_id=?", (now, s[5]))
                    db.execute("INSERT INTO enroll VALUES(?,?,?)", (hh(code), s[5], now + 300)); db.commit()
                    return self.send(200, {"code": code[:4] + "-" + code[4:]})
                if p == "/api/2fa/recovery":
                    codes = ["".join(secrets.choice(ALPHA) for _ in range(10)) for _ in range(8)]
                    db.execute("DELETE FROM recovery WHERE user_id=?", (s[5],))
                    db.executemany("INSERT INTO recovery VALUES(?,?,0)", [(s[5], hh(c)) for c in codes]); db.commit()
                    audit(db, "recovery_regen", ip, s[2]); return self.send(200, {"codes": [c[:5] + "-" + c[5:] for c in codes]})
                pw, u = d.get("password"), db.execute("SELECT pw FROM users WHERE id=?", (s[5],)).fetchone()
                if not isinstance(pw, str) or len(pw) > 128 or not verify(pw, u[0]):
                    bump(db, s[5], now); audit(db, "2fa_disable_fail", ip, s[2]); return self.send(401, {"error": "Wrong password."})
                for t in ("devices", "recovery", "enroll", "challenges"): db.execute(f"DELETE FROM {t} WHERE user_id=?", (s[5],))
                db.commit(); audit(db, "2fa_disabled", ip, s[2]); return self.send(200, {"ok": True})
            if p == "/api/reset/phone":   # same reply whether or not the account exists (no enumeration)
                email = norm(d.get("email"))
                u = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone() if email else None
                if u and db.execute("SELECT 1 FROM devices WHERE user_id=? LIMIT 1", (u[0],)).fetchone():
                    audit(db, "reset_requested", ip, email); return self.challenge(db, u[0], email, ip, now, "reset")
                return self.send(200, {"mfa": True, "challenge": "f" + str(now) + "." + hh("fake" + str(now)), "number": str(secrets.randbelow(90) + 10)})
            if p == "/api/reset/poll":
                cid = d.get("challenge")
                if isinstance(cid, str) and cid.startswith("f") and len(cid) < 120:   # decoy request: behaves like a real unanswered one
                    ts, _, sig = cid[1:].partition(".")
                    if ts.isdigit() and hmac.compare_digest(sig, hh("fake" + ts)):
                        return self.send(200, {"status": "pending" if now - int(ts) <= CH_TTL else "expired"})
                r = self.ch(db, cid)
                if not r or r[6] != "reset" or now - r[3] > CH_TTL:
                    if r: db.execute("DELETE FROM challenges WHERE id=?", (r[0],)); db.commit()
                    return self.send(200, {"status": "expired"})
                if r[2] == "pending": return self.send(200, {"status": "pending"})
                db.execute("DELETE FROM challenges WHERE id=?", (r[0],)); db.commit()
                if r[2] == "approved": return self.reset_token(db, r[1], r[4], ip, now)
                return self.send(200, {"status": "denied"})
            if p == "/api/reset/recover":
                email, code = norm(d.get("email")), d.get("code")
                u = db.execute("SELECT id,locked FROM users WHERE email=?", (email,)).fetchone() if email else None
                if u and u[1] <= now and isinstance(code, str) and len(code) <= 32 and db.execute(
                        "UPDATE recovery SET used=1 WHERE user_id=? AND hash=? AND used=0", (u[0], hh(re.sub(r"[^A-Z0-9]", "", code.upper())))).rowcount:
                    return self.reset_token(db, u[0], email, ip, now)
                if u and u[1] <= now: bump(db, u[0], now)
                audit(db, "reset_fail", ip, email or ""); return self.send(401, {"error": GENERIC})
            if p == "/api/reset/finish":
                tok, pw = d.get("token"), d.get("password")
                r = db.execute("SELECT t.user_id,u.email FROM resettok t JOIN users u ON u.id=t.user_id WHERE t.hash=? AND t.exp>?", (hh(tok), now)).fetchone() if isinstance(tok, str) and len(tok) < 100 else None
                if not r or not isinstance(pw, str): return self.send(401, {"error": "Reset expired. Please start again."})
                m = weak(pw, r[1])
                if m: return self.send(400, {"error": m})
                db.execute("UPDATE users SET pw=?,fails=0,locked=0 WHERE id=?", (hash_pw(pw), r[0]))
                db.execute("DELETE FROM sessions WHERE user_id=?", (r[0],))   # sign out everywhere
                db.execute("DELETE FROM resettok WHERE user_id=?", (r[0],)); db.commit()
                audit(db, "password_reset", ip, r[1]); return self.send(200, {"ok": True})
            self.send(404, {"error": "Not found"})
        finally: db.close()
    do_PUT = do_DELETE = do_PATCH = lambda self: self.send(405, {"error": "Method not allowed"})

if __name__ == "__main__":
    print(f"Serving on http://{BIND}:{PORT}")
    ThreadingHTTPServer((BIND, PORT), H).serve_forever()
