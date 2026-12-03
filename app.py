"""Secure login backend. Python stdlib only (no dependencies). Run: python app.py"""
import os, re, json, hmac, hashlib, secrets, sqlite3, time, threading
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
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, event TEXT, ip TEXT, detail TEXT, prev TEXT, hash TEXT);
    """)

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
HITS = {}
def limited(ip, key, limit, window):
    now = time.time(); q = [t for t in HITS.get((ip, key), []) if now - t < window]
    hit = len(q) >= limit
    if not hit: q.append(now)
    HITS[(ip, key)] = q
    if len(HITS) > 10000: HITS.clear()
    return hit

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()", "Cache-Control": "no-store",
}
if SECURE: HEADERS["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
STATIC = {"/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"), "/app.js": ("app.js", "text/javascript")}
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
    def pre(self, post):
        ip = self.client_address[0]
        if not BEHIND_PROXY and self.headers.get("Host") not in HOSTS: self.send(400, {"error": "Bad host"}); return None
        if limited(ip, "all", 120, 60) or (post and limited(ip, "auth", 10, 60)):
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
                r = db.execute("SELECT s.id,s.csrf,u.email,s.created,s.last FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?",
                               (hashlib.sha256(v.encode()).hexdigest(),)).fetchone()
                if r and now - r[4] < IDLE and now - r[3] < ABSOLUTE:
                    db.execute("UPDATE sessions SET last=? WHERE id=?", (now, r[0])); db.commit(); return r
                if r: db.execute("DELETE FROM sessions WHERE id=?", (r[0],)); db.commit()
        return None
    def cookie(self, v, age): return f"{COOKIE}={v}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}" + ("; Secure" if SECURE else "")

    def do_GET(self):
        if not self.pre(False): return
        p = urlparse(self.path).path
        if p in STATIC:
            f, t = STATIC[p]; return self.send(200, raw=(PUB / f).read_bytes(), ctype=t)
        if p == "/api/me":
            db = conn()
            try: s = self.session(db)
            finally: db.close()
            return self.send(200, {"email": s[2], "csrf": s[1]}) if s else self.send(401, {"error": "Not authenticated"})
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        ip = self.pre(True)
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
                db.execute("UPDATE users SET fails=0,locked=0 WHERE id=?", (u[0],))
                db.execute("DELETE FROM sessions WHERE created<? OR last<?", (now - ABSOLUTE, now - IDLE))
                sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)  # fresh session id on every login (anti-fixation)
                db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (hashlib.sha256(sid.encode()).hexdigest(), u[0], csrf, now, now)); db.commit()
                audit(db, "login_ok", ip, email)
                return self.send(200, {"ok": True, "csrf": csrf}, cookie=self.cookie(sid, ABSOLUTE))
            if p == "/api/logout":
                s = self.session(db)
                if s and hmac.compare_digest(s[1], self.headers.get("X-CSRF-Token", "")):
                    db.execute("DELETE FROM sessions WHERE id=?", (s[0],)); db.commit(); audit(db, "logout", ip, s[2])
                return self.send(200, {"ok": True}, cookie=self.cookie("", 0))
            self.send(404, {"error": "Not found"})
        finally: db.close()
    do_PUT = do_DELETE = do_PATCH = lambda self: self.send(405, {"error": "Method not allowed"})

if __name__ == "__main__":
    print(f"Serving on http://{BIND}:{PORT}")
    ThreadingHTTPServer((BIND, PORT), H).serve_forever()
