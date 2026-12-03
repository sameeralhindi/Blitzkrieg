"""Blitzkrieg - continuous ping monitor for network engineers (stdlib only).
Run: python server.py [port]   then open http://<this-pc>:8800 from any machine on the LAN.
"""
import csv, hashlib, http.client, urllib.parse, hmac, html as htmllib, io, ipaddress, json, os, platform, re, secrets, smtplib, socket, sqlite3, ssl, struct, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "2026.12.03.01"     # bump on every release; a newer exe replaces an older running copy
FROZEN = getattr(sys, "frozen", False)
HERE = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
if os.environ.get("BLITZKRIEG_DATA"):                                                               # Docker: keep data on a volume
    HERE = os.path.abspath(os.environ["BLITZKRIEG_DATA"])
    os.makedirs(HERE, exist_ok=True)
ASSETS = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))   # bundled page + images
DB = os.path.join(HERE, "blitzkrieg.db")
_old = os.path.join(HERE, "pingassist.db")
if os.path.exists(_old) and not os.path.exists(DB):   # keep history from the PingAssist-era install
    os.rename(_old, DB)
WIN = platform.system() == "Windows"
CERT, CERT_KEY = os.path.join(HERE, "blitzkrieg.crt"), os.path.join(HERE, "blitzkrieg.key")
CA_CERT, CA_KEY = os.path.join(HERE, "blitzkrieg-ca.crt"), os.path.join(HERE, "blitzkrieg-ca.key")
TLS = False          # set by serve(): HTTPS unless Settings > Network and safety turns it off
QUIT_KEY_FILE = os.path.join(HERE, ".blitzkrieg-key")         # local secret: only a copy started from this folder may stop this one
MIN_PW = 8
lock = threading.Lock()
events = []          # pending UI alerts: {ts, host, msg, kind}
DEFAULTS = dict(smtp_host="", smtp_port="587", smtp_user="", smtp_pass="", mail_from="", mail_to="",
                report_hour="8", keep_days="30", paused="0", tg_token="", tg_chat="", update_source="", auto_update="1",
                canary="", report_day="", update_key="", listen="network", https="1", ca_asked="", webhooks="", status_page="0", status_groups="")
HOST_DEFAULTS = dict(name="", grp="Default", interval=5, timeout=1000, size=32, fails=3,
                     alert_tray=1, alert_sound=1, alert_email=0, enabled=1,
                     ttl=128, fails_clear=1, alert_up=1, alert_telegram=0,
                     check="ping", port=0, url="", insecure=0)


def db():
    c = sqlite3.connect(DB, check_same_thread=False, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY, name TEXT, address TEXT NOT NULL,
          grp TEXT DEFAULT 'Default', interval INTEGER DEFAULT 5, timeout INTEGER DEFAULT 1000,
          size INTEGER DEFAULT 32, fails INTEGER DEFAULT 3, alert_tray INTEGER DEFAULT 1,
          alert_sound INTEGER DEFAULT 1, alert_email INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS pings(host_id INTEGER, ts REAL, ok INTEGER, rtt REAL);
        CREATE INDEX IF NOT EXISTS pings_idx ON pings(host_id, ts);
        CREATE INDEX IF NOT EXISTS pings_ts ON pings(ts);
        CREATE INDEX IF NOT EXISTS pings_lost ON pings(ts, host_id) WHERE ok=0;
        CREATE TABLE IF NOT EXISTS alarms(id INTEGER PRIMARY KEY, host_id INTEGER, started REAL, cleared REAL);
        CREATE INDEX IF NOT EXISTS alarms_host ON alarms(host_id, started);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS log(ts REAL, msg TEXT);
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT, hash TEXT, role TEXT DEFAULT 'viewer', created REAL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, host TEXT, msg TEXT,
          mail INTEGER, tg INTEGER, mail_done INTEGER DEFAULT 0, tg_done INTEGER DEFAULT 0,
          mail_tries INTEGER DEFAULT 0, tg_tries INTEGER DEFAULT 0, mail_next REAL DEFAULT 0, tg_next REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS alert_rules(id INTEGER PRIMARY KEY AUTOINCREMENT, enabled INTEGER DEFAULT 1, name TEXT DEFAULT '',
          scope TEXT DEFAULT 'all', scope_val TEXT DEFAULT '', channel TEXT, target TEXT DEFAULT '', delay INTEGER DEFAULT 0,
          repeat INTEGER DEFAULT 0, notify_up INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS alert_sent(alarm_id INTEGER, rule_id INTEGER, last REAL, PRIMARY KEY(alarm_id, rule_id));
        CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, host_id INTEGER,
          name TEXT, given INTEGER, found_src TEXT, address TEXT, ip TEXT, grp TEXT, detail TEXT, duration REAL);
        CREATE INDEX IF NOT EXISTS history_ts ON history(ts);
        CREATE INDEX IF NOT EXISTS log_ts ON log(ts);""")
        if "perms" in {r[1] for r in c.execute("PRAGMA table_info(users)")}:   # undo 2026.11.29.01/.02 (IP plan build): the extra column breaks the user INSERTs below
            c.execute("ALTER TABLE users DROP COLUMN perms")
        old = c.execute("SELECT value FROM settings WHERE key='admin_pass'").fetchone()
        if old and old[0] and not c.execute("SELECT 1 FROM users").fetchone():   # upgrade: old single password -> admin account
            salt = secrets.token_hex(8)
            c.execute("INSERT INTO users VALUES(?,?,?,?,?)", ("admin", salt, pw_hash(old[0], salt), "admin", time.time()))
        c.execute("DELETE FROM settings WHERE key='admin_pass'")   # never keep the old plaintext password
        have = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
        for col, d in (("ttl", 128), ("fails_clear", 1), ("alert_up", 1), ("alert_telegram", 0)):
            if col not in have:
                c.execute(f"ALTER TABLE hosts ADD COLUMN {col} INTEGER DEFAULT {d}")
        for col, typ in (("check", "TEXT DEFAULT 'ping'"), ("port", "INTEGER DEFAULT 0"), ("url", "TEXT DEFAULT ''"), ("insecure", "INTEGER DEFAULT 0")):
            if col not in have:
                c.execute(f'ALTER TABLE hosts ADD COLUMN "{col}" {typ}')      # quoted: "check" is an SQL keyword
        for col, typ in (("found_name", "TEXT"), ("found_all", "TEXT"), ("found_src", "TEXT"), ("found_ip", "TEXT"), ("found_at", "REAL")):
            if col not in have:
                c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {typ}")
        have_ob = {r[1] for r in c.execute("PRAGMA table_info(outbox)")}
        for col, typ in (("wh", "INTEGER DEFAULT 0"), ("wh_done", "INTEGER DEFAULT 0"), ("wh_tries", "INTEGER DEFAULT 0"),
                         ("wh_next", "REAL DEFAULT 0"), ("wh_url", "TEXT"),
                         ("push", "INTEGER DEFAULT 0"), ("push_done", "INTEGER DEFAULT 0"), ("push_tries", "INTEGER DEFAULT 0"),
                         ("push_next", "REAL DEFAULT 0"), ("tgt", "TEXT")):      # webhook rows: one per URL, so each URL retries on its own
            if col not in have_ob:
                c.execute(f"ALTER TABLE outbox ADD COLUMN {col} {typ}")
        if not c.execute("SELECT 1 FROM history LIMIT 1").fetchone():      # first start with a history: rebuild it from the alarm log
            for a in c.execute("SELECT a.started, a.cleared, h.* FROM alarms a JOIN hosts h ON h.id=a.host_id ORDER BY a.started").fetchall():
                h = dict(a)
                history_add(c, a["started"], "DOWN", h, "from the earlier alarm log")
                if a["cleared"]:
                    history_add(c, a["cleared"], "UP", h, f"back after {fdur(a['cleared'] - a['started'])}", a["cleared"] - a["started"])
        if os.environ.get("BLITZKRIEG_DATA") and not c.execute("SELECT 1 FROM users WHERE role IN ('admin','viewer')").fetchone():
            # container: the browser is never on loopback, so create the first admin here (env vars, else a random password shown once in the logs)
            user = os.environ.get("BLITZKRIEG_ADMIN_USER") or "admin"
            pw = os.environ.get("BLITZKRIEG_ADMIN_PASSWORD") or ""
            if not re.match(r"^[\w.@-]{2,32}$", user):
                user = "admin"
            shown = len(pw) < MIN_PW
            if shown:
                pw = secrets.token_urlsafe(12)
            salt = secrets.token_hex(8)
            c.execute("DELETE FROM users WHERE name=?", (user,))          # a leftover pending request with that name
            c.execute("INSERT INTO users VALUES(?,?,?,?,?)", (user, salt, pw_hash(pw, salt), "admin", time.time()))
            if shown:
                print(f"First admin account created. User: {user}  Password: {pw}  (change it after signing in)", flush=True)


def pw_hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


SESSION_DAYS = 7


def auth_required():
    """Login is on as soon as one real account exists (pending sign-up requests do not count)."""
    with db() as c:
        return bool(c.execute("SELECT 1 FROM users WHERE role IN ('admin','viewer')").fetchone())


def quit_key():
    try:
        with open(QUIT_KEY_FILE) as f:
            return f.read().strip()
    except OSError:
        k = secrets.token_hex(16)
        with open(QUIT_KEY_FILE, "w") as f:
            f.write(k)
        return k


def host_allowed(host_header):
    """True when the Host header names this PC (by IP, localhost or its own name). Blocks DNS rebinding and open redirects."""
    h = (host_header or "").lower().strip()
    h = h[1:h.find("]")] if h.startswith("[") else h.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return h == "localhost" or h in own_names()


_own = {"at": -1e9, "names": ()}


def own_names():
    """This PC's names, re-read every 5 min: getfqdn() is a reverse DNS lookup (10 ms here, seconds on a bad DNS) and ran on every request."""
    if time.monotonic() - _own["at"] > 300:
        _own["names"] = (socket.gethostname().lower(), socket.getfqdn().lower())
        _own["at"] = time.monotonic()
    return _own["names"]


def _cert_names():
    host = socket.gethostname()
    names = sorted({n.lower() for n in ("localhost", host, socket.getfqdn()) if n and n.isascii()})
    ips = {"127.0.0.1", "::1"}
    try:
        ips |= set(socket.gethostbyname_ex(host)[2])
    except Exception:
        pass
    return host, names, ips


def ensure_cert():
    """HTTPS for this PC through its own small certificate authority (CA):
    - the CA (blitzkrieg-ca.crt) is made once; Windows on this PC and coworkers trust it once;
    - the website certificate (blitzkrieg.crt) is issued by that CA for this PC's names and addresses, and reissued
      automatically when they change or it nears expiry, so nobody has to install anything again.
    A certificate you supplied yourself (not made by Blitzkrieg) is used as is. Returns True when HTTPS can be used."""
    try:
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        print("HTTPS off: the cryptography package is missing")
        return os.path.exists(CERT) and os.path.exists(CERT_KEY)
    now = datetime.datetime.now(datetime.timezone.utc)
    host, names, ips = _cert_names()
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    keypem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    def write(path, data):
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.replace(path + ".tmp", path)

    def ours(cert):
        return [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)] == ["Blitzkrieg"]

    leaf = None
    if os.path.exists(CERT) and os.path.exists(CERT_KEY):
        try:
            with open(CERT, "rb") as f:
                leaf = x509.load_pem_x509_certificate(f.read())
            if not ours(leaf):
                return True                                    # your own (company) certificate: use as is
        except Exception as e:
            print("certificate unreadable, keeping it:", e)
            return True
    # the CA
    ca = ca_key = None
    if os.path.exists(CA_CERT) and os.path.exists(CA_KEY):
        try:
            with open(CA_CERT, "rb") as f:
                ca = x509.load_pem_x509_certificate(f.read())
            with open(CA_KEY, "rb") as f:
                ca_key = serialization.load_pem_private_key(f.read(), password=None)
        except Exception as e:
            print("CA unreadable, making a new one:", e)
            ca = ca_key = None
    if ca is None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Blitzkrieg CA on {host}"[:64]),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Blitzkrieg")])
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                           key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        write(CA_KEY, keypem(ca_key))
        write(CA_CERT, pem(ca))
        print("created this PC's Blitzkrieg certificate authority")
    # the website certificate
    if leaf is not None:
        try:
            san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            have = {n.lower() for n in san.get_values_for_type(x509.DNSName)} | {str(i) for i in san.get_values_for_type(x509.IPAddress)}
            fresh = leaf.not_valid_after_utc - now > datetime.timedelta(days=30)
            if leaf.issuer == ca.subject and set(names) | ips <= have and fresh:
                return True
        except Exception:
            pass
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Blitzkrieg on {host}"[:64]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Blitzkrieg")])
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] +
                                                       [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    write(CERT_KEY, keypem(leaf_key))
    write(CERT, pem(leaf) + pem(ca))                       # leaf + CA: the full chain browsers expect
    print("issued the HTTPS certificate for", ", ".join(names + sorted(ips)))
    return True


def ca_der():
    """This PC's Blitzkrieg CA in DER form (for checking whether Windows already trusts it), or None."""
    try:
        with open(CA_CERT) as f:
            return ssl.PEM_cert_to_DER_cert(f.read())
    except Exception:
        return None


def cookie_name():
    return "__Host-bk" if TLS else "bk"     # __Host- cookies must be Secure: the browser keeps https and http sign-ins apart


def peer_opener():
    """Peers use self-made certificates, so the connection is not verified: an update is trusted only by its HMAC signature."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


def update_sig(data, key):
    return hmac.new(key.encode(), data, "sha256").hexdigest()


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))) or (0,)


# ---------- self-update ----------
update_state = {"last_check": 0, "result": ""}


def install_update(data, label):
    """Swap in a new Blitzkrieg.exe and restart. Windows allows renaming a running exe, not overwriting it."""
    if not FROZEN:
        raise RuntimeError("this copy runs from source (python server.py): replace the files by hand")
    if len(data) < 1_000_000 or data[:2] != b"MZ":
        raise RuntimeError("that file is not a Blitzkrieg.exe")
    exe = sys.executable
    with open(exe + ".new", "wb") as f:
        f.write(data)
    try:
        os.remove(exe + ".old")
    except OSError:
        pass
    os.replace(exe, exe + ".old")
    os.replace(exe + ".new", exe)
    logev(f"Update installed: {label}, restarting")
    args = [exe] + [a for a in sys.argv[1:] if a != "--background"] + ["--background"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"   # else the new exe attaches to this copy's unpacked files and the old one never exits
    subprocess.Popen(args, cwd=HERE, close_fds=True, env=env, creationflags=0x00000008 | 0x00000200)   # detached, own group
    threading.Timer(1.0, lambda: os._exit(0)).start()


def check_update():
    src = setting("update_source").strip().rstrip("/")
    update_state["last_check"] = time.time()
    if not src:
        update_state["result"] = "no update source set"
        return
    try:
        op = peer_opener()
        rv = json.loads(op.open(src + "/api/version", timeout=5).read())["version"]
        if vtuple(rv) <= vtuple(VERSION):
            update_state["result"] = f"up to date (source has {rv})"
            return
        if not FROZEN:
            update_state["result"] = f"{rv} is available, but this copy runs from source"
            return
        key = setting("update_key")
        if not key:
            update_state["result"] = f"{rv} is available, but no update key is set here: updates are refused without one"
            return
        update_state["result"] = f"downloading {rv}"
        resp = op.open(src + "/api/update/download", timeout=300)
        data = resp.read()
        if not hmac.compare_digest(resp.headers.get("X-Blitzkrieg-Sig", ""), update_sig(data, key)):
            update_state["result"] = f"REFUSED {rv}: its signature does not match this PC's update key"
            logev(f"Update refused: {rv} from {src} is not signed with this PC's update key")
            return
        update_state["result"] = f"installing {rv}"
        install_update(data, f"{rv} from {src}")
    except Exception as e:
        update_state["result"] = f"check failed: {e}"
        print("update check failed:", e)


def updater():
    time.sleep(60)
    while True:
        if setting("auto_update") == "1" and setting("update_source"):
            check_update()
        time.sleep(1800)


def logev(msg):
    with db() as c:
        c.execute("INSERT INTO log VALUES(?,?)", (time.time(), msg))


def setting(k):
    with db() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
    return r["value"] if r else DEFAULTS.get(k, "")


# ---------- ping ----------
_icmp = None
if WIN:
    import ctypes, ctypes.wintypes as wt

    class _OPT(ctypes.Structure):
        _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                    ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]

    class _REPLY(ctypes.Structure):
        _fields_ = [("Address", wt.DWORD), ("Status", wt.DWORD), ("RoundTripTime", wt.DWORD),
                    ("DataSize", wt.USHORT), ("Reserved", wt.USHORT), ("Data", ctypes.c_void_p), ("Options", _OPT)]

    class _ROUTE(ctypes.Structure):     # MIB_IPFORWARDROW, for finding this PC's gateway
        _fields_ = [(n, wt.DWORD) for n in ("dest", "mask", "policy", "nexthop", "ifindex", "type", "proto", "age",
                                              "nexthopas", "m1", "m2", "m3", "m4", "m5")]
    try:
        _icmp = ctypes.windll.iphlpapi
        _icmp.IcmpCreateFile.restype = ctypes.c_void_p
        _icmp.IcmpSendEcho.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.WORD, ctypes.c_void_p,
                                       ctypes.c_void_p, wt.DWORD, wt.DWORD]
        _icmp_h = _icmp.IcmpCreateFile()
    except Exception as e:
        print("native ICMP unavailable, using ping.exe:", e)
        _icmp = None

_dns = {}  # addr -> (ip, recheck_at). Windows' own DNS cache honours record TTLs; this only keeps a last good answer.


def resolve4(addr):
    hit = _dns.get(addr)
    if hit and hit[1] > time.time():
        return hit[0]
    try:
        ip = socket.gethostbyname(addr)
    except Exception:
        ip = hit[0] if hit else None            # DNS hiccup: keep using the last known address
    if ip:
        _dns[addr] = (ip, time.time() + 30)
    return ip


_ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")


CPING_SETUP = "\r\n".join([
    r"@echo off",
    r"rem Blitzkrieg: lets Continuous ping open a ping window on this PC. Current user only, no admin needed.",
    r'set "D=%LOCALAPPDATA%\Blitzkrieg"',
    r'mkdir "%D%" 2>nul',
    # the link text is only ever an argument to ping after this check, never run as code
    r""">  "%D%\cping.ps1" echo $a = [uri]::UnescapeDataString($args[0]) -replace '\Ablitzping:/*','' -replace '/+\z',''""",
    r""">> "%D%\cping.ps1" echo if ($a -match '\A[A-Za-z0-9._:%%-]{1,253}\z' -and $a -notmatch '\A-') { Start-Process cmd.exe -ArgumentList '/k','ping','-t',$a }""",
    r'reg add "HKCU\Software\Classes\blitzping" /ve /d "URL:Blitzkrieg continuous ping" /f >nul',
    r'reg add "HKCU\Software\Classes\blitzping" /v "URL Protocol" /d "" /f >nul',
    r'reg add "HKCU\Software\Classes\blitzping\shell\open\command" /ve /d "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%D%\cping.ps1\" \"%%1\"" /f >nul',
    r"echo Done. Continuous ping in Blitzkrieg now opens a ping window on this PC.",
    r"echo To undo: reg delete HKCU\Software\Classes\blitzping /f",
    r"pause", ""])

def check_tcp(addr, port, timeout_ms):
    """Connect time in ms, or None. Values are passed as arguments, never to a shell."""
    t0 = time.perf_counter()
    try:
        socket.create_connection((addr, int(port)), timeout=timeout_ms / 1000).close()
    except OSError:
        return None
    return (time.perf_counter() - t0) * 1000

def split_url(url):
    """urlsplit that returns None instead of raising on junk like 'http://[abc'."""
    try:
        return urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return None

def show_url(url):
    """Viewer-safe form of an HTTP check URL: scheme and host only (no path, query or credentials)."""
    u = split_url(url)
    try:
        return f"{u.scheme}://{u.hostname}" + (f":{u.port}" if u.port else "") if u and u.hostname else ""
    except ValueError:
        return ""

def check_http(url, timeout_ms, insecure=0):
    """Time to response headers in ms if status < 400, else None. Redirects are not followed (a 3xx is an answer)."""
    u = split_url(url)
    if not u or u.scheme not in ("http", "https") or not u.hostname:
        return None
    t0 = time.perf_counter()
    try:
        if u.scheme == "https":
            ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout_ms / 1000, context=ctx)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout_ms / 1000)
        try:
            conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "Blitzkrieg", "Connection": "close"})
            ok = conn.getresponse().status < 400
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return None
    return (time.perf_counter() - t0) * 1000 if ok else None

def check_err(h):
    """Error text for a bad check/port/url combination, else ''."""
    k = h["check"]
    if k not in ("ping", "tcp", "http"):
        return "check must be ping, tcp or http"
    if k == "tcp" and not 1 <= h["port"] <= 65535:
        return "port must be 1-65535"
    if k == "http":
        u = split_url(h["url"])
        if not u or u.scheme not in ("http", "https") or not u.hostname:
            return "url must start with http:// or https://"
    return ""

def check_host(h):
    k = h["check"] or "ping"
    if k == "tcp":
        return check_tcp(h["address"], h["port"], h["timeout"])
    if k == "http":
        return check_http(h["url"], h["timeout"], h["insecure"])
    return ping(h["address"], h["timeout"], h["size"], h["ttl"])

def ping(addr, timeout_ms=1000, size=32, ttl=128):
    """Returns rtt in ms, or None. Windows: IcmpSendEcho (no admin, no process). Else: OS ping."""
    if _icmp and ":" not in addr:
        ip = resolve4(addr)
        if ip:
            dest = struct.unpack("<I", socket.inet_aton(ip))[0]
            data = (b"Blitzkrieg" * (size // 10 + 1))[:size]
            buf = ctypes.create_string_buffer(ctypes.sizeof(_REPLY) + size + 8)
            opt = _OPT(Ttl=int(ttl), Tos=0, Flags=0, OptionsSize=0, OptionsData=None)
            n = _icmp.IcmpSendEcho(_icmp_h, dest, data, len(data), ctypes.byref(opt), buf, len(buf), int(timeout_ms))
            if n == 0:
                return None
            r = ctypes.cast(buf, ctypes.POINTER(_REPLY)).contents
            # Status 0 = echo reply from the target. Unreachable / TTL expired / timed out are failures.
            return float(r.RoundTripTime) if r.Status == 0 and r.Address == dest else None
        # IPv6-only names fall through to ping.exe
    if addr.startswith("-"):
        return None                              # never let an address be read as a ping.exe option
    if WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), "-l", str(size), "-i", str(ttl), addr]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), "-s", str(size), "-t", str(ttl), addr]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_ms / 1000 + 3,
                             creationflags=0x08000000 if WIN else 0).stdout.translate(_ARABIC_DIGITS)
    except Exception:
        return None
    # language-neutral: "time=14ms", "Zeit<1ms", "tiempo=14ms", Arabic digits; unreachable lines carry no time
    m = re.search(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*m", out)
    return float(m.group(1).replace(",", ".")) if m else None


def gateway():
    """IPv4 next hop this PC uses to reach the internet (Windows), or None."""
    if not _icmp:
        return None
    try:
        row = _ROUTE()
        if ctypes.windll.iphlpapi.GetBestRoute(struct.unpack("<I", socket.inet_aton("8.8.8.8"))[0], 0, ctypes.byref(row)) == 0 and row.nexthop:
            return socket.inet_ntoa(struct.pack("<I", row.nexthop))
    except Exception:
        pass
    return None


# ---------- names: find a host's name from its IP ----------
NAME_POOL = ThreadPoolExecutor(16)
NAMER_POOL = ThreadPoolExecutor(4)


def is_ipv4(a):
    try:
        ipaddress.IPv4Address(str(a))
        return True
    except ValueError:
        return False


def netbios_name(ip, timeout=1.0):
    """NetBIOS node status (UDP 137): Windows PCs, NAS boxes and many printers answer with their computer name."""
    tid = secrets.randbelow(0x10000)
    enc = b"".join(bytes([0x41 + (ch >> 4), 0x41 + (ch & 15)]) for ch in b"*" + b"\0" * 15)
    pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + b"\x20" + enc + b"\x00" + struct.pack(">HH", 0x21, 1)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    try:
        sk.sendto(pkt, (ip, 137))
        data, src = sk.recvfrom(2048)
    except OSError:
        return None
    finally:
        sk.close()
    if src[0] != ip or len(data) < 57 or struct.unpack(">H", data[:2])[0] != tid:
        return None
    i = 12 + 34 + 10
    for k in range(data[i]):
        e = data[i + 1 + 18 * k: i + 1 + 18 * (k + 1)]
        if len(e) < 18:
            break
        name, suffix, flags = e[:15].decode("ascii", "replace").strip(), e[15], struct.unpack(">H", e[16:18])[0]
        if suffix == 0x00 and not flags & 0x8000 and name.isprintable() and name:
            return name
    return None


def _dns_name(buf, i):
    labels, jumped, end = [], False, None
    for _ in range(64):
        ln = buf[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:
            if not jumped:
                end = i + 2
            i = ((ln & 0x3F) << 8) | buf[i + 1]
            jumped = True
            continue
        labels.append(buf[i + 1:i + 1 + ln].decode("utf-8", "replace"))
        i += 1 + ln
    return ".".join(labels), (end if jumped else i)


def mdns_name(ip, timeout=1.0):
    """Bonjour / mDNS (UDP 5353), asked of the device itself: Apple devices, printers, access points, Linux boxes."""
    q = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    tid = secrets.randbelow(0x10000)
    pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in q.split(".")) + b"\0" + struct.pack(">HH", 12, 1)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    try:
        sk.sendto(pkt, (ip, 5353))
        data, src = sk.recvfrom(4096)
    except OSError:
        return None
    finally:
        sk.close()
    if src[0] != ip:
        return None
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        i = 12
        for _ in range(qd):
            _, i = _dns_name(data, i)
            i += 4
        for _ in range(an):
            _, i = _dns_name(data, i)
            typ, cls, ttl, rdl = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            if typ == 12:
                name, _ = _dns_name(data, i)
                name = name[:-6] if name.endswith(".local") else name
                return name if name and name.isprintable() else None
            i += rdl
    except Exception:
        return None
    return None


def find_names(addr):
    """Name for an address, tried three ways at once: DNS, then Bonjour, then NetBIOS. Takes about 2-3 seconds at most."""
    addr = str(addr).strip()
    ip = addr if is_ipv4(addr) else resolve4(addr)
    res = {"ip": ip, "name": None, "src": None, "all": ""}
    if not ip:
        return res
    futs = {"DNS": NAME_POOL.submit(socket.gethostbyaddr, ip), "Bonjour": NAME_POOL.submit(mdns_name, ip),
            "NetBIOS": NAME_POOL.submit(netbios_name, ip)}
    found = {}
    for src, f in futs.items():
        try:
            v = f.result(timeout=3)
            if src == "DNS":
                v = v[0] if v and v[0] and v[0] != ip else None
            if v:
                found[src] = v
        except Exception:
            pass
    for src in ("DNS", "Bonjour", "NetBIOS"):
        if src in found:
            res["name"], res["src"] = found[src], src
            break
    res["all"] = "; ".join(f"{k}: {v}" for k, v in found.items())
    return res


def save_names(hid, addr, res):
    with db() as c:
        old = c.execute("SELECT found_name, name FROM hosts WHERE id=? AND address=?", (hid, addr)).fetchone()
        if not old:
            return
        c.execute("UPDATE hosts SET found_name=?, found_all=?, found_src=?, found_ip=?, found_at=? WHERE id=? AND address=?",
                  (res["name"], res["all"], res["src"], res["ip"], time.time(), hid, addr))
        if res["name"] and res["name"] != old["found_name"]:
            c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Name found: {res['ip'] or addr} is {res['name']} (via {res['src']})"))


def namer():
    """Looks up names for new hosts within seconds, and refreshes every host's name every 6 hours."""
    time.sleep(3)
    while True:
        try:
            with db() as c:
                todo = c.execute("""SELECT id, address FROM hosts WHERE found_at IS NULL OR found_at<?
                    ORDER BY found_at IS NOT NULL, found_at LIMIT 16""", (time.time() - 6 * 3600,)).fetchall()
            for (hid, addr), res in zip(todo, NAMER_POOL.map(find_names, [r["address"] for r in todo])):
                save_names(hid, addr, res)
        except Exception as e:
            print("namer error:", e)
        time.sleep(10)


def disp(h):
    """What to call a host: the name you gave it, else the name found from its IP, else its address."""
    return h["name"] or h["found_name"] or h["address"]


def host_ip(h):
    a = h["address"]
    return a if is_ipv4(a) else (h["found_ip"] or (_dns.get(a) or (None,))[0] or "")


def fdur(sec):
    sec = int(max(0, sec))
    d, h, m, x = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60, sec % 60
    return f"{d}d {h}h {m:02d}m" if d else f"{h}h {m:02d}m {x:02d}s" if h else f"{m}m {x:02d}s" if m else f"{x}s"


def history_add(c, ts, kind, h, detail, duration=None):
    """Permanent record of a DOWN/UP: keeps the name and IP as they were, even if the host is renamed or deleted later."""
    c.execute("INSERT INTO history(ts,kind,host_id,name,given,found_src,address,ip,grp,detail,duration) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (ts, kind, h["id"], disp(h), 1 if h["name"] else 0, None if h["name"] else h.get("found_src") if isinstance(h, dict) else h["found_src"],
               h["address"], host_ip(h), h["grp"], detail, duration))


# ---------- alerts: persistent outbox, one sender, retried until delivered ----------
on_alert = None          # launcher sets this to show Windows tray notifications without any browser open
last_mail_error = ""
last_tg_error = ""
_tg_retry_after = 0


def notify(c, host, msg, kind):
    """Queue an alarm in the same transaction that recorded it, so it can never be lost by a crash or restart."""
    name = disp(host)
    with lock:
        events.append(dict(ts=time.time(), host=name, msg=msg, kind=kind, tray=bool(host["alert_tray"]), sound=bool(host["alert_sound"])))
        del events[:-200]
    if host["alert_email"] or host["alert_telegram"]:
        c.execute("INSERT INTO outbox(ts,kind,host,msg,mail,tg) VALUES(?,?,?,?,?,?)",
                  (time.time(), kind, name, msg, int(bool(host["alert_email"])), int(bool(host["alert_telegram"]))))
    if host["alert_telegram"]:      # webhooks get what Telegram gets
        queue_webhooks(c, kind, name, msg)
    if on_alert:
        try:
            on_alert(kind, name, msg, bool(host["alert_tray"]), bool(host["alert_sound"]))
        except Exception:
            pass


def queue_message(kind, text, host="Blitzkrieg"):
    """Report / watchdog messages: go to every configured channel."""
    with db() as c:
        c.execute("INSERT INTO outbox(ts,kind,host,msg,mail,tg) VALUES(?,?,?,?,?,?)",
                  (time.time(), kind, host, text, int(bool(setting("smtp_host"))), int(bool(setting("tg_token")))))
        queue_webhooks(c, kind, host, text)


def parse_webhooks(text):
    """One URL per line -> (clean list, error). http/https only, max 10, no spaces, no duplicates."""
    urls = []
    for line in str(text).replace("\r", "").split("\n"):
        u = line.strip()
        if not u:
            continue
        try:
            p = urlparse(u)
            host = p.hostname
        except ValueError:
            host = None
        if not host or p.scheme not in ("http", "https") or re.search(r"\s", u) or len(u) > 2000:
            return [], f"Webhook URL must start with http:// or https:// and have a host: {u[:60]}"
        if u not in urls:
            urls.append(u)
    if len(urls) > 10:
        return [], "At most 10 webhook URLs"
    return urls, ""


RULE_DELAYS = (0, 1, 2, 3, 4, 5, 10, 15, 20, 30, 45, 60, 120)
RULE_REPEATS = (0, 5, 10, 15, 30, 60)
_mail_re = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def clean_rule(b, c):
    """Validate an alert rule from the admin form -> (row dict, error)."""
    def num(k, lo, hi):
        v = b.get(k, 0)
        return int(v) if isinstance(v, (int, str)) and not isinstance(v, bool) and re.fullmatch(r"\d{1,6}", str(v).strip()) and lo <= int(v) <= hi else None
    r = dict(enabled=int(bool(b.get("enabled", 1))), name=str(b.get("name") or "").strip()[:80], scope=b.get("scope"), scope_val="",
             channel=b.get("channel"), target=str(b.get("target") or "").strip(), notify_up=int(bool(b.get("notify_up", 1))))
    if r["scope"] not in ("all", "group", "host"):
        return None, "Scope must be all hosts, a group or one host"
    sv = str(b.get("scope_val") or "").strip()
    if r["scope"] == "group":
        if not sv or len(sv) > 100:
            return None, "Pick a group"
        r["scope_val"] = sv
    elif r["scope"] == "host":
        if not re.fullmatch(r"\d{1,9}", sv) or not c.execute("SELECT 1 FROM hosts WHERE id=?", (int(sv),)).fetchone():
            return None, "Pick a host"
        r["scope_val"] = sv
    if r["channel"] not in ("mail", "tg", "wh", "push"):
        return None, "Channel must be e-mail, Telegram, webhooks or phone push"
    t = r["target"]
    if r["channel"] == "mail":
        adr = [x for x in re.split(r"[,;\s]+", t) if x]
        if len(adr) > 10 or not all(_mail_re.match(x) and len(x) <= 200 for x in adr):
            return None, "Recipients must be e-mail addresses separated by commas (at most 10)"
        r["target"] = ", ".join(adr)
    elif r["channel"] == "tg":
        if t and not re.match(r"^(-?\d{1,20}|@[A-Za-z]\w{3,31})$", t):
            return None, "Telegram chat id is a number like -100123456 (or @channelname)"
    elif r["channel"] == "push":
        try:
            p = urlparse(t)
            host = p.hostname
        except ValueError:
            host = None
        if not host or p.scheme not in ("http", "https") or re.search(r"\s", t) or len(t) > 500 or not p.path.strip("/"):
            return None, "Phone push needs the ntfy topic URL, like https://ntfy.sh/my-topic"
    else:
        r["target"] = ""
    r["delay"], r["repeat"] = num("delay", 0, 1440), num("repeat", 0, 60)
    if r["delay"] is None:
        return None, "Delay must be 0 to 1440 minutes"
    if r["repeat"] not in RULE_REPEATS:
        return None, "Repeat must be none, 5, 10, 15, 30 or 60 minutes"
    return r, ""


def webhook_urls():
    return parse_webhooks(setting("webhooks"))[0]


def queue_webhooks(c, kind, host, text):
    for u in webhook_urls():
        c.execute("INSERT INTO outbox(ts,kind,host,msg,mail,tg,wh,wh_url) VALUES(?,?,?,?,0,0,1,?)", (time.time(), kind, host, text, u))


def webhook_body(url, text, host="Blitzkrieg", kind="INFO", ts=None):
    """JSON body for the service behind the URL: Slack, Discord, Teams, or generic."""
    h, path = (urlparse(url).hostname or "").lower(), urlparse(url).path
    if h == "hooks.slack.com":
        return {"text": text}
    if h in ("discord.com", "discordapp.com") and path.startswith("/api/webhooks"):
        return {"content": text[:2000]}
    if h.endswith((".webhook.office.com", ".logic.azure.com")) or h == "webhook.office.com" or "powerautomate" in h:
        return {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": text.splitlines()[0][:100] if text else "Blitzkrieg",
                "themeColor": "D13438" if kind == "DOWN" else "107C10" if kind == "UP" else "0078D4", "text": text.replace("\n", "\n\n")}
    return {"text": text, "host": host, "kind": kind, "app": "Blitzkrieg",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))}


def send_webhook(url, text, host="Blitzkrieg", kind="INFO", ts=None):
    """POST one alert. Returns "" when delivered, else the error. Never includes the URL: it holds the secret."""
    name = urlparse(url).hostname or "?"
    try:
        req = urllib.request.Request(url, data=json.dumps(webhook_body(url, text, host, kind, ts)).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "Blitzkrieg-webhook/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read(1024)
        return ""
    except urllib.error.HTTPError as e:
        err = f"HTTP {e.code}"
    except Exception as e:
        err = str(getattr(e, "reason", "") or type(e).__name__)
    print("webhook failed:", name, err)
    return f"{name}: {err}"


def send_push(url, title, text, high=False):
    """ntfy: POST the plain text to the topic URL. Returns "" when delivered, else the error. Never includes the URL (the topic is the secret)."""
    name = urlparse(url).hostname or "?"
    try:
        req = urllib.request.Request(url, data=text.encode()[:4000], headers={"Title": title.encode("ascii", "replace").decode(), "Priority": "high" if high else "default",
                                     "Content-Type": "text/plain; charset=utf-8", "User-Agent": "Blitzkrieg-push/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read(1024)
        return ""
    except urllib.error.HTTPError as e:
        err = f"HTTP {e.code}"
    except Exception as e:
        err = str(getattr(e, "reason", "") or type(e).__name__)
    print("push failed:", name, err)
    return f"{name}: {err}"


def send_telegram(text, chat=None):
    global last_tg_error, _tg_retry_after
    tok, chat = setting("tg_token"), chat or setting("tg_chat")
    if not tok or not chat:
        last_tg_error = "Telegram bot token or chat id not set"
        return False
    try:
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage",
                                     data=json.dumps({"chat_id": chat, "text": text[:4096]}).encode(),
                                     headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req, timeout=15).read())
        if not r.get("ok"):
            raise RuntimeError(r.get("description", "unknown error"))
        last_tg_error = ""
        return True
    except Exception as e:
        body = {}
        try:
            body = json.loads(e.read())          # Telegram puts the reason (and 429 retry_after) in the error body
        except Exception:
            pass
        _tg_retry_after = int((body.get("parameters") or {}).get("retry_after") or 0)
        last_tg_error = f"{time.strftime('%H:%M:%S')} {body.get('description') or e}"
        print("telegram failed:", last_tg_error)
        return False


def send_mail(subject, body, to=None):
    global last_mail_error
    h, to = setting("smtp_host"), to or setting("mail_to")
    if not h or not to:
        last_mail_error = "SMTP server or recipient not set"
        return False
    try:
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = subject, setting("mail_from") or setting("smtp_user"), to
        m.set_content(body)
        port = int(setting("smtp_port") or 587)
        cls = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
        with cls(h, port, timeout=15) as s:
            if port != 465:
                s.ehlo()
                if s.has_extn("starttls"):
                    s.starttls()
                    s.ehlo()
            if setting("smtp_user"):
                s.login(setting("smtp_user"), setting("smtp_pass"))
            s.send_message(m)
        last_mail_error = ""
        return True
    except Exception as e:
        last_mail_error = f"{time.strftime('%H:%M:%S')} {type(e).__name__}: {e}"
        print("mail failed:", last_mail_error)
        return False


BACKOFF = (10, 30, 60, 120, 300)
OUTBOX_MAX_AGE = 24 * 3600


def deliver_once():
    """Send everything that is due, oldest first. One message per channel per pass (a digest when many changed together)."""
    now = time.time()
    with db() as c:
        c.execute("DELETE FROM outbox WHERE (mail=0 OR mail_done=1) AND (tg=0 OR tg_done=1) AND (wh=0 OR wh_done=1) AND (push=0 OR push_done=1)")
        for r in c.execute("SELECT id,kind,host FROM outbox WHERE ts<?", (now - OUTBOX_MAX_AGE,)).fetchall():
            c.execute("DELETE FROM outbox WHERE id=?", (r["id"],))
            c.execute("INSERT INTO log VALUES(?,?)", (now, f"Alert dropped after 24 h of failed delivery: {r['kind']} {r['host']}"))
        rows = c.execute("SELECT * FROM outbox ORDER BY id").fetchall()
    label = dict(mail="e-mail", tg="Telegram", wh="Webhook", push="Phone push")
    tk = lambda r, ch: (r["wh_url"] if ch == "wh" else r["tgt"]) or ""      # who this row goes to: webhook URL, rule recipient / chat / push URL, "" = the global one
    for ch, url in sorted({(ch, tk(r, ch)) for r in rows for ch in label if r[ch]}):
        due = [r for r in rows if r[ch] and not r[ch + "_done"] and r[ch + "_next"] <= now and tk(r, ch) == url]
        if not due:
            continue
        batch = [r for r in due if r["kind"] not in ("REPORT",)][:100] or due[:1]
        nd = sum(r["kind"] == "DOWN" for r in batch)
        nu = sum(r["kind"] == "UP" for r in batch)
        stamp = lambda r: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        if len(batch) == 1:
            r = batch[0]
            subject = f"[Blitzkrieg] {r['kind']}: {r['host']}" if r["kind"] in ("DOWN", "UP") else f"[Blitzkrieg] {r['msg'].splitlines()[0][:80]}"
            body = f"{stamp(r)}  {r['msg']}" if r["kind"] in ("DOWN", "UP") else r["msg"]
        else:
            subject = f"[Blitzkrieg] {nd} DOWN / {nu} UP" if nd + nu == len(batch) else f"[Blitzkrieg] {len(batch)} alerts"
            body = "\n".join(f"{stamp(r)}  {r['kind']:5} {r['host']}: {r['msg']}" for r in batch)
        if ch == "push":
            err = send_push(url, f"Blitzkrieg {batch[0]['kind']}" if len(batch) == 1 else "Blitzkrieg alerts", body, nd > 0)
            ok = not err
        elif ch != "mail":
            icon = {"DOWN": "🔴", "UP": "🟢", "REPORT": "📋"}.get(batch[0]["kind"], "⚠️") if len(batch) == 1 else ("🔴" if nd else "🟢")
            if ch == "tg":
                ok = send_telegram(f"{icon} {subject[13:]}\n{body}", url or None)
                err = last_tg_error
            else:
                err = send_webhook(url, f"{icon} {subject[13:]}\n{body}", batch[0]["host"] if len(batch) == 1 else f"{len(batch)} hosts",
                                   batch[0]["kind"] if len(batch) == 1 else "DIGEST", batch[0]["ts"])
                ok = not err
        else:
            ok = send_mail(subject, body, url or None)
            err = last_mail_error
        with db() as c:
            for r in batch:
                if ok:
                    c.execute(f"UPDATE outbox SET {ch}_done=1 WHERE id=?", (r["id"],))
                else:
                    tries = r[ch + "_tries"] + 1
                    wait = max(BACKOFF[min(tries - 1, len(BACKOFF) - 1)], _tg_retry_after if ch == "tg" else 0)
                    c.execute(f"UPDATE outbox SET {ch}_tries=?, {ch}_next=? WHERE id=?", (tries, now + wait, r["id"]))
            if not ok and batch[0][ch + "_tries"] in (0, 4, 9):     # log the 1st, 5th and 10th failure, not every retry
                c.execute("INSERT INTO log VALUES(?,?)", (now, f"Alert delivery failing ({label[ch]}): {err}; retrying"))
        if ok and any(r[ch + "_tries"] for r in batch):
            logev(f"Alert delivery recovered ({label[ch]}): {len(batch)} queued alert(s) sent")


def rule_hit(r, h):
    return r["scope"] == "all" or (r["scope"] == "group" and h["grp"] == r["scope_val"]) or (r["scope"] == "host" and str(h["id"]) == r["scope_val"])


def rule_queue(c, r, kind, host, msg):
    now = time.time()
    if r["channel"] == "wh":
        return queue_webhooks(c, kind, host, msg)
    c.execute("INSERT INTO outbox(ts,kind,host,msg,mail,tg,push,tgt) VALUES(?,?,?,?,?,?,?,?)",
              (now, kind, host, msg, r["channel"] == "mail", r["channel"] == "tg", r["channel"] == "push", r["target"]))


def mins(sec):
    return f"{int(sec // 60)} min" if sec >= 60 else f"{int(sec)} s"


def rules_tick(now=None):
    """Delayed / repeated / targeted alerts. alert_sent (alarm, rule) is the memory, so a restart never re-sends or skips."""
    now = now or time.time()
    if setting("paused") == "1":      # monitoring stopped: open alarms are frozen, so "still down" would be a guess
        return
    with db() as c:
        rules = {r["id"]: r for r in c.execute("SELECT * FROM alert_rules WHERE enabled=1")}
        c.execute("DELETE FROM alert_sent WHERE alarm_id NOT IN (SELECT id FROM alarms) OR rule_id NOT IN (SELECT id FROM alert_rules)")
        if not rules:      # no stale "back UP" later if a rule is switched on again
            c.execute("DELETE FROM alert_sent WHERE alarm_id IN (SELECT id FROM alarms WHERE cleared IS NOT NULL)")
            return
        sent = {(r["alarm_id"], r["rule_id"]): r["last"] for r in c.execute("SELECT * FROM alert_sent")}
        for a in c.execute("SELECT a.id aid, a.started, a.cleared, h.* FROM alarms a JOIN hosts h ON h.id=a.host_id WHERE a.cleared IS NULL OR a.id IN (SELECT alarm_id FROM alert_sent)").fetchall():
            name = disp(a) + (f" ({host_ip(a)})" if host_ip(a) not in ("", disp(a)) else "")
            if a["cleared"] is not None:                     # back up: only to rules whose down alert went out for this alarm
                for r in rules.values():
                    if (a["aid"], r["id"]) in sent and r["notify_up"] and a["enabled"] and rule_hit(r, a):
                        rule_queue(c, r, "UP", disp(a), f"{name} is back UP after {mins(a['cleared'] - a['started'])}")
                c.execute("DELETE FROM alert_sent WHERE alarm_id=?", (a["aid"],))
                continue
            dur = now - a["started"]
            for r in rules.values():
                last = sent.get((a["aid"], r["id"]))
                if not rule_hit(r, a) or dur < r["delay"] * 60 or (last is not None and (not r["repeat"] or now - last < r["repeat"] * 60)):
                    continue
                rule_queue(c, r, "DOWN", disp(a), f"{name} is DOWN" if dur < 60 else f"{name} has been DOWN for {mins(dur)}")
                c.execute("INSERT OR REPLACE INTO alert_sent VALUES(?,?,?)", (a["aid"], r["id"], now))


def sender():
    n = 0
    while True:
        try:
            n += 1
            if n % 5 == 1:      # about every 15 s
                rules_tick()
            deliver_once()
        except Exception as e:
            print("sender error:", e)
        time.sleep(3)


def reporter():
    """Daily report: sent once a day at or after the set hour, also if the PC was off or asleep at that minute."""
    while True:
        try:
            tm = time.localtime()
            today = time.strftime("%Y-%m-%d", tm)
            if tm.tm_hour >= int(setting("report_hour") or 8) and setting("report_day") != today and (setting("smtp_host") or setting("tg_token") or webhook_urls()):
                with db() as c:
                    c.execute("INSERT OR REPLACE INTO settings VALUES('report_day',?)", (today,))
                queue_message("REPORT", report_text())
        except Exception as e:
            print("report error:", e)
        time.sleep(60)


# ---------- monitor ----------
POOL = ThreadPoolExecutor(128)
health = {"last_tick": time.monotonic(), "error": "", "own_net_down": False, "gateway": None, "stalled_sent": False}
START_GRACE = 20       # seconds after start or wake before an alarm may fire (network adapters come up late)
GAP = 30               # a pause in ticking longer than this means sleep, freeze or clock jump


def watchdog():
    """Runs apart from the monitor thread, so a monitor that died or hung is still reported."""
    while True:
        time.sleep(30)
        try:
            age = time.monotonic() - health["last_tick"]
            if age > 90 and not health["stalled_sent"]:
                health["stalled_sent"] = True
                logev(f"MONITOR STALLED: no ping round for {age:.0f} s. {health['error']}")
                queue_message("MONITOR", f"Blitzkrieg on {socket.gethostname()} stopped monitoring {age:.0f} s ago. {health['error']}".strip())
            elif age < 30 and health["stalled_sent"]:
                health["stalled_sent"] = False
                logev("Monitoring recovered")
                queue_message("MONITOR", f"Blitzkrieg on {socket.gethostname()} is monitoring again.")
        except Exception as e:
            print("watchdog error:", e)


def monitor():
    if WIN:
        try:   # keep the PC awake while Blitzkrieg runs (ES_CONTINUOUS | ES_SYSTEM_REQUIRED); per thread, so set it here
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
        except Exception:
            pass
    for t in (updater, sender, reporter, watchdog, namer):
        threading.Thread(target=t, daemon=True).start()
    state, inflight = {}, {}
    G = {"last": time.monotonic(), "grace": time.monotonic() + START_GRACE}
    while True:   # startup must not die either (DB locked, disk busy)
        try:
            with db() as c:
                for r in c.execute("SELECT host_id FROM alarms WHERE cleared IS NULL"):
                    state[r["host_id"]] = dict(fails=0, oks=0, down=True, next=0)
            logev("Monitoring started")
            break
        except Exception as e:
            health["error"] = f"{time.strftime('%H:%M:%S')} {type(e).__name__}: {e}"
            time.sleep(5)
    last_err = ""
    while True:
        try:
            tick(state, inflight, G)
            health["last_tick"] = time.monotonic()
            if health["error"] and time.monotonic() - G.get("err_at", 0) > 60:
                health["error"] = ""
        except Exception as e:
            health["error"] = f"{time.strftime('%H:%M:%S')} {type(e).__name__}: {e}"
            G["err_at"] = time.monotonic()
            if str(e) != last_err:                     # make it visible once in Activity, not every 0.2 s
                last_err = str(e)
                try:
                    logev(f"Monitor error: {type(e).__name__}: {e}")
                except Exception:
                    pass
        time.sleep(0.2)


def own_network_ok(G):
    """False only when this PC's gateway, which answered before, stops answering: then the problem is here, not at the clients."""
    gw_setting = setting("canary").strip()
    if time.monotonic() - G.get("gw_at", -99) < 10:
        return G.get("gw_ok", True)
    G["gw_at"] = time.monotonic()
    gw = gw_setting or gateway()
    health["gateway"] = gw
    if not gw:
        G["gw_ok"] = True
        return True
    ok = ping(gw, 1000) is not None or ping(gw, 1000) is not None
    if ok:
        G["gw_seen"] = True
    G["gw_ok"] = ok or not G.get("gw_seen")   # an address that never answered (or a typo) is never used to hold alarms
    return G["gw_ok"]


def tick(state, inflight, G):
    mono, now = time.monotonic(), time.time()
    if mono - G["last"] > GAP:                         # woke from sleep / frozen / clock jump: hold alarms briefly
        G["grace"] = mono + START_GRACE
        logev(f"Monitoring resumed after a {mono - G['last']:.0f} s gap (sleep or freeze): alarms held {START_GRACE} s")
        for s in state.values():
            s["fails"] = s["oks"] = 0
    G["last"] = mono
    with db() as c:
        allh = {r["id"]: r for r in c.execute("SELECT * FROM hosts")}
    paused = setting("paused") == "1"
    for hid in [k for k in state if k not in allh]:      # deleted hosts
        state.pop(hid, None)
    if paused:
        for s in state.values():                          # fresh counters after resume, no stale alarm
            s["fails"] = s["oks"] = 0
            s["next"] = 0
    disabled = [hid for hid, h in allh.items() if not h["enabled"] and state.get(hid, {}).get("down")]
    if disabled:
        with db() as c:
            for hid in disabled:
                c.execute("UPDATE alarms SET cleared=? WHERE host_id=? AND cleared IS NULL", (now, hid))
                c.execute("INSERT INTO log VALUES(?,?)", (now, f"Alarm closed: {disp(allh[hid])} (host disabled)"))
                history_add(c, now, "CLOSED", allh[hid], "alarm closed because the host was disabled")
                state.pop(hid, None)
    if not paused:
        for hid, h in allh.items():
            if not h["enabled"] or hid in inflight:
                continue
            s = state.setdefault(hid, dict(fails=0, oks=0, down=False, next=0))
            if mono >= s["next"]:
                s["next"] = mono + max(1, h["interval"])
                inflight[hid] = (POOL.submit(check_host, h), h, now)
    done = [hid for hid, (f, _, _) in inflight.items() if f.done()]
    if not done:
        return
    results = []
    for hid in done:
        f, h, ts = inflight.pop(hid)
        try:
            rtt = f.result()
        except Exception:
            rtt = None
        results.append((h, rtt, ts))
    hold = mono < G["grace"]
    # gateway check (up to 2 s of pings) before the write transaction, so other writers never wait on it
    net_ok = own_network_ok(G) if health["own_net_down"] or any(rtt is None for _, rtt, _ in results) else True
    with db() as c:
        for h, rtt, ts in results:
            hid = h["id"]
            if hid not in allh or not allh[hid]["enabled"] or paused:
                continue
            h = allh[hid]                                 # current thresholds, in case the host was edited meanwhile
            c.execute("INSERT INTO pings VALUES(?,?,?,?)", (hid, ts, rtt is not None, rtt))
            s = state.setdefault(hid, dict(fails=0, oks=0, down=False, next=0))
            name = disp(h)
            ipl = host_ip(h) or h["address"]
            if rtt is None:
                s["fails"], s["oks"] = s["fails"] + 1, 0
                if not s["down"] and s["fails"] >= h["fails"] and not hold:
                    if not net_ok:
                        if not health["own_net_down"]:
                            health["own_net_down"] = True
                            c.execute("INSERT INTO log VALUES(?,?)", (ts, f"This PC lost its own network (gateway {health['gateway']} not answering): alarms held until it is back"))
                        continue
                    s["down"] = True
                    c.execute("INSERT INTO alarms(host_id,started) VALUES(?,?)", (hid, ts))
                    c.execute("INSERT INTO log VALUES(?,?)", (ts, f"Alarm ON: {name} ({s['fails']} pings lost)"))
                    history_add(c, ts, "DOWN", h, f"{s['fails']} pings lost in a row")
                    notify(c, h, f"{name} ({ipl}) is DOWN: {s['fails']} pings lost in a row", "DOWN")
            else:
                s["fails"], s["oks"] = 0, s["oks"] + 1
                if health["own_net_down"] and net_ok:
                    health["own_net_down"] = False
                    c.execute("INSERT INTO log VALUES(?,?)", (ts, "This PC's network is back: monitoring alarms normally"))
                if s["down"] and s["oks"] >= h["fails_clear"]:
                    s["down"] = False
                    st = c.execute("SELECT MIN(started) FROM alarms WHERE host_id=? AND cleared IS NULL", (hid,)).fetchone()[0]
                    out = (ts - st) if st else None
                    c.execute("UPDATE alarms SET cleared=? WHERE host_id=? AND cleared IS NULL", (ts, hid))
                    c.execute("INSERT INTO log VALUES(?,?)", (ts, f"Alarm OFF: {name} ({rtt:.0f} ms)"))
                    back = f"back after {fdur(out)}" if out is not None else "back"
                    history_add(c, ts, "UP", h, f"{back}, replying in {rtt:.0f} ms", out)
                    if h["alert_up"]:
                        notify(c, h, f"{name} ({ipl}) is back UP: {back}, replying in {rtt:.0f} ms", "UP")
    if mono - G.get("clean", -999) > 60:
        G["clean"] = mono
        with db() as c:
            c.execute("DELETE FROM pings WHERE ts<?", (now - 86400 * max(1, int(setting("keep_days") or 30)),))
            c.execute("DELETE FROM sessions WHERE created<?", (now - SESSION_DAYS * 86400,))


def uptime_stats(c, since, until, grp="", now=None):
    """Per host: uptime % over [since, until] from the alarm log (down = started..cleared, or to now when still open),
    clipped to the period and to the host's first recorded ping. uptime is None when the host has no data in the period.
    shortcut: assumes one alarm per host at a time (the monitor guarantees it), overlapping rows would be double counted."""
    now = now or time.time()
    until = min(until, now)
    out = []
    for h in c.execute("""SELECT *,(SELECT MIN(ts) FROM pings WHERE host_id=hosts.id) first FROM hosts WHERE ?='' OR grp=? ORDER BY id""", (grp, grp)).fetchall():
        start = max(since, h["first"]) if h["first"] is not None else None
        down, outages = 0.0, 0
        if start is not None and until > start:
            for a, b in c.execute("SELECT started,COALESCE(cleared,?) FROM alarms WHERE host_id=? AND started<? AND COALESCE(cleared,?)>?",
                                  (now, h["id"], until, now, start)):
                down += min(b, until) - max(a, start)
                outages += 1
        span_s = until - start if start is not None else 0
        out.append(dict(id=h["id"], name=disp(h), address=h["address"], ip=host_ip(h), grp=h["grp"], outages=outages,
                        down=round(down, 1), covered=round(span_s, 1),
                        uptime=round(100.0 * (span_s - down) / span_s, 3) if span_s > 0 else None))
    return out


_status_cache = (0, "", "")


def _status_cache_reset():
    global _status_cache
    _status_cache = (0, "", "")


def status_page_html(c, now=None):
    """Public status page: host NAMES only (never addresses), 30 daily uptime cells per host. Cached 30 s: it needs no login.
    shortcut: status_groups is comma separated, so a group name containing a comma cannot be picked."""
    global _status_cache
    now = now or time.time()
    key = setting("status_groups")
    if _status_cache[0] > now - 30 and _status_cache[1] == key:
        return _status_cache[2]
    want = {g.strip() for g in key.split(",") if g.strip()}
    days = [{r["id"]: r["uptime"] for r in uptime_stats(c, now - (30 - i) * 86400, now - (29 - i) * 86400, "", now)} for i in range(30)]
    down = {r[0] for r in c.execute("SELECT host_id FROM alarms WHERE cleared IS NULL")}
    groups = {}
    for h in c.execute("SELECT id,name,grp FROM hosts WHERE enabled=1 ORDER BY grp,name,id"):
        if want and h["grp"] not in want:
            continue
        cells = [d.get(h["id"]) for d in days]
        known = [u for u in cells if u is not None]
        groups.setdefault(h["grp"], []).append((h["name"] or "Unnamed host", h["id"] in down, cells, sum(known) / len(known) if known else None))
    esc = htmllib.escape
    cls = lambda u: "n" if u is None else "g" if u >= 99.9 else "a" if u >= 95 else "r"
    body = ""
    for g, hs in groups.items():
        body += f"<h2>{esc(g)}</h2>"
        for n, d, cells, avg in hs:
            bar = "".join(f'<i class="{cls(u)}" title="{"no data" if u is None else format(u, ".2f") + "%"}"></i>' for u in cells)
            body += (f'<div class="h"><span class="s {"r" if d else "g"}">{"Down" if d else "Up"}</span><b>{esc(n)}</b>'
                     f'<span class="u">{"n/a" if avg is None else format(avg, ".2f") + "% / 30 days"}</span><div class="bar">{bar}</div></div>')
    anydown = any(x[1] for hs in groups.values() for x in hs)
    head = "No hosts shown" if not groups else "Some hosts are down" if anydown else "All hosts are up"
    out = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><title>Status</title><style>
:root{{color-scheme:light dark;--bg:#fff;--fg:#1d2733;--mu:#667;--ln:#d6dbe1;--g:#2a9d4a;--a:#e0a100;--r:#d33;--n:#c4c9d0}}
@media(prefers-color-scheme:dark){{:root{{--bg:#14181d;--fg:#dde3ea;--mu:#9aa5b1;--ln:#2d343c;--n:#3a424b}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.4 system-ui,Segoe UI,sans-serif}}main{{max-width:760px;margin:0 auto;padding:16px}}
h1{{font-size:20px;margin:0 0 4px}}h1.r{{color:var(--r)}}h1.g{{color:var(--g)}}h2{{font-size:15px;margin:22px 0 6px;border-bottom:1px solid var(--ln);padding-bottom:3px}}
.h{{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center;padding:6px 0}}.h b{{flex:1;min-width:120px;overflow-wrap:anywhere}}.u,.m{{color:var(--mu);font-size:12px}}
.s{{font-size:12px;font-weight:600;color:#fff;border-radius:3px;padding:1px 7px;min-width:34px;text-align:center}}.s.g{{background:var(--g)}}.s.r{{background:var(--r)}}
.bar{{display:flex;gap:2px;width:100%}}.bar i{{flex:1;height:18px;border-radius:2px;background:var(--n)}}i.g{{background:var(--g)}}i.a{{background:var(--a)}}i.r{{background:var(--r)}}
</style></head><body><main><h1 class="{"r" if anydown else "g"}">{head}</h1><div class="m">Last 30 days, one cell per day. Updated {time.strftime("%Y-%m-%d %H:%M", time.localtime(now))}; refreshes every minute.</div>{body}</main></body></html>"""
    _status_cache = (now, key, out)
    return out


def report_text(hours=24):
    since = time.time() - hours * 3600
    with db() as c:
        # one time-ordered pass over pings_ts; joining per host read each host's rows scattered over the file (8 s at 200 hosts)
        rows = c.execute("""SELECT h.id,h.name,h.found_name,h.address,p.n,p.ok,p.avg,
            (SELECT COUNT(*) FROM alarms a WHERE a.host_id=h.id AND a.started>?) alarms
            FROM hosts h LEFT JOIN (SELECT host_id,COUNT(*) n,SUM(ok) ok,AVG(rtt) avg FROM pings WHERE ts>? GROUP BY +host_id) p
            ON p.host_id=h.id ORDER BY h.id""", (since, since)).fetchall()
        ut = {u["id"]: u["uptime"] for u in uptime_stats(c, since, time.time())}
    lines = [f"Blitzkrieg report, last {hours:g}h", ""]
    for r in rows:
        up = 100.0 * (r["ok"] or 0) / r["n"] if r["n"] else 0
        u = ut.get(r["id"])
        lines.append(f"{(r['name'] or r['found_name'] or r['address']):30} {r['address']:16} uptime {'  n/a ' if u is None else format(u, '6.2f')}%  replies {up:6.2f}%  "
                     f"avg {(r['avg'] or 0):7.1f} ms  alarms {r['alarms']}")
    return "\n".join(lines)


def scan(rng, timeout=500):
    """'192.168.1.1-254' or '10.0.0.0/24' -> alive [{address, rtt}]"""
    m = re.match(r"^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$", rng.strip())
    if m:
        addrs = [f"{m[1]}.{i}" for i in range(int(m[2]), min(int(m[3]), 255) + 1)]
    else:
        import ipaddress
        import itertools
        addrs = [str(a) for a in itertools.islice(ipaddress.ip_network(rng.strip(), strict=False).hosts(), 1024)]  # shortcut: max 1024 per scan
    with ThreadPoolExecutor(64) as ex:
        res = list(ex.map(lambda a: (a, ping(a, timeout, 32)), addrs))
    return [dict(address=a, rtt=r) for a, r in res if r is not None]


def csvq(v):
    """One CSV field, quoted only when it needs it."""
    v = "" if v is None else str(v)
    return '"' + v.replace('"', '""') + '"' if any(ch in v for ch in ',"\n') else v


def span(q):
    """(since, until) from ?day=YYYY-MM-DD or ?hours=N"""
    if q.get("day"):
        try:
            t0 = time.mktime(time.strptime(q["day"], "%Y-%m-%d"))
        except OverflowError:                 # Windows mktime rejects years like 0001
            raise ValueError(q["day"])
        return t0, t0 + 86400
    return time.time() - float(q.get("hours", 1)) * 3600, time.time() + 1



LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blitzkrieg: sign in</title>
<link rel="icon" href="/favicon.ico?v=2"><style>
:root{--bg:#f4f6f9;--card:#fff;--line:#d6dce5;--inb:#b9c3d0;--fg:#17202b;--mute:#6b7786;--acc:#1a8cff;--bad:#dc2f2f;--good:#15a34a}
:root[data-theme=dark]{--bg:#0e1420;--card:#121a27;--line:#243247;--inb:#2d3b52;--fg:#dde5f0;--mute:#8595aa;--acc:#36a3ff;--bad:#ff5c5c;--good:#2ee38a}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;background:var(--bg);font:13px "Segoe UI",system-ui,sans-serif;color:var(--fg)}
.credit{margin-top:14px;font-size:12px;color:var(--mute)}.credit a{color:var(--acc)}
.c{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:26px 30px 22px;width:330px;max-width:calc(100vw - 32px);box-sizing:border-box;box-shadow:0 12px 40px #0002}.top{text-align:center}.top img{width:64px;height:64px}.top h1{font-size:12px;letter-spacing:.16em;margin:6px 0 16px}
.tabs{display:flex;border-bottom:1px solid var(--line);margin-bottom:14px}.tabs button{flex:1;background:none;border:0;border-bottom:2px solid transparent;padding:7px;font:inherit;color:var(--mute);cursor:pointer}.tabs button.on{color:var(--fg);border-bottom-color:var(--acc)}
label{display:block;font-size:12px;color:var(--mute);margin:0 0 3px}input{width:100%;box-sizing:border-box;font:inherit;padding:8px 10px;background:var(--card);color:var(--fg);border:1px solid var(--inb);border-radius:3px;margin-bottom:10px}input:focus{outline:2px solid var(--acc);outline-offset:-1px}
.row{display:flex;justify-content:space-between;align-items:center;margin:-4px 0 12px;font-size:12px;color:var(--mute)}.row input{width:auto;margin:0 4px 0 0;vertical-align:-2px}
.go{width:100%;font:inherit;font-weight:600;padding:9px;background:var(--acc);color:#fff;border:0;border-radius:3px;cursor:pointer}.go:disabled{opacity:.6}
.tabs button{min-height:36px}@media(max-width:400px){.c{padding:20px 16px}}.msg{min-height:18px;margin-top:10px;font-size:12px}.bad{color:var(--bad)}.good{color:var(--good)}.hint{color:var(--mute);font-size:12px;margin-top:12px;text-align:center}.caps{color:var(--bad);display:none}</style>
<script>try{if(localStorage.getItem('theme')==='dark')document.documentElement.dataset.theme='dark'}catch(e){}</script></head>
<body><div class="c"><div class="top"><img src="/logo.png?v=2" alt=""><h1>BLITZKRIEG</h1></div>
<div class="tabs"><button id="t1" class="on" onclick="mode(1)">Sign in</button><button id="t2" onclick="mode(2)">Request access</button></div>
<form id="f" onsubmit="return go(event)">
<label for="u">User name</label><input id="u" autocomplete="username" autofocus required>
<label for="p">Password</label><input id="p" type="password" autocomplete="current-password" required>
<div id="cw" style="display:none"><label for="p2">Repeat password</label><input id="p2" type="password" autocomplete="new-password"></div>
<div class="row"><label style="margin:0;color:inherit"><input type="checkbox" onclick="document.querySelectorAll('input[type=password],input.pw').forEach(i=>{i.type=this.checked?'text':'password';i.classList.add('pw')})">Show password</label><span class="caps" id="caps">Caps Lock is on</span></div>
<button class="go" id="b">Sign in</button><div class="msg" id="m"></div></form>
<div class="hint" id="h">Forgot your password? Ask an admin to reset it.</div></div>
<div class="credit">Created by Sameer Alhindi &amp; Mohammad Wahaj · <a href="/terms">Terms and Conditions</a></div>
<script>let M=1;const $=i=>document.getElementById(i);
function mode(n){M=n;$('t1').classList.toggle('on',n===1);$('t2').classList.toggle('on',n===2);$('cw').style.display=n===2?'':'none';$('b').textContent=n===1?'Sign in':'Send request';
 $('p').autocomplete=n===1?'current-password':'new-password';$('h').textContent=n===1?'Forgot your password? Ask an admin to reset it.':'An admin approves new accounts in Users. You can sign in once approved.';$('m').textContent='';$('u').focus()}
document.addEventListener('keyup',e=>{if(e.getModifierState)$('caps').style.display=e.getModifierState('CapsLock')?'inline':'none'});
async function go(ev){ev.preventDefault();const u=$('u').value.trim(),p=$('p').value,m=$('m');m.className='msg';
 if(M===2&&p!==$('p2').value){m.className='msg bad';m.textContent='The two passwords do not match.';return}
 $('b').disabled=true;try{const r=await fetch(M===1?'/api/login':'/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user:u,password:p})});const j=await r.json().catch(()=>({}));
 if(r.ok&&M===1){location.reload();return}if(r.ok){m.className='msg good';m.textContent='Request sent. You can sign in after an admin approves it.';$('p').value=$('p2').value='';return}
 m.className='msg bad';m.textContent=j.error||'Something went wrong.'}catch(e){m.className='msg bad';m.textContent='Cannot reach Blitzkrieg.'}finally{$('b').disabled=false}}</script></body></html>"""

TERMS_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blitzkrieg: terms and conditions</title>
<link rel="icon" href="/favicon.ico?v=2"><style>
:root{--bg:#f4f6f9;--card:#fff;--line:#d6dce5;--fg:#17202b;--mute:#6b7786;--acc:#1a8cff}
:root[data-theme=dark]{--bg:#0e1420;--card:#121a27;--line:#243247;--fg:#dde5f0;--mute:#8595aa;--acc:#36a3ff}
body{margin:0;background:var(--bg);font:13px/1.55 "Segoe UI",system-ui,sans-serif;color:var(--fg)}
.c{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:22px 30px;max-width:640px;margin:32px auto;box-shadow:0 12px 40px #0002}
.top{display:flex;align-items:center;gap:12px}.top img{width:40px;height:40px}h1{font-size:15px;letter-spacing:.06em;margin:0}h2{font-size:13px;margin:16px 0 2px}p{margin:0 0 6px}
.mute{color:var(--mute);font-size:12px}a{color:var(--acc)}@media(max-width:700px){.c{margin:16px}}</style>
<script>try{if(localStorage.getItem('theme')==='dark')document.documentElement.dataset.theme='dark'}catch(e){}</script></head>
<body><div class="c"><div class="top"><img src="/logo.png?v=2" alt=""><div><h1>BLITZKRIEG TERMS AND CONDITIONS</h1><div class="mute">Version VERSION</div></div></div>
<h2>1. Provided as is</h2><p>Blitzkrieg is provided "as is", without warranty of any kind.</p>
<h2>2. Authorized use only</h2><p>Use Blitzkrieg only to monitor networks and devices you are authorized to monitor.</p>
<h2>3. Your responsibility</h2><p>You are responsible for the accounts and passwords you create, who you give access to, and your alert settings (which hosts alert, thresholds, e-mail and Telegram recipients).</p>
<h2>4. Your data stays on this PC</h2><p>Hosts, ping history, logs and user accounts are stored on the PC running Blitzkrieg. They are not sent anywhere, except the alerts and reports you configure to be sent by e-mail or Telegram.</p>
<h2>5. No liability</h2><p>The author is not liable for missed or late alerts, downtime, or any damages from using Blitzkrieg.</p>
<h2>6. Changes</h2><p>These terms may be updated with new versions of Blitzkrieg.</p>
<p class="mute" style="margin-top:18px">Copyright (c) 2026 Sameer Alhindi. Released under the MIT License.<br>Created by Sameer Alhindi &amp; Mohammad Wahaj · <a href="/">Back to Blitzkrieg</a></p></div></body></html>""".replace("VERSION", VERSION, 1)


# ---------- HTTP ----------
login_fails = {}     # ip -> (failures, last failure time)
signups = {}         # ip -> [request times]
LOCK_AFTER, LOCK_SECS = 5, 900
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class H(BaseHTTPRequestHandler):
    timeout = 30                 # a client that stalls cannot hold a thread forever
    server_version = "Blitzkrieg"
    sys_version = ""

    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()

    def loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def host_ok(self):
        """Refuse requests addressed to a foreign name: that is how DNS rebinding lets a web page pose as this app."""
        return host_allowed(self.headers.get("Host"))

    def send(self, obj, code=200, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if ctype.startswith(("text/html", "application/json")):
            self.send_header("Cache-Control", "no-store")    # the app window must never show a stale page
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        c = self.headers.get("Cookie", "")
        return dict(x.strip().split("=", 1) for x in c.split(";") if "=" in x).get(cookie_name(), "")

    def who(self):
        """(user, role): the signed-in account, or ('anyone','admin') when no accounts exist yet."""
        if getattr(self, "_who", None) is None:
            r = None
            if not auth_required():
                # before the first account exists, only someone sitting at this PC may change things
                r = ("anyone", "admin") if self.loopback() else ("anyone", "viewer")
            elif self.token():
                with db() as c:
                    r = c.execute("""SELECT u.name,u.role FROM sessions s JOIN users u ON u.name=s.user
                        WHERE s.token=? AND s.created>? AND u.role IN ('admin','viewer')""",
                                  (self.token(), time.time() - SESSION_DAYS * 86400)).fetchone()
            self._who = tuple(r) if r else (None, None)
        return self._who

    def session_ok(self):
        return self.who()[0] is not None

    def authed(self):
        if self.session_ok():
            return True
        self.send({"error": "login required"}, 401)
        return False

    def admin(self):
        if self.who()[1] == "admin":
            return True
        self.send({"error": "viewer account: no permission to change anything"}, 403)
        return False

    def do_GET(self):
        self._who = None
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/version":
            return self.send({"version": VERSION})
        if not self.host_ok() and u.path != "/api/update/download":
            return self.send({"error": "wrong host name"}, 421)
        if u.path == "/api/cert":                 # public: coworkers install it once so the browser stops warning
            try:
                with open(CA_CERT if os.path.exists(CA_CERT) else CERT, "rb") as f:   # coworkers trust the CA, not one certificate
                    data = f.read()
            except OSError:
                return self.send({"error": "HTTPS is off on this PC"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Disposition", f'attachment; filename="Blitzkrieg-{socket.gethostname()}.crt"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if u.path == "/api/update/download":     # public: other copies pull the app from here
            if not FROZEN:
                return self.send({"error": "this copy runs from source, nothing to download"}, 404)
            with open(sys.executable, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Blitzkrieg-Version", VERSION)
            if setting("update_key"):
                self.send_header("X-Blitzkrieg-Sig", update_sig(data, setting("update_key")))
            self.end_headers()
            return self.wfile.write(data)
        if u.path == "/cping-setup.bat":          # public, no secrets: run once on a PC so Continuous ping opens a terminal there
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="Blitzkrieg-continuous-ping-setup.bat"')
            self.send_header("Content-Length", str(len(CPING_SETUP)))
            self.end_headers()
            return self.wfile.write(CPING_SETUP.encode())
        if u.path == "/terms":                    # public: linked from the sign-in page
            return self.send(TERMS_HTML.encode(), ctype="text/html; charset=utf-8")
        if u.path == "/status":                   # public, read-only, off unless an admin turns it on
            if setting("status_page") != "1":
                return self.send(b"Not found", 404, "text/plain; charset=utf-8")
            with db() as c:
                return self.send(status_page_html(c).encode(), ctype="text/html; charset=utf-8")
        if u.path == "/dashboard":
            if not self.session_ok():
                return self.send(LOGIN_HTML.encode(), ctype="text/html; charset=utf-8")
            with open(os.path.join(ASSETS, "dashboard.html"), "rb") as f:
                return self.send(f.read(), ctype="text/html; charset=utf-8")
        if u.path == "/":
            if not self.session_ok():
                return self.send(LOGIN_HTML.encode(), ctype="text/html; charset=utf-8")
            with open(os.path.join(ASSETS, "index.html"), "rb") as f:
                return self.send(f.read(), ctype="text/html; charset=utf-8")
        if u.path in ("/logo.png", "/logo-64.png", "/logo-full.png", "/favicon.ico"):
            with open(os.path.join(ASSETS, u.path[1:]), "rb") as f:
                return self.send(f.read(), ctype="image/x-icon" if u.path.endswith(".ico") else "image/png")
        if u.path.startswith("/api/") and not self.authed():
            return
        if u.path.startswith("/api/") and self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self.send({"error": "cross-site request refused"}, 403)
        with db() as c:
            if u.path == "/api/hosts.csv":
                cols = ["name", "address", "grp", "interval", "timeout", "size", "ttl", "fails", "fails_clear",
                        "alert_tray", "alert_sound", "alert_email", "alert_telegram", "alert_up", "enabled", "check", "port", "url", "insecure"]
                admin = self.who()[1] == "admin"
                buf = io.StringIO()
                w = csv.writer(buf, lineterminator="\n")
                w.writerow(["group" if k == "grp" else k for k in cols])
                w.writerows([["" if h[k] is None else (h[k] if admin or k != "url" else show_url(h[k])) for k in cols] for h in c.execute("SELECT * FROM hosts ORDER BY grp,name,address")])
                body = buf.getvalue().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv")
                self.send_header("Content-Disposition", 'attachment; filename="blitzkrieg_hosts.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if u.path in ("/api/hosts", "/api/state"):
                hosts = [dict(h) for h in c.execute("SELECT * FROM hosts ORDER BY grp,name,address")]
                if self.who()[1] != "admin":
                    for h in hosts:
                        h["url"] = show_url(h["url"])
                hour = time.time() - 3600
                stats = {r["host_id"]: dict(r) for r in c.execute(
                    "SELECT host_id,COUNT(*) n,SUM(ok) ok,AVG(rtt) avg,MIN(rtt) mn,MAX(rtt) mx FROM pings WHERE ts>? GROUP BY +host_id", (hour,))}
                last, strip = {}, {}
                for h in hosts:   # newest 40 per host off pings_idx; reading the whole hour in Python took 1 s at 200 hosts
                    rs = c.execute("SELECT host_id,ok,rtt,ts FROM pings WHERE host_id=? AND ts>? ORDER BY ts DESC LIMIT 40", (h["id"], hour)).fetchall()
                    if rs:
                        last[h["id"]] = dict(rs[0])
                        strip[h["id"]] = "".join("1" if r["ok"] else "0" for r in reversed(rs))
                alarms = {r["host_id"]: r["started"] for r in c.execute("SELECT host_id,started FROM alarms WHERE cleared IS NULL")}
                upsince = {r[0]: r[1] for r in c.execute("SELECT host_id,MAX(cleared) FROM alarms WHERE cleared IS NOT NULL GROUP BY host_id")}
                first = {r[0]: r[1] for r in c.execute("SELECT id,(SELECT MIN(ts) FROM pings WHERE host_id=hosts.id) FROM hosts")}
                for h in hosts:
                    h.update(last=last.get(h["id"]), stats=stats.get(h["id"], dict(n=0, ok=0, avg=None, mn=None, mx=None)),
                             down_since=alarms.get(h["id"]), strip=strip.get(h["id"], ""),
                             since=alarms.get(h["id"]) or upsince.get(h["id"]) or first.get(h["id"]))
                if u.path == "/api/hosts":
                    return self.send(hosts)
                with lock:
                    ev = [e for e in events if e["ts"] > float(q.get("since", 0))]
                user, role = self.who()
                pending = c.execute("SELECT COUNT(*) FROM users WHERE role='pending'").fetchone()[0] if role == "admin" else 0
                return self.send(dict(hosts=hosts, events=ev, now=time.time(), mail_error=last_mail_error, tg_error=last_tg_error,
                                      paused=setting("paused") == "1", auth=auth_required(), user=user, role=role, version=VERSION,
                                      pending=pending, tick_age=time.monotonic() - health["last_tick"], monitor_error=health["error"],
                                      own_net_down=health["own_net_down"],
                                      outbox=c.execute("SELECT COUNT(*) FROM outbox WHERE (mail=1 AND mail_done=0) OR (tg=1 AND tg_done=0) OR (wh=1 AND wh_done=0) OR (push=1 AND push_done=0)").fetchone()[0]))
            if u.path in ("/api/history", "/api/history.csv"):
                since, until = span(q)
                kind = q.get("kind", "alarms")
                like = f"%{q.get('q', '').strip()}%"
                limit = min(max(int(q.get("limit", 500) or 500), 1), 5000 if u.path.endswith(".csv") else 2000)
                rows = []
                if kind in ("alarms", "all", "down", "up"):
                    kinds = {"alarms": ("DOWN", "UP", "CLOSED"), "all": ("DOWN", "UP", "CLOSED"), "down": ("DOWN",), "up": ("UP",)}[kind]
                    sql = f"""SELECT id,ts,kind,name,given,found_src,address,ip,grp,detail,duration FROM history
                        WHERE ts>? AND ts<=? AND kind IN ({','.join('?' * len(kinds))}) AND (name LIKE ? OR ip LIKE ? OR address LIKE ?)"""
                    args = [since, until, *kinds, like, like, like]
                    if q.get("grp"):
                        sql += " AND grp=?"
                        args.append(q["grp"])
                    rows += [dict(r, k=f"h{r['id']}") for r in c.execute(sql + " ORDER BY ts DESC LIMIT ?", args + [limit])]
                if kind in ("all", "activity") and not q.get("grp"):
                    rows += [dict(k=f"l{r[0]}", ts=r[1], kind="INFO", name="", address="", ip="", grp="", detail=r[2]) for r in c.execute(
                        """SELECT rowid,ts,msg FROM log WHERE ts>? AND ts<=? AND msg NOT LIKE 'Alarm ON:%' AND msg NOT LIKE 'Alarm OFF:%'
                           AND msg LIKE ? ORDER BY ts DESC LIMIT ?""", (since, until, like, limit))]
                rows.sort(key=lambda r: r["ts"], reverse=True)
                rows = rows[:limit]
                if u.path.endswith(".csv"):
                    buf = io.StringIO()
                    w = csv.writer(buf, lineterminator="\n")
                    w.writerow(["date_time", "event", "name", "name_source", "ip", "address", "group", "details", "down_for_seconds"])
                    for r in rows:
                        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), "ACTIVITY" if r["kind"] == "INFO" else r["kind"],
                                    r.get("name", ""), "" if r.get("given") else (r.get("found_src") or ""), r.get("ip", ""), r.get("address", ""),
                                    r.get("grp", ""), r.get("detail", ""), "" if r.get("duration") is None else int(r["duration"])])
                    data = buf.getvalue().encode("utf-8-sig")       # Excel opens UTF-8 names correctly with the BOM
                    self.send_response(200)
                    self.send_header("Content-Type", "text/csv; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="blitzkrieg-events-{time.strftime("%Y%m%d-%H%M")}.csv"')
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    return self.wfile.write(data)
                return self.send(rows)
            if u.path == "/api/dashboard":
                t0 = time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1))      # local midnight
                hs = c.execute("SELECT * FROM hosts").fetchall()
                down = [dict(name=disp(h), given=1 if h["name"] else 0, found_src=h["found_src"], address=h["address"], ip=host_ip(h),
                             grp=h["grp"], since=r["started"]) for r in c.execute("SELECT host_id, MIN(started) started FROM alarms WHERE cleared IS NULL GROUP BY host_id")
                        for h in hs if h["id"] == r["host_id"] and h["enabled"]]
                down.sort(key=lambda d: d["since"])
                longest = c.execute("SELECT MAX(duration) FROM history WHERE kind='UP' AND ts>?", (t0,)).fetchone()[0] or 0
                longest = max([longest] + [time.time() - d["since"] for d in down if d["since"] >= t0])
                enabled = [h for h in hs if h["enabled"]]
                return self.send(dict(now=time.time(), hosts=len(enabled), up=len(enabled) - len(down), down=down,
                                      down_today=c.execute("SELECT COUNT(*) FROM history WHERE kind='DOWN' AND ts>?", (t0,)).fetchone()[0],
                                      up_today=c.execute("SELECT COUNT(*) FROM history WHERE kind='UP' AND ts>?", (t0,)).fetchone()[0],
                                      longest_today=longest, groups=sorted({h["grp"] for h in hs}),
                                      stalled=time.monotonic() - health["last_tick"] > 30, own_net_down=health["own_net_down"],
                                      paused=setting("paused") == "1"))
            if u.path == "/api/disruptions":   # hosts ranked by lost pings in a period: ?hours=N or ?day=YYYY-MM-DD, &top=1..500, &grp=
                try:
                    top = min(max(int(q.get("top", 20)), 1), 500)
                    hours = float(q.get("hours", 24))
                    if not 0 < hours <= 24 * 400:
                        raise ValueError
                    since, until = span(dict(q, hours=hours))
                except ValueError:
                    return self.send({"error": "hours must be 0-9600, day YYYY-MM-DD, top a number"}, 400)
                now = time.time()
                # lost pings come off the small partial index pings_lost (failures only); sent is an index-only count for the top rows
                rows = [dict(r) for r in c.execute("""SELECT h.id,h.name,h.found_name,h.found_src,h.found_ip,h.address,h.grp,p.lost,p.last_drop
                    FROM (SELECT host_id,COUNT(*) lost,MAX(ts) last_drop FROM pings WHERE ok=0 AND ts>? AND ts<=? GROUP BY host_id) p
                    JOIN hosts h ON h.id=p.host_id WHERE ?='' OR h.grp=? ORDER BY p.lost DESC, p.last_drop DESC""",
                                                   (since, until, q.get("grp", ""), q.get("grp", "")))]
                total, rows = len(rows), rows[:top]
                for r in rows:
                    r["sent"] = c.execute("SELECT COUNT(*) FROM pings WHERE host_id=? AND ts>? AND ts<=?", (r["id"], since, until)).fetchone()[0]
                out = {r[0]: (r[1], r[2]) for r in c.execute(f"""SELECT host_id,COUNT(*),MAX(COALESCE(cleared,?)-started) FROM alarms
                    WHERE host_id IN ({','.join('?' * len(rows)) or 'NULL'}) AND started<=? AND COALESCE(cleared,?)>? GROUP BY host_id""",
                                                             [now, *[r["id"] for r in rows], until, now, since])}
                return self.send(dict(now=now, since=since, until=until, top=top, total=total, hosts=[
                    dict(id=r["id"], name=disp(r), given=1 if r["name"] else 0, found_src=r["found_src"], address=r["address"], ip=host_ip(r),
                         grp=r["grp"], sent=r["sent"], lost=r["lost"], last_drop=r["last_drop"],
                         outages=out.get(r["id"], (0, None))[0], longest=out.get(r["id"], (0, None))[1]) for r in rows]))
            if u.path == "/api/uptime":        # ?days=1|7|30, &grp=
                if q.get("days", "1") not in ("1", "7", "30"):
                    return self.send({"error": "days must be 1, 7 or 30"}, 400)
                now = time.time()
                hs = uptime_stats(c, now - int(q.get("days", "1")) * 86400, now, q.get("grp", ""), now)
                groups = {}
                for r in hs:
                    g = groups.setdefault(r["grp"], dict(grp=r["grp"], hosts=0, down=0.0, outages=0, _u=[]))
                    g["hosts"] += 1; g["down"] += r["down"]; g["outages"] += r["outages"]
                    if r["uptime"] is not None:
                        g["_u"].append(r["uptime"])
                return self.send(dict(now=now, days=int(q.get("days", "1")), hosts=hs, groups=[
                    dict({k: v for k, v in g.items() if k != "_u"}, down=round(g["down"], 1),
                         uptime=round(sum(g["_u"]) / len(g["_u"]), 3) if g["_u"] else None) for g in sorted(groups.values(), key=lambda g: g["grp"])]))
            if u.path == "/api/update/status":
                return self.send(dict(version=VERSION, frozen=FROZEN, host=socket.gethostname(), source=setting("update_source"),
                                      key_set=bool(setting("update_key")), tls=TLS, listen=setting("listen"),
                                      auto=setting("auto_update") == "1", last_check=update_state["last_check"], result=update_state["result"]))
            if u.path == "/api/users":
                if not self.admin():
                    return
                return self.send([dict(r) for r in c.execute("SELECT name,role,created FROM users ORDER BY name")])
            if u.path == "/api/rules":
                if not self.admin():
                    return
                return self.send([dict(r, host=(c.execute("SELECT COALESCE(NULLIF(name,''),address) FROM hosts WHERE id=?", (r["scope_val"],)).fetchone() or ("",))[0] if r["scope"] == "host" else "")
                                  for r in c.execute("SELECT * FROM alert_rules ORDER BY id")])
            if u.path == "/api/log":
                return self.send([list(r) for r in c.execute("SELECT ts,msg FROM log ORDER BY ts DESC LIMIT 500")])
            if u.path == "/api/heatmap":      # ?id=&days=7|30&tz=minutes west of UTC (JS getTimezoneOffset); cells [day, hour, sent, lost, avg rtt]
                if q.get("days", "7") not in ("7", "30"):
                    return self.send({"error": "days must be 7 or 30"}, 400)
                try:
                    hid, off = int(q.get("id", "")), int(q.get("tz", "0")) * 60
                except ValueError:
                    return self.send({"error": "bad id or tz"}, 400)
                if abs(off) > 14 * 3600:
                    return self.send({"error": "bad tz"}, 400)
                n, now = int(q.get("days", "7")), time.time()
                start = (int((now - off) // 86400) - (n - 1)) * 86400 + off      # first local midnight; one fixed offset, so a DST change shifts one day by an hour
                rows = c.execute("""SELECT CAST((ts-?)/3600 AS INT) h,COUNT(*),COUNT(*)-SUM(ok),AVG(rtt) FROM pings
                    WHERE host_id=? AND ts>=? AND ts<=? GROUP BY 1""", (off, hid, start, now)).fetchall()
                d0 = (start - off) // 86400
                return self.send(dict(days=n, start=start, cells=[[r[0] // 24 - d0, r[0] % 24, r[1], r[2], r[3]] for r in rows]))
            since, until = span(q)
            if u.path == "/api/pings":        # raw rows, newest first, for the log
                return self.send([list(r) for r in c.execute(
                    "SELECT ts,ok,rtt FROM pings WHERE host_id=? AND ts>? AND ts<=? ORDER BY ts DESC LIMIT ?",
                    (q["id"], since, until, min(max(int(q.get("limit", 1000)), 1), 5000)))])
            if u.path == "/api/series":       # graph: <=600 buckets of [t, sent, lost, avg, min, max]; bucket= override (3600 = hourly table)
                b = int(q.get("bucket", 0)) or max(1, int((until - since) / 600))
                rows = c.execute("""SELECT (CAST(ts/? AS INT))*? t,COUNT(*) n,COUNT(*)-SUM(ok) lost,AVG(rtt),MIN(rtt),MAX(rtt)
                    FROM pings WHERE host_id=? AND ts>? AND ts<=? GROUP BY 1 ORDER BY 1""", (b, b, q["id"], since, until)).fetchall()
                summary = dict(c.execute("""SELECT COUNT(*) n,SUM(ok) ok,AVG(rtt) avg,MIN(rtt) mn,MAX(rtt) mx,AVG(rtt*rtt) m2 FROM pings
                    WHERE host_id=? AND ts>? AND ts<=?""", (q["id"], since, until)).fetchone())
                jit = c.execute("""SELECT AVG(ABS(rtt-prev)) FROM (SELECT rtt,LAG(rtt) OVER (ORDER BY ts) prev
                    FROM pings WHERE host_id=? AND ts>? AND ts<=? AND ok=1)""", (q["id"], since, until)).fetchone()[0]
                # one pass: var = E[x^2] - E[x]^2 (the old self-join re-scanned the range per row: 76 s for a day of 5 s pings)
                m2 = summary.pop("m2")       # rtt is NULL on lost pings, so this is over replies only
                sd = max(0.0, (m2 or 0) - (summary["avg"] or 0) ** 2)
                return self.send(dict(bucket=b, points=[list(r) for r in rows], summary=summary,
                                      jitter=jit, stddev=sd ** 0.5))
            if u.path == "/api/alarms":
                since, until = span(q) if q.get("day") else (0, time.time() + 1)
                return self.send([dict(r) for r in c.execute("""SELECT a.*,h.name,h.address FROM alarms a JOIN hosts h ON h.id=a.host_id
                    WHERE a.started>? AND a.started<=? ORDER BY a.started DESC LIMIT 500""", (since, until))])
            if u.path == "/api/settings":
                s = {**DEFAULTS, **{r[0]: r[1] for r in c.execute("SELECT key,value FROM settings") if r[0] in DEFAULTS}}   # one query, not one connection per key
                s["smtp_pass"] = "***" if s["smtp_pass"] else ""
                s["tg_token"] = "***" if s["tg_token"] else ""
                s["update_key"] = "***" if s["update_key"] else ""
                if self.who()[1] != "admin":
                    s["webhooks"] = ""      # the URLs are secrets (anyone holding one can post to the channel)
                return self.send(s)
            if u.path == "/api/report":
                return self.send(report_text(float(q.get("hours", 24))).encode(), ctype="text/plain; charset=utf-8")
            if u.path == "/api/export":
                h = c.execute("SELECT name,address FROM hosts WHERE id=?", (q["id"],)).fetchone()
                lines = ["time,host,address,result,rtt_ms"]
                for r in c.execute("SELECT ts,ok,rtt FROM pings WHERE host_id=? AND ts>? AND ts<=? ORDER BY ts", (q["id"], since, until)):
                    lines.append(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r[0]))},{csvq(h['name'])},{h['address']},"
                                 f"{'reply' if r[1] else 'timeout'},{'' if r[2] is None else r[2]}")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv")
                self.send_header("Content-Disposition", f'attachment; filename="blitzkrieg_{h["address"]}.csv"')
                body = "\n".join(lines).encode()
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if u.path == "/api/scan":
                if not self.admin():
                    return
                known = {r[0] for r in c.execute("SELECT address FROM hosts")}
                found = scan(q["range"], min(max(int(q.get("timeout", 500)), 50), 5000))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Scan: {q['range']} ({len(found)} replied)"))
                return self.send([dict(f, known=f["address"] in known) for f in found])
        self.send({"error": "not found"}, 404)

    def do_POST(self):
        self._who = None
        if not self.host_ok():
            self.close_connection = True
            return self.send({"error": "wrong host name"}, 421)
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if urlparse(self.path).path == "/api/update/upload":   # raw exe body; octet-stream needs a CORS preflight, so no CSRF
            if not self.headers.get("Content-Type", "").startswith("application/octet-stream"):
                return self.send({"error": "send the exe as application/octet-stream"}, 415)
            if self.who()[1] != "admin":                       # decide before reading 30 MB from a stranger
                self.close_connection = True
                return self.send({"error": "admin only"}, 403 if self.who()[0] else 401)
            if not 1_000_000 < n < 300_000_000:
                self.close_connection = True
                return self.send({"error": "that file is not a Blitzkrieg.exe"}, 400)
            data = self.rfile.read(n)
            try:
                install_update(data, f"uploaded by {self.who()[0]}")
            except Exception as e:
                return self.send({"error": str(e)}, 400)
            return self.send({"ok": True})
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.send({"error": "json only"}, 415)
        u = urlparse(self.path)
        if not 0 <= n <= 5_000_000:
            self.close_connection = True
            return self.send({"error": "request too large"}, 413)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            assert isinstance(body, dict)
        except Exception:
            return self.send({"error": "bad request"}, 400)
        if u.path == "/api/quit":          # a newer copy started from this same folder is taking over
            if not (self.loopback() and secrets.compare_digest(str(body.get("key", "")), quit_key())):
                return self.send({"error": "refused"}, 403)
            logev(f"Stopped: replaced by version {body.get('version', '?')}")
            self.send({"ok": True})
            threading.Timer(0.3, lambda: os._exit(0)).start()
            return
        if u.path == "/api/login":
            ip = self.client_address[0]
            nfail, tfail = login_fails.get(ip, (0, 0))
            if nfail >= LOCK_AFTER and time.time() - tfail < LOCK_SECS:
                wait = int((LOCK_SECS - (time.time() - tfail)) // 60) + 1
                return self.send({"error": f"Too many wrong passwords from this computer. Try again in {wait} min, or ask an admin."}, 429)
            name = str(body.get("user", "")).strip()[:64]
            with db() as c:
                row = c.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
            good = secrets.compare_digest(pw_hash(str(body.get("password", "")), row["salt"] if row else "0" * 16), row["hash"] if row else "x")
            if row and good:
                login_fails.pop(ip, None)
                if row["role"] == "pending":
                    return self.send({"error": "Your request is waiting for an admin to approve it."}, 403)
                tok = secrets.token_hex(16)
                with db() as c:
                    c.execute("INSERT INTO sessions VALUES(?,?,?)", (tok, name, time.time()))
                logev(f"Login: {name} ({row['role']}) from {self.client_address[0]}")
                payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Set-Cookie", f"{cookie_name()}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}{'; Secure' if TLS else ''}")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                return self.wfile.write(payload)
            nfail = (nfail if time.time() - tfail < LOCK_SECS else 0) + 1
            login_fails[ip] = (nfail, time.time())
            if nfail <= LOCK_AFTER:
                logev(f"Failed login: {name or '?'} from {ip}" + (f" (locked for {LOCK_SECS // 60} min)" if nfail == LOCK_AFTER else ""))
            return self.send({"error": "Wrong user name or password."}, 403)
        if u.path == "/api/register":            # sign-up request, waits for an admin
            name, pw = str(body.get("user", "")).strip(), str(body.get("password", ""))
            if not auth_required():
                return self.send({"error": "No accounts exist yet. Open the dashboard and create the admin account."}, 400)
            if not re.match(r"^[\w.@-]{2,32}$", name):
                return self.send({"error": "User name: 2-32 letters, digits, . _ @ -"}, 400)
            if len(pw) < MIN_PW:
                return self.send({"error": f"Password must be at least {MIN_PW} characters."}, 400)
            recent = [t for t in signups.get(self.client_address[0], []) if time.time() - t < 3600]
            if len(recent) >= 3:
                return self.send({"error": "Too many requests from this computer. Ask an admin."}, 429)
            signups[self.client_address[0]] = recent + [time.time()]
            with db() as c:
                if c.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                    return self.send({"error": "That user name is taken."}, 400)
                if c.execute("SELECT COUNT(*) FROM users WHERE role='pending'").fetchone()[0] >= 20:
                    return self.send({"error": "Too many open requests. Ask an admin."}, 429)
                salt = secrets.token_hex(8)
                c.execute("INSERT INTO users VALUES(?,?,?,?,?)", (name, salt, pw_hash(pw, salt), "pending", time.time()))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Access requested: {name} from {self.client_address[0]}"))
            return self.send({"ok": True})
        if not self.authed():
            return
        if u.path == "/api/logout":
            user = self.who()[0]
            with db() as c:
                c.execute("DELETE FROM sessions WHERE token=?", (self.token(),))
            logev(f"Logoff: {user} from {self.client_address[0]}")
            return self.send({"ok": True})
        if u.path == "/api/password":           # any account may change its own password
            user = self.who()[0]
            with db() as c:
                row = c.execute("SELECT * FROM users WHERE name=?", (user,)).fetchone()
                if not row or not secrets.compare_digest(pw_hash(str(body.get("old", "")), row["salt"]), row["hash"]):
                    return self.send({"error": "current password is wrong"}, 403)
                if len(str(body.get("new", ""))) < MIN_PW:
                    return self.send({"error": f"New password must be at least {MIN_PW} characters."}, 400)
                salt = secrets.token_hex(8)
                c.execute("UPDATE users SET salt=?,hash=? WHERE name=?", (salt, pw_hash(str(body["new"]), salt), user))
                c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (user, self.token()))   # sign out other devices
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Password changed: {user}"))
            return self.send({"ok": True})
        if not self.admin():
            return
        me = self.who()[0]
        with db() as c:
            if u.path == "/api/users":              # create, or reset password / change role of an existing user
                name = str(body.get("name", "")).strip()
                if not re.match(r"^[\w.@-]{2,32}$", name):
                    return self.send({"error": "user name: 2-32 letters, digits, . _ @ -"}, 400)
                role = "admin" if body.get("role") == "admin" or not c.execute("SELECT 1 FROM users WHERE role IN ('admin','viewer')").fetchone() else "viewer"
                if name == me and role != "admin":
                    return self.send({"error": "you cannot remove your own admin role"}, 400)
                pw = str(body.get("password", ""))
                prev = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
                exists = prev is not None
                if pw:
                    if len(pw) < MIN_PW:
                        return self.send({"error": f"Password must be at least {MIN_PW} characters."}, 400)
                    salt = secrets.token_hex(8)
                    if exists:
                        c.execute("UPDATE users SET salt=?,hash=?,role=? WHERE name=?", (salt, pw_hash(pw, salt), role, name))
                    else:
                        c.execute("INSERT INTO users VALUES(?,?,?,?,?)", (name, salt, pw_hash(pw, salt), role, time.time()))
                elif exists:
                    c.execute("UPDATE users SET role=? WHERE name=?", (role, name))
                else:
                    return self.send({"error": "password required for a new user"}, 400)
                what = "approved" if exists and prev[0] == "pending" else "updated" if exists else "created"
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"User {what}: {name} ({role}) by {me}"))
                if pw:                                  # password reset signs that user out everywhere
                    c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (name, self.token()))
                return self.send({"ok": True})
            if u.path == "/api/users/delete":
                name = body.get("name", "")
                if name == me:
                    return self.send({"error": "you cannot delete the account you are logged in with"}, 400)
                prev = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
                c.execute("DELETE FROM users WHERE name=?", (name,))
                c.execute("DELETE FROM sessions WHERE user=?", (name,))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"{'Request rejected' if prev and prev[0] == 'pending' else 'User deleted'}: {name} by {me}"))
                return self.send({"ok": True})
            if u.path == "/api/update/check":
                threading.Thread(target=check_update, daemon=True).start()
                return self.send({"ok": True})
            if u.path == "/api/import":
                known = {(r[0], r[1], r[2], r[3]) for r in c.execute('SELECT address, "check", port, url FROM hosts')}
                added, skipped, bad = 0, 0, []
                rows = list(csv.reader(io.StringIO(body.get("csv", "").replace("\r", ""))))
                header = [h.strip().lower() for h in rows[0]] if rows else []
                if {"address", "ip", "host"} & set(header):
                    rows = rows[1:]
                else:
                    header = ["name", "address", "group", "interval", "timeout", "size", "fails"]
                header = ["grp" if h in ("group", "grp") else "address" if h in ("ip", "host", "address") else h for h in header]
                for n, row in enumerate(rows, 1):
                    if not any(x.strip() for x in row):
                        continue
                    d = dict(zip(header, [x.strip() for x in row]))
                    if "address" not in d and len(row) == 1:   # bare list of addresses
                        d = {"address": row[0].strip()}
                    addr = d.get("address", "")
                    if not addr:
                        bad.append(n)
                        continue
                    h = dict(HOST_DEFAULTS, address=addr)
                    for k in ("name", "grp"):
                        if d.get(k):
                            h[k] = d[k]
                    for k, lo in (("interval", 1), ("timeout", 100), ("size", 0), ("ttl", 1), ("fails", 1), ("fails_clear", 1)):
                        if d.get(k, "").lstrip("-").isdigit():
                            h[k] = max(lo, int(d[k]))
                    if d.get("check", "ping").lower() in ("tcp", "http"):
                        h["check"] = d["check"].lower()
                        h["port"] = int(d["port"]) if d.get("port", "").isdigit() else 0
                        h["url"] = d.get("url", "")
                    if check_err(h):
                        bad.append(n)
                        continue
                    key = (addr, h["check"], h["port"], h["url"])
                    if key in known:
                        skipped += 1
                        continue
                    for k in ("alert_tray", "alert_sound", "alert_email", "alert_telegram", "alert_up", "enabled", "insecure"):
                        if d.get(k, "") != "":
                            h[k] = 1 if d[k].lower() in ("1", "yes", "true", "on", "y") else 0
                    cols = list(h)
                    c.execute(f"INSERT INTO hosts({','.join(chr(34) + k + chr(34) for k in cols)}) VALUES({','.join('?' * len(cols))})", [h[k] for k in cols])
                    known.add(key)
                    added += 1
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"CSV import: {added} added, {skipped} already monitored, {len(bad)} bad rows, by {me}"))
                return self.send({"added": added, "skipped": skipped, "bad": bad})
            if u.path == "/api/testtelegram":
                ok = send_telegram("✅ Blitzkrieg test: Telegram alerts work.")
                return self.send({"ok": ok, "error": "" if ok else last_tg_error})
            if u.path == "/api/hosts":          # create or update
                body = dict(body)
                if body.get("check") == "http" and not str(body.get("address", "")).strip():
                    body["address"] = (split_url(body.get("url")) or urllib.parse.SplitResult("", "", "", "", "")).hostname or ""
                if not str(body.get("address", "")).strip():
                    return self.send({"error": "address required"}, 400)
                cols = ["address"] + list(HOST_DEFAULTS)
                vals = [body.get(k, HOST_DEFAULTS.get(k)) for k in cols]
                chk = dict(zip(cols, vals))
                try:
                    chk["port"] = int(chk["port"] or 0)
                except (TypeError, ValueError):
                    chk["port"] = -1
                err = check_err(chk)
                if err:
                    return self.send({"error": err}, 400)
                vals[cols.index("port")] = chk["port"]
                vals[cols.index("insecure")] = 1 if chk["insecure"] in (1, True, "1") else 0
                vals[cols.index("url")] = str(chk["url"] or "").strip()
                if chk["check"] != "http":
                    vals[cols.index("url")], vals[cols.index("insecure")] = "", 0
                if chk["check"] != "tcp":
                    vals[cols.index("port")] = 0
                for k, lo in (("interval", 1), ("timeout", 100), ("size", 0), ("ttl", 1), ("fails", 1), ("fails_clear", 1)):
                    i = cols.index(k)
                    vals[i] = min(max(lo, int(float(vals[i] or 0))), 255 if k == "ttl" else 65500)
                if body.get("id"):
                    prev = c.execute("SELECT address FROM hosts WHERE id=?", (body["id"],)).fetchone()
                    sets = ",".join(chr(34) + k + chr(34) + "=?" for k in cols)
                    c.execute(f"UPDATE hosts SET {sets} WHERE id=?", vals + [body["id"]])
                    if prev and prev["address"] != vals[0]:
                        c.execute("UPDATE hosts SET found_name=NULL, found_all=NULL, found_src=NULL, found_ip=NULL, found_at=NULL WHERE id=?", (body["id"],))
                    c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Host edited: {body.get('name') or body['address']} by {me}"))
                else:
                    c.execute(f"INSERT INTO hosts({','.join(chr(34) + k + chr(34) for k in cols)}) VALUES({','.join('?' * len(cols))})", vals)
                    c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Host added: {body.get('name') or body['address']} ({body['address']}) by {me}"))
                return self.send({"ok": True})
            if u.path == "/api/resolve":
                r = c.execute("SELECT id, address FROM hosts WHERE id=?", (body.get("id"),)).fetchone()
                if not r:
                    return self.send({"error": "no such host"}, 404)
                res = find_names(r["address"])
                threading.Thread(target=save_names, args=(r["id"], r["address"], res), daemon=True).start()
                return self.send(res)
            if u.path == "/api/pause":
                c.execute("INSERT OR REPLACE INTO settings VALUES('paused',?)", ("1" if body.get("paused") else "0",))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), ("Monitoring stopped" if body.get("paused") else "Monitoring started") + f" by {me}"))
                return self.send({"ok": True})
            if u.path == "/api/cping":   # continuous ping in a console window on this PC
                if not WIN or not self.loopback():   # no console on a Linux server; another PC: its browser opens the ping window there through a blitzping: link
                    return self.send({"window": False})
                r = c.execute("SELECT address FROM hosts WHERE id=?", (body.get("id"),)).fetchone()
                if not r:
                    return self.send({"error": "no such host"}, 404)
                if not re.fullmatch(r"[A-Za-z0-9._:%-]{1,253}", r["address"]):   # it goes through cmd, so no & | ^ < > etc.
                    return self.send({"error": "address has characters ping can't take"}, 400)
                # cmd /k keeps the window and its results open after Ctrl+C
                subprocess.Popen(["cmd", "/k", "ping", "-t", r["address"]] if WIN else ["ping", r["address"]],
                                 creationflags=subprocess.CREATE_NEW_CONSOLE if WIN else 0)
                return self.send({"ok": True})
            if u.path == "/api/groups/rename":   # every host of the group; onto an existing name = merge
                old, new = str(body.get("old", "")), str(body.get("new", "")).strip()
                if not new or len(new) > 64:
                    return self.send({"error": "group name: 1-64 characters"}, 400)
                n = c.execute("UPDATE hosts SET grp=? WHERE grp=?", (new, old)).rowcount
                if not n:
                    return self.send({"error": "no such group"}, 404)
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Group renamed: {old} -> {new} ({n} hosts) by {me}"))
                return self.send({"ok": True, "hosts": n})
            if u.path == "/api/hosts/delete":
                c.execute("DELETE FROM hosts WHERE id=?", (body["id"],))
                c.execute("DELETE FROM pings WHERE host_id=?", (body["id"],))
                c.execute("DELETE FROM alarms WHERE host_id=?", (body["id"],))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Host deleted: id {body['id']} by {me}"))
                return self.send({"ok": True})
            if u.path == "/api/settings":
                if "webhooks" in body:
                    urls, err = parse_webhooks(body["webhooks"])
                    if err:
                        return self.send({"error": err}, 400)
                    body["webhooks"] = "\n".join(urls)
                for k, v in body.items():
                    if k in ("report_hour", "keep_days", "smtp_port") and not str(v).strip().isdigit():
                        continue
                    if k == "listen" and v not in ("network", "local"):
                        continue
                    if k in ("https", "status_page") and v not in ("1", "0"):
                        continue
                    if k == "status_groups":
                        v = str(v).strip()[:500]
                        _status_cache_reset()
                    if k == "update_source" and v and not re.match(r"^https?://[\w.\-\[\]:]+/?$", str(v)):
                        continue
                    if k in DEFAULTS and not (k in ("smtp_pass", "tg_token", "update_key") and v == "***"):
                        c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)))
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Settings changed by {me}: " + ", ".join(k for k in body if k in DEFAULTS and not (k in ("smtp_pass", "tg_token", "update_key") and body[k] == "***"))))
                return self.send({"ok": True})
            if u.path == "/api/testwebhook":
                urls = webhook_urls()
                if not urls:
                    return self.send({"ok": False, "error": "No webhook URLs set"})
                with ThreadPoolExecutor(len(urls)) as ex:
                    errs = [e for e in ex.map(lambda x: send_webhook(x, "✅ Blitzkrieg test: webhook alerts work.", "Blitzkrieg", "TEST"), urls) if e]
                return self.send({"ok": not errs, "error": "\n".join(errs)})
            if u.path in ("/api/rules", "/api/rules/test", "/api/rules/delete"):
                rid = body.get("id")
                if u.path == "/api/rules/delete":
                    c.execute("DELETE FROM alert_rules WHERE id=?", (rid,))
                    c.execute("DELETE FROM alert_sent WHERE rule_id=?", (rid,))
                    c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Alert rule deleted: id {rid} by {me}"))
                    return self.send({"ok": True})
                if u.path == "/api/rules/test":
                    r = c.execute("SELECT * FROM alert_rules WHERE id=?", (rid,)).fetchone()
                    if not r:
                        return self.send({"error": "rule not found"}, 404)
                    txt = "Blitzkrieg test: this alert rule works."
                    if r["channel"] == "mail":
                        ok = send_mail("[Blitzkrieg] test", txt, r["target"] or None)
                        err = "" if ok else last_mail_error
                    elif r["channel"] == "tg":
                        ok = send_telegram("✅ " + txt, r["target"] or None)
                        err = "" if ok else last_tg_error
                    elif r["channel"] == "push":
                        err = send_push(r["target"], "Blitzkrieg TEST", txt)
                    else:
                        urls = webhook_urls()
                        err = "\n".join(e for e in (send_webhook(x, "✅ " + txt, "Blitzkrieg", "TEST") for x in urls) if e) if urls else "No webhook URLs set"
                    return self.send({"ok": not err, "error": err})
                if rid is not None and not c.execute("SELECT 1 FROM alert_rules WHERE id=?", (rid,)).fetchone():
                    return self.send({"error": "rule not found"}, 404)
                if rid is None and c.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0] >= 50:
                    return self.send({"error": "At most 50 rules"}, 400)
                r, err = clean_rule(body, c)
                if err:
                    return self.send({"error": err}, 400)
                cols = list(r)
                if rid is None:
                    rid = c.execute(f"INSERT INTO alert_rules({','.join(cols)}) VALUES({','.join('?' * len(cols))})", [r[k] for k in cols]).lastrowid
                else:
                    c.execute(f"UPDATE alert_rules SET {','.join(k + '=?' for k in cols)} WHERE id=?", [r[k] for k in cols] + [rid])
                c.execute("INSERT INTO log VALUES(?,?)", (time.time(), f"Alert rule saved: id {rid} {r['channel']} {r['scope']} after {r['delay']} min by {me}"))
                return self.send({"ok": True, "id": rid})
            if u.path == "/api/testmail":
                ok = send_mail("[Blitzkrieg] test", "Mail works.")
                return self.send({"ok": ok, "error": "" if ok else last_mail_error})
        self.send({"error": "not found"}, 404)


class PlainH(H):
    """Plain http:// on the HTTPS port: send the browser to https://, but keep answering older copies' version and update checks."""
    timeout = 10

    def go(self):
        path = urlparse(self.path).path
        if path in ("/api/version", "/api/update/download"):
            return H.do_GET(self)            # same answers as over https: the version, and the HMAC-signed exe
        host = self.headers.get("Host") or f"localhost:{self.server.server_address[1]}"
        if not host_allowed(host):
            self.send_response(421)
            self.send_header("Content-Length", "0")
            return self.end_headers()
        self.send_response(307)
        self.send_header("Location", f"https://{host}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_HEAD = do_POST = go


class BKServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False      # Windows otherwise lets 2 copies share the port and double-log
    ctx = None

    def process_request_thread(self, request, client_address):
        try:
            if self.ctx:
                try:
                    request.settimeout(10)
                    first = request.recv(1, socket.MSG_PEEK)     # TLS starts with 0x16; plain HTTP with a letter
                    if not first:
                        return
                    if first == b"\x16":
                        request = self.ctx.wrap_socket(request, server_side=True)
                except OSError:                                  # resets, timeouts, broken TLS handshakes: normal on a network
                    return
                if first != b"\x16":
                    try:
                        PlainH(request, client_address, self)
                    except OSError:
                        pass
                    except Exception:
                        self.handle_error(request, client_address)
                    return
            try:
                self.finish_request(request, client_address)
            except Exception:
                self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)


def serve(port=8800):
    global TLS
    bind = "127.0.0.1" if setting("listen") == "local" else "0.0.0.0"
    quit_key()                                       # make sure the takeover secret exists
    TLS = setting("https") != "0" and ensure_cert()
    ctx = None
    if TLS:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(CERT, CERT_KEY)
        except (OSError, ssl.SSLError) as e:
            print("HTTPS off, the certificate could not be loaded:", e)
            try:
                logev(f"HTTPS is OFF: the certificate could not be loaded ({e}). Delete blitzkrieg.crt and blitzkrieg.key to make new ones.")
            except Exception:
                pass
            TLS, ctx = False, None
    for attempt in range(20):                        # the previous copy may still be letting go of the port
        try:
            srv = BKServer((bind, port), H)
            break
        except OSError:
            if attempt == 19:
                raise
            time.sleep(0.5)
    srv.ctx = ctx
    print(f"Blitzkrieg on {'https' if TLS else 'http'}://{bind}:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    init()
    threading.Thread(target=monitor, daemon=True).start()
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8800)
