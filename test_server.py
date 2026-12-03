"""Self-check: python test_server.py  (uses a temp DB, pings 127.0.0.1, checks alarm logic + API)."""
import json, os, tempfile, threading, time, urllib.error, urllib.request
import server
import subprocess, sys
server.DB = os.path.join(tempfile.mkdtemp(), "t.db")
server.init()
assert server.ping("127.0.0.1") is not None, "loopback ping failed"
assert server.ping("192.0.2.1", 300) is None, "TEST-NET should not answer"
assert len(server.scan("127.0.0.1-1")) == 1

_d = os.path.join(tempfile.mkdtemp(), "data")   # BLITZKRIEG_DATA moves the database, certificates and keys
_o = subprocess.run([sys.executable, "-c", "import server;print(server.DB);print(server.CERT);print(server.QUIT_KEY_FILE)"],
                    capture_output=True, text=True, env=dict(os.environ, BLITZKRIEG_DATA=_d), cwd=os.path.dirname(os.path.abspath(__file__))).stdout.splitlines()
assert all(os.path.dirname(p) == os.path.abspath(_d) for p in _o[:3]) and os.path.isdir(_d), _o

srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
server.START_GRACE = 0          # the real app holds alarms 20 s after start; the test wants them at once
threading.Thread(target=server.monitor, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}"
def api(p, body=None):
    req = urllib.request.Request(base + p, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req).read())
api("/api/hosts", dict(name="me", address="127.0.0.1", interval=1))
api("/api/hosts", dict(name="dead", address="192.0.2.1", interval=1, timeout=300, fails=2))
try:
    api("/api/hosts", dict(address="")); raise SystemExit("empty address accepted")
except urllib.error.HTTPError as e:
    assert e.code == 400
time.sleep(5)
hosts = {h["name"]: h for h in api("/api/hosts")}
assert hosts["me"]["last"]["ok"] == 1, hosts["me"]
assert hosts["dead"]["down_since"], hosts["dead"]
assert api("/api/alarms")[0]["cleared"] is None
assert api("/api/state?since=0")["events"][0]["kind"] == "DOWN"
assert "uptime" in urllib.request.urlopen(base + "/api/report").read().decode()
assert b"<title>Blitzkrieg" in urllib.request.urlopen(base + "/").read()

# ---------- event history, found names, dashboard ----------
h = [x for x in api("/api/history?hours=1") if x["kind"] == "DOWN" and x["name"] == "dead"]
assert h and h[0]["ip"] == "192.0.2.1" and h[0]["detail"].startswith("2 pings lost") and h[0]["given"] == 1, h[:1]
api("/api/hosts", dict(name="flap", address="192.0.2.5", interval=1, timeout=300, fails=1))
time.sleep(3)
flap = [x for x in api("/api/hosts") if x["name"] == "flap"][0]
assert flap["down_since"], flap
api("/api/hosts", dict(flap, address="127.0.0.1"))                     # it "comes back"
time.sleep(3)
up = [x for x in api("/api/history?hours=1&kind=up") if x["name"] == "flap"]
assert up and up[0]["duration"] > 0 and up[0]["detail"].startswith("back after"), up[:1]
d = api("/api/dashboard")
assert any(x["name"] == "dead" and x["ip"] == "192.0.2.1" for x in d["down"]), d["down"]
assert d["hosts"] >= 3 and d["down_today"] >= 2 and d["up_today"] >= 1 and d["longest_today"] > 0, d
ev = api("/api/state?since=0")["events"]
assert any(e["kind"] == "DOWN" and "(192.0.2.1)" in e["msg"] for e in ev), ev[:3]                  # alerts carry name and IP
assert any(x["kind"] == "INFO" and x["detail"].startswith("Host added") for x in api("/api/history?hours=1&kind=activity"))
assert [x["name"] for x in api("/api/history?hours=1&q=192.0.2.1")] and all("192.0.2.1" in (x["ip"] or "") for x in api("/api/history?hours=1&q=192.0.2.1"))
_csv = urllib.request.urlopen(base + "/api/history.csv?hours=1").read()
assert _csv.startswith(b"\xef\xbb\xbfdate_time,event,name") and b"flap" in _csv
assert b"BLITZKRIEG EVENTS" in urllib.request.urlopen(base + "/dashboard").read()
api("/api/hosts/delete", dict(id=flap["id"]))
assert [x for x in api("/api/history?hours=1") if x["name"] == "flap"], "history must survive deleting the host"
# a host added with no name gets one found from its IP
api("/api/hosts", dict(address="127.0.0.1", interval=5))
for _ in range(20):
    noname = [x for x in api("/api/hosts") if not x["name"] and x["address"] == "127.0.0.1"][0]
    if noname["found_at"]:
        break
    time.sleep(1)
assert noname["found_at"] and noname["found_ip"] == "127.0.0.1", noname
print("  name found for 127.0.0.1:", noname["found_name"], "via", noname["found_src"])
r = api("/api/resolve", dict(id=noname["id"]))
assert r["ip"] == "127.0.0.1" and "name" in r
api("/api/hosts/delete", dict(id=noname["id"]))
assert server.fdur(3725) == "1h 02m 05s" and server.fdur(59) == "59s" and server.fdur(90061) == "1d 1h 01m"

# ---------- reliability ----------
st = api("/api/state?since=0")
assert st["tick_age"] < 5 and st["own_net_down"] is False, st                         # heartbeat is live
me_id = hosts["me"]["id"]
# a host stuck on a 5 s timeout must not slow the others down
api("/api/hosts", dict(name="slow", address="192.0.2.2", interval=1, timeout=5000, fails=99))
n0 = len(api(f"/api/pings?id={me_id}&hours=1"))
time.sleep(4)
n1 = len(api(f"/api/pings?id={me_id}&hours=1"))
assert n1 - n0 >= 3, f"fast host was held up by the slow one: {n1 - n0} pings in 4 s"

# ---------- disruptions (dashboard tab), terms and credits ----------
dz = api("/api/disruptions?hours=1&top=50")
dead = [x for x in dz["hosts"] if x["name"] == "dead"]
assert dead and dead[0]["lost"] > 0 and dead[0]["lost"] <= dead[0]["sent"] and dead[0]["outages"] >= 1 and dead[0]["longest"] > 0 and dead[0]["last_drop"], dz
assert dead[0]["ip"] == "192.0.2.1" and dead[0]["grp"] == "Default" and dz["total"] >= len(dz["hosts"]), dz
assert not any(x["name"] == "me" for x in dz["hosts"]), "a host with no drops is not a disruption"
assert [x["lost"] for x in dz["hosts"]] == sorted((x["lost"] for x in dz["hosts"]), reverse=True)
assert len(api("/api/disruptions?hours=1&top=0")["hosts"]) == 1 and api("/api/disruptions?top=99999")["top"] == 500   # top clamped to 1-500
assert api("/api/disruptions?hours=1&grp=nosuchgroup")["hosts"] == []
for bad in ("hours=abc", "hours=0", "hours=nan", "hours=1e9", "top=x", "day=2026-13-40"):
    try:
        api("/api/disruptions?" + bad); raise SystemExit("accepted " + bad)
    except urllib.error.HTTPError as e:
        assert e.code == 400, (bad, e.code)
# ---------- uptime from the alarm log (crafted rows; hosts disabled so the monitor leaves them alone) ----------
NOW = 1_000_000.0
with server.db() as c:
    def uh(name, grp, first):
        i = c.execute("INSERT INTO hosts(name,address,grp,enabled) VALUES(?,?,?,0)", (name, "198.51.100.9", grp)).lastrowid
        c.execute("INSERT INTO pings VALUES(?,?,1,1)", (i, first))
        return i
    day = 86400
    a = uh("ut-a", "UT", NOW - 3 * day)       # alarms: one fully inside, one starting before the period, one still open
    c.executemany("INSERT INTO alarms(host_id,started,cleared) VALUES(?,?,?)", [(a, NOW - 3600, NOW - 1800), (a, NOW - day - 600, NOW - day + 600), (a, NOW - 900, None)])
    b = uh("ut-b", "UT", NOW - 3600)          # newer than the period: only its own hour counts
    c.execute("INSERT INTO alarms(host_id,started,cleared) VALUES(?,?,?)", (b, NOW - 1800, NOW - 900))
    uh("ut-c", "UT2", NOW - 2 * day)          # never down
    ut = {r["name"]: r for r in server.uptime_stats(c, NOW - day, NOW, "UT", NOW)}
    assert abs(ut["ut-a"]["down"] - (1800 + 600 + 900)) < 1e-6 and ut["ut-a"]["outages"] == 3, ut["ut-a"]   # clipped to period, open alarm runs to now
    assert abs(ut["ut-a"]["uptime"] - 100 * (day - 3300) / day) < 0.01, ut["ut-a"]
    assert abs(ut["ut-b"]["uptime"] - 75.0) < 1e-6 and ut["ut-b"]["covered"] == 3600, ut["ut-b"]    # 900 s down of the 3600 s it existed
    assert "ut-c" not in ut and server.uptime_stats(c, NOW - day, NOW, "nosuch", NOW) == []
    assert [r["uptime"] for r in server.uptime_stats(c, NOW - day, NOW, "UT2", NOW)] == [100.0]
    assert server.uptime_stats(c, NOW + 10, NOW + 20, "UT2", NOW)[0]["uptime"] is None      # period entirely in the future
    c.execute("DELETE FROM hosts WHERE name LIKE 'ut-%'")
    c.execute("DELETE FROM pings WHERE ts<=?", (NOW,))
    c.execute("DELETE FROM alarms WHERE started<=?", (NOW,))
up = api("/api/uptime?days=1")
assert {x["name"] for x in up["hosts"]} >= {"me", "dead"} and up["groups"] and up["days"] == 1, up
assert [x for x in up["hosts"] if x["name"] == "dead"][0]["uptime"] < 100 and [x for x in up["hosts"] if x["name"] == "me"][0]["uptime"] == 100.0
nog = api("/api/uptime?days=7&grp=nosuchgroup"); assert nog["hosts"] == [] and nog["groups"] == []
for bad in ("days=2", "days=abc", "days=0"):
    try:
        api("/api/uptime?" + bad); raise SystemExit("accepted " + bad)
    except urllib.error.HTTPError as e:
        assert e.code == 400, (bad, e.code)
assert "replies" in urllib.request.urlopen(base + "/api/report").read().decode()
assert b'data-v="up"' in urllib.request.urlopen(base + "/dashboard").read()

assert b"Sameer Alhindi" in urllib.request.urlopen(base + "/terms").read()
assert "Created by Sameer Alhindi" in server.LOGIN_HTML and 'href="/terms"' in server.LOGIN_HTML
for f in ("index.html", "dashboard.html"):  # mobile layout present
    assert "max-width:" in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), f), encoding="utf-8").read() and "viewport" in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), f), encoding="utf-8").read()
assert "max-width:calc(100vw - 32px)" in server.LOGIN_HTML
assert server.host_allowed("localhost:8800") and server.host_allowed(server.socket.gethostname() + ":8800") and not server.host_allowed("evil.example")
# alerts are queued, retried while the mail server is down, then delivered in one go
import socket as _s
def smtp_sink(port, got):
    srv_ = _s.socket(); srv_.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1); srv_.bind(("127.0.0.1", port)); srv_.listen(5)
    def run():
        while True:
            c, _ = srv_.accept(); f = c.makefile("rb"); c.sendall(b"220 sink\r\n"); data = False
            for line in f:
                if data:
                    if line.strip() == b".":
                        data = False; c.sendall(b"250 ok\r\n")
                    else:
                        got.append(line.decode(errors="replace"))
                    continue
                cmd = line[:4].upper()
                c.sendall(b"250-sink\r\n250 OK\r\n" if cmd == b"EHLO" else b"354 go\r\n" if cmd == b"DATA" else b"221 bye\r\n" if cmd == b"QUIT" else b"250 ok\r\n")
                if cmd == b"DATA": data = True
                if cmd == b"QUIT": break
            c.close()
    threading.Thread(target=run, daemon=True).start()
port = 2500 + os.getpid() % 400
api("/api/settings", dict(smtp_host="127.0.0.1", smtp_port=str(port), mail_to="noc@test", mail_from="bk@test"))
api("/api/hosts", dict(name="dead2", address="192.0.2.3", interval=1, timeout=300, fails=1, alert_email=1, alert_up=0))
time.sleep(6)
import sqlite3 as _sq
ob = _sq.connect(server.DB).execute("SELECT kind,host,mail_done,mail_tries FROM outbox WHERE host='dead2'").fetchall()
assert ob and ob[0][2] == 0 and ob[0][3] >= 1, f"alert should be queued and retrying while SMTP is down: {ob}"
assert api("/api/state?since=0")["outbox"] >= 1
got = []
smtp_sink(port, got)
with _sq.connect(server.DB) as cx:
    cx.execute("UPDATE outbox SET mail_next=0")
server.deliver_once()
assert any("dead2" in l for l in got), got[:5]
assert not _sq.connect(server.DB).execute("SELECT COUNT(*) FROM outbox WHERE mail=1 AND mail_done=0").fetchone()[0]
api("/api/settings", dict(smtp_host="", mail_to=""))

# ---------- webhooks: payload per URL kind, validation, outbox delivery with retry ----------
wb = server.webhook_body
assert wb("https://hooks.slack.com/services/T/B/x", "hi") == {"text": "hi"}
assert wb("https://discord.com/api/webhooks/1/abc", "hi") == {"content": "hi"}
assert wb("https://discordapp.com/api/webhooks/1/abc", "x" * 3000)["content"] == "x" * 2000
for teams in ("https://contoso.webhook.office.com/webhookb2/x", "https://prod-1.westus.logic.azure.com:443/workflows/x", "https://x.powerautomate.com/y"):
    assert wb(teams, "hi", kind="DOWN")["@type"] == "MessageCard", teams
g = wb("https://example.com/hook", "hi", "sw1", "DOWN", 0)
assert g == {"text": "hi", "host": "sw1", "kind": "DOWN", "app": "Blitzkrieg", "ts": "1970-01-01T00:00:00Z"}, g
assert wb("https://discord.com/other", "hi")["app"] == "Blitzkrieg"   # discord.com but not a webhook path: generic
pw = server.parse_webhooks
assert pw(" https://a.example/x \r\n\n\nhttp://b.example:8080/y\nhttps://a.example/x") == (["https://a.example/x", "http://b.example:8080/y"], "")
for bad in ("ftp://a.example/x", "javascript:alert(1)", "file:///etc/passwd", "http://", "a.example/x", "https://a b.example/x", "https://[bad"):
    assert pw(bad)[1], bad
assert pw("\n".join(f"https://h{i}.example/x" for i in range(11)))[1] and not pw("\n".join(f"https://h{i}.example/x" for i in range(10)))[1]
try:
    api("/api/settings", dict(webhooks="ftp://x.example/y")); raise SystemExit("bad webhook scheme accepted")
except urllib.error.HTTPError as e:
    assert e.code == 400
assert api("/api/settings")["webhooks"] == ""
assert api("/api/testwebhook", {})["ok"] is False                        # nothing set yet

import http.server as _hs
whgot, whstatus = [], [500]
class WH(_hs.BaseHTTPRequestHandler):
    def do_POST(self):
        whgot.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(whstatus[0]); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
whsrv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), WH)
threading.Thread(target=whsrv.serve_forever, daemon=True).start()
good = f"http://127.0.0.1:{whsrv.server_address[1]}/hook"
_dead = _s.socket(); _dead.bind(("127.0.0.1", 0)); deadport = _dead.getsockname()[1]; _dead.close()   # nothing listens here
dead = f"http://127.0.0.1:{deadport}/gone"
api("/api/settings", dict(webhooks=f"{good}\n{dead}"))
assert api("/api/settings")["webhooks"] == f"{good}\n{dead}"
r = api("/api/testwebhook", {})                                          # server answers 500, other URL refused
assert r["ok"] is False and "HTTP 500" in r["error"] and "/hook" not in r["error"] and "127.0.0.1" in r["error"], r
whgot.clear()
server.queue_message("REPORT", "daily numbers")
def whrows(): return _sq.connect(server.DB).execute("SELECT wh_url,wh_done,wh_tries FROM outbox WHERE wh=1 AND msg='daily numbers' ORDER BY wh_url").fetchall()
assert len(whrows()) == 2
server.deliver_once()
assert sorted(r[2] for r in whrows()) == [1, 1] and not any(r[1] for r in whrows()), whrows()      # both failed, both will retry
whstatus[0] = 200
with _sq.connect(server.DB) as cx:
    cx.execute("UPDATE outbox SET wh_next=0")
whgot.clear()
server.deliver_once()
byurl = {r[0]: r for r in whrows()}
assert byurl[good][1] == 1 and byurl[dead][1] == 0 and byurl[dead][2] == 2, byurl                  # each URL retries on its own
assert whgot and whgot[0][0] == "/hook" and whgot[0][1]["text"].endswith("daily numbers") and whgot[0][1]["kind"] == "REPORT", whgot
assert api("/api/state?since=0")["outbox"] >= 1
server.deliver_once()
assert len(whgot) == 1                                                   # the delivered one is not sent again
api("/api/settings", dict(webhooks=""))
# ---------- alert rules: delay, scope, repeat, back-up, restart safety, validation, ntfy ----------
ntfy_got = []
class NT(_hs.BaseHTTPRequestHandler):
    def do_POST(self):
        ntfy_got.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
ntsrv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), NT)
threading.Thread(target=ntsrv.serve_forever, daemon=True).start()
topic = f"http://127.0.0.1:{ntsrv.server_address[1]}/my-topic"
with _sq.connect(server.DB) as cx:                                       # disabled hosts: the monitor never touches their alarms
    for i, (n, a, g) in enumerate((("rA", "10.99.0.1", "Jeddah"), ("rB", "10.99.0.2", "Riyadh"))):
        cx.execute("INSERT INTO hosts(id,name,address,grp,enabled) VALUES(?,?,?,?,0)", (900 + i, n, a, g))
def rq(sql, *a):
    with _sq.connect(server.DB) as cx:
        return cx.execute(sql, a).fetchall()
def rbox(kind=None):
    return rq("SELECT kind,host,msg,mail,tg,push,tgt FROM outbox WHERE host IN ('rA','rB') AND kind IN ('DOWN','UP') ORDER BY id")
T0 = time.time() - 3600
rq("INSERT INTO alarms(id,host_id,started) VALUES(9001,900,?)", T0)
rq("INSERT INTO alarms(id,host_id,started) VALUES(9002,901,?)", T0)
rq("DELETE FROM outbox")
R = dict(scope="all", channel="push", target=topic, delay=10, repeat=0, notify_up=1)
rid = api("/api/rules", R)["id"]
server.rules_tick(T0 + 300)
assert not rbox()                                                        # 5 min down, delay 10: nothing yet
server.rules_tick(T0 + 601)
assert [(x[0], x[1], x[2]) for x in rbox()] == [("DOWN", "rA", "rA (10.99.0.1) has been DOWN for 10 min"), ("DOWN", "rB", "rB (10.99.0.2) has been DOWN for 10 min")], rbox()
server.rules_tick(T0 + 2000)
assert len(rbox()) == 2                                                  # no repeat: once only
# restart: same DB, engine run again, nothing re-sent
server.rules_tick(T0 + 2100)
assert len(rbox()) == 2
# repeat + scope (one group) + one host
rq("DELETE FROM outbox"); rq("DELETE FROM alert_sent")
api("/api/rules", dict(R, id=rid, scope="group", scope_val="Jeddah", delay=0, repeat=5))
r2 = api("/api/rules", dict(R, scope="host", scope_val="901", delay=2, name="only B"))["id"]
server.rules_tick(T0 + 30)
assert [x[1] for x in rbox()] == ["rA"] and rbox()[0][2] == "rA (10.99.0.1) is DOWN", rbox()      # group rule fires at once, host rule waits 2 min
server.rules_tick(T0 + 130)
assert [x[1] for x in rbox()] == ["rA", "rB"]
server.rules_tick(T0 + 200)
assert len(rbox()) == 2                                                  # repeat is 5 min
server.rules_tick(T0 + 30 + 300)
assert [x[1] for x in rbox()] == ["rA", "rB", "rA"] and "5 min" in rbox()[2][2], rbox()
# back up: only rules that sent a down alert; a rule that never fired stays quiet
rq("DELETE FROM outbox")
r3 = api("/api/rules", dict(R, delay=1440, name="never"))["id"]
rq("UPDATE hosts SET enabled=1 WHERE id=901")                  # recovered normally -> UP; host still disabled (alarm closed by disabling) -> no UP
rq("UPDATE alarms SET cleared=? WHERE id=9001", T0 + 720)
rq("UPDATE alarms SET cleared=? WHERE id=9002", T0 + 721)
server.rules_tick(T0 + 730)
assert [(x[0], x[1], x[2]) for x in rbox()] == [("UP", "rB", "rB (10.99.0.2) is back UP after 12 min")], rbox()
server.rules_tick(T0 + 800)
assert len(rbox()) == 1 and not rq("SELECT 1 FROM alert_sent")           # no second UP
# an alarm that cleared before the delay: no down, no up
rq("DELETE FROM outbox")
rq("INSERT INTO alarms(id,host_id,started,cleared) VALUES(9003,900,?,?)", T0, T0 + 60)
server.rules_tick(T0 + 4000)
assert not rbox()
# delivery: ntfy gets plain text, Title, high priority for DOWN
rq("DELETE FROM outbox"); rq("DELETE FROM alert_sent"); rq("UPDATE alarms SET cleared=NULL WHERE id=9001")
api("/api/rules", dict(R, id=r2, enabled=0)); api("/api/rules/delete", dict(id=r3)); api("/api/rules", dict(R, id=rid, scope="host", scope_val="900", delay=0))
server.rules_tick(T0 + 61)
server.deliver_once()
assert len(ntfy_got) == 1 and ntfy_got[0][0] == "/my-topic" and ntfy_got[0][1]["Priority"] == "high" and ntfy_got[0][1]["Title"] == "Blitzkrieg DOWN", ntfy_got
assert ntfy_got[0][1]["Content-Type"].startswith("text/plain") and "rA (10.99.0.1) has been DOWN for 1 min" in ntfy_got[0][2], ntfy_got
t = api("/api/rules/test", dict(id=rid))
assert t["ok"] is True and ntfy_got[-1][1]["Title"] == "Blitzkrieg TEST" and ntfy_got[-1][1]["Priority"] == "default"
# e-mail / Telegram rules queue the recipient on the row (empty = global)
rm = api("/api/rules", dict(R, channel="mail", target="a@x.com; b@y.org", delay=0, scope="all"))["id"]
rt = api("/api/rules", dict(R, channel="tg", target="-100123", delay=0, scope="all"))["id"]
rq("DELETE FROM outbox"); rq("DELETE FROM alert_sent")
server.rules_tick(T0 + 61)
assert ("DOWN", "rA", "rA (10.99.0.1) has been DOWN for 1 min", 1, 0, 0, "a@x.com, b@y.org") in rbox() and ("DOWN", "rA", "rA (10.99.0.1) has been DOWN for 1 min", 0, 1, 0, "-100123") in rbox(), rbox()
# validation
for bad in (dict(R, scope="planet"), dict(R, scope="host", scope_val="12345"), dict(R, scope="group", scope_val=""), dict(R, channel="sms"),
            dict(R, target="ftp://x.example/t"), dict(R, target="not a url"), dict(R, target="https://ntfy.sh"), dict(R, delay=1441), dict(R, delay=-1), dict(R, delay="x"),
            dict(R, repeat=7), dict(R, channel="mail", target="nope"), dict(R, channel="mail", target="a@x.com\nBcc: z@x.com"), dict(R, channel="tg", target="abc; rm -rf")):
    try:
        api("/api/rules", bad); raise SystemExit(f"bad rule accepted: {bad}")
    except urllib.error.HTTPError as e:
        assert e.code == 400, (bad, e.code)
assert api("/api/rules", dict(R, delay=37, channel="wh", target="ignored"))["ok"]                   # custom delay; webhook rules use the global URLs
assert [x for x in api("/api/rules") if x["channel"] == "wh"][0]["target"] == ""
for x in api("/api/rules"):
    api("/api/rules/delete", dict(id=x["id"]))
assert api("/api/rules") == []
rq("DELETE FROM alarms WHERE id IN (9001,9002,9003)"); rq("DELETE FROM hosts WHERE id IN (900,901)"); rq("DELETE FROM outbox"); rq("DELETE FROM alert_sent")
# disabling a host that is down closes its alarm instead of leaving it open forever
dead2 = [h for h in api("/api/hosts") if h["name"] == "dead2"][0]
api("/api/hosts", dict(dead2, enabled=0))
for _ in range(40):                                                       # the monitor closes it on its next tick; slow CI runners need longer
    time.sleep(0.5)
    if not [h for h in api("/api/hosts") if h["name"] == "dead2"][0]["down_since"]:
        break
assert not [h for h in api("/api/hosts") if h["name"] == "dead2"][0]["down_since"]
assert any(m.startswith("Alarm closed: dead2") for _, m in api("/api/log"))
# the own-network guard only trusts an address that has answered before; a typo can never hold alarms forever
with _sq.connect(server.DB) as cx:
    cx.execute("INSERT OR REPLACE INTO settings VALUES('canary','192.0.2.9')")
assert server.own_network_ok({}) is True                        # never answered: not evidence
assert server.own_network_ok({"gw_seen": True}) is False        # answered before, silent now: this PC is cut off
with _sq.connect(server.DB) as cx:
    cx.execute("INSERT OR REPLACE INTO settings VALUES('canary','127.0.0.1')")
assert server.own_network_ok({}) is True
with _sq.connect(server.DB) as cx:
    cx.execute("INSERT OR REPLACE INTO settings VALUES('canary','')")
for n in ("slow",):
    api("/api/hosts/delete", dict(id=[h for h in api("/api/hosts") if h["name"] == n][0]["id"]))
# csv import: header row, bare ip, duplicate, bad row
r = api("/api/import", dict(csv="\n".join(["name,address,group,interval", "sw1,127.0.0.3,Switches,2", "127.0.0.4", "127.0.0.1", ",,", "noaddr,,x"])))
assert (r["added"], r["skipped"], r["bad"]) == (2, 1, [5]), r
names = {h["address"]: h for h in api("/api/hosts")}
assert names["127.0.0.3"]["grp"] == "Switches" and names["127.0.0.3"]["interval"] == 2 and names["127.0.0.4"]["grp"] == "Default"
assert api("/api/testtelegram", {})["ok"] is False      # not configured -> clean error, no crash
# ---------- TCP and HTTP(S) checks ----------
import socket as _sk, http.server as _hs2
_ls = _sk.socket(); _ls.bind(("127.0.0.1", 0)); _ls.listen(5); _lp = _ls.getsockname()[1]
_cs = _sk.socket(); _cs.bind(("127.0.0.1", 0)); _cp = _cs.getsockname()[1]; _cs.close()   # a port nobody listens on
assert server.check_tcp("127.0.0.1", _lp, 1000) is not None
assert server.check_tcp("127.0.0.1", _cp, 1000) is None
class _H(_hs2.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500 if self.path == "/bad" else 302 if self.path == "/redir" else 200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
_hsrv = _hs2.ThreadingHTTPServer(("127.0.0.1", 0), _H); threading.Thread(target=_hsrv.serve_forever, daemon=True).start()
_hb = f"http://127.0.0.1:{_hsrv.server_address[1]}"
assert server.check_http(_hb + "/", 2000) is not None and server.check_http(_hb + "/redir", 2000) is not None
assert server.check_http(_hb + "/bad", 2000) is None
assert server.check_http(f"http://127.0.0.1:{_cp}/", 1000) is None
assert server.check_http("https://127.0.0.1:%d/" % _hsrv.server_address[1], 1000, 1) is None     # plain server, TLS handshake fails
assert server.check_http("file:///etc/passwd", 1000) is None
H = lambda **k: {**dict(name="x", address="127.0.0.1", interval=1), **k}
for bad in (dict(check="tcp"), dict(check="tcp", port=0), dict(check="tcp", port=70000), dict(check="tcp", port="abc"),
            dict(check="http", url="ftp://x"), dict(check="http", url=""), dict(check="http", url="http://"), dict(check="http", url="http://[abc"), dict(check="smtp")):
    try:
        api("/api/hosts", H(**bad)); raise SystemExit(f"accepted {bad}")
    except urllib.error.HTTPError as e:
        assert e.code == 400, bad
api("/api/hosts", H(name="tcpok", check="tcp", port=_lp))
api("/api/hosts", H(name="httpok", check="http", url=_hb + "/", address=""))
api("/api/hosts", H(name="httpbad", check="http", url=_hb + "/bad", fails=1))
time.sleep(4)
_hh = {h["name"]: h for h in api("/api/hosts")}
assert _hh["tcpok"]["check"] == "tcp" and _hh["tcpok"]["port"] == _lp and _hh["tcpok"]["last"]["ok"] == 1, _hh["tcpok"]
assert _hh["httpok"]["address"] == "127.0.0.1" and _hh["httpok"]["last"]["ok"] == 1, _hh["httpok"]
assert _hh["httpbad"]["last"]["ok"] == 0 and _hh["httpbad"]["down_since"], _hh["httpbad"]
_csv = urllib.request.urlopen(base + "/api/hosts.csv").read().decode()
assert _csv.splitlines()[0].endswith("check,port,url,insecure") and f"tcp,{_lp}," in _csv
_r = api("/api/import", dict(csv="name,address,group,check,port,url\nt2,127.0.0.1,G,tcp,%d,\nbad,127.0.0.1,G,tcp,0,\nh2,127.0.0.1,G,http,,http://127.0.0.1:9/x\nt2,127.0.0.1,G,tcp,%d,\n" % (_cp, _cp)))
assert _r["added"] == 2 and _r["skipped"] == 1 and _r["bad"] == [2], _r      # port 0 rejected, duplicate tcp skipped
assert api("/api/import", dict(csv="old1,127.0.0.77\n"))["added"] == 1     # old format still imports
# users: no accounts = open access; first account is forced admin; then everything needs a login
def call(p, body=None, cookie=None, expect=None):
    h = {"Content-Type": "application/json"}
    if cookie: h["Cookie"] = cookie
    req = urllib.request.Request(base + p, data=json.dumps(body).encode() if body is not None else None, headers=h)
    try:
        r = urllib.request.urlopen(req)
        assert expect in (None, 200), f"{p} expected {expect}, got 200"
        return r
    except urllib.error.HTTPError as e:
        assert e.code == expect, f"{p} expected {expect}, got {e.code}: {e.read()[:100]}"
        return e
assert json.loads(call("/api/state?since=0").read())["auth"] is False
_u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
try:
    _u.connect(("10.255.255.255", 1)); lan_ip = _u.getsockname()[0]
except OSError:
    lan_ip = None
_u.close()
if lan_ip and not lan_ip.startswith("127."):
    lan = server.ThreadingHTTPServer((lan_ip, 0), server.H)
    threading.Thread(target=lan.serve_forever, daemon=True).start()
    lan_base = f"http://{lan_ip}:{lan.server_address[1]}"
    st_remote = json.loads(urllib.request.urlopen(lan_base + "/api/state?since=0").read())
    assert st_remote["role"] == "viewer", st_remote["role"]          # nobody but this PC gets admin before setup
    try:
        urllib.request.urlopen(urllib.request.Request(lan_base + "/api/users", data=json.dumps(dict(name="evil", password="evilpass1", role="admin")).encode(),
                                                      headers={"Content-Type": "application/json"})); raise SystemExit("remote created an admin in setup mode")
    except urllib.error.HTTPError as e:
        assert e.code == 403
    lan.shutdown()
else:
    print("note: no LAN address, remote setup-mode check skipped")
assert json.loads(call("/api/version").read())["version"] == server.VERSION
csv_all = call("/api/hosts.csv").read().decode().splitlines()
assert csv_all[0].startswith("name,address,group") and any(",127.0.0.3,Switches," in l for l in csv_all), csv_all[:3]
assert call("/api/export?id=1&hours=1").headers["Content-Type"] == "text/csv"
api("/api/users", dict(name="boss", password="bosspass1", role="viewer"))      # first user becomes admin regardless
call("/api/hosts/delete", dict(id=1), expect=401)                            # now locked
assert b"Request access" in urllib.request.urlopen(base + "/").read()               # login page instead of dashboard
assert b"Created by Sameer Alhindi" in urllib.request.urlopen(base + "/").read() and b"Sameer Alhindi" in urllib.request.urlopen(base + "/terms").read()   # terms need no login
call("/api/login", dict(user="boss", password="wrong"), expect=403)
call("/api/login", dict(user="nobody", password="bosspass1"), expect=403)
admin = call("/api/login", dict(user="boss", password="bosspass1")).headers["Set-Cookie"].split(";")[0]
st = json.loads(call("/api/state?since=0", cookie=admin).read())
assert (st["user"], st["role"], st["auth"]) == ("boss", "admin", True), st
users = json.loads(call("/api/users", cookie=admin).read())
assert users[0]["role"] == "admin", users
call("/api/users", dict(name="wahaj", password="wpw", role="viewer"), cookie=admin, expect=400)   # password too short
call("/api/users", dict(name="wahaj", password="wahajpass1", role="viewer"), cookie=admin)
call("/api/users", dict(name="x", password="p"), cookie=admin, expect=400)   # name too short
call("/api/users/delete", dict(name="boss"), cookie=admin, expect=400)       # cannot delete yourself
viewer = call("/api/login", dict(user="wahaj", password="wahajpass1")).headers["Set-Cookie"].split(";")[0]
assert json.loads(call("/api/state?since=0", cookie=viewer).read())["role"] == "viewer"
call("/api/hosts", dict(address="10.9.9.9"), cookie=viewer, expect=403)
for _p in ("/api/hosts", "/api/state?since=0"):      # viewers never see URL paths, queries or credentials
    _j = json.loads(call(_p, cookie=viewer).read()); _j = _j["hosts"] if isinstance(_j, dict) else _j
    assert not any("/x" in h["url"] or "@" in h["url"] for h in _j) and any(h["url"] == _hb for h in _j), _p
assert "/x" not in call("/api/hosts.csv", cookie=viewer).read().decode()      # viewer cannot change anything
# group rename (admin only, merge onto existing) + sub-ms stats (Windows ICMP reports <1 ms as rtt 0)
for n, g in (("ga", "Old"), ("gb", "Old"), ("gc", "Other")):
    call("/api/hosts", dict(name=n, address="192.0.2.9", grp=g, enabled=0), cookie=admin)
gid = lambda: {h["name"]: h for h in json.loads(call("/api/hosts", cookie=admin).read())}
a = gid()["ga"]["id"]
with _sq.connect(server.DB) as db:
    db.executemany("INSERT INTO pings(host_id,ts,ok,rtt) VALUES(?,?,?,?)", [(a, time.time() - i, 1, 0.0) for i in range(1, 6)])
S = json.loads(call(f"/api/series?id={a}&hours=1", cookie=viewer).read())["summary"]
assert (S["n"], S["ok"], S["mn"], S["avg"], S["mx"]) == (5, 5, 0.0, 0.0, 0.0), S
with _sq.connect(server.DB) as db:   # std dev must match a plain two-pass calculation
    db.executemany("INSERT INTO pings(host_id,ts,ok,rtt) VALUES(?,?,?,?)", [(a, time.time() - 10 - i, 1, float(v)) for i, v in enumerate((1, 2, 3, 4, 10))])
    xs = [r[0] for r in db.execute("SELECT rtt FROM pings WHERE host_id=? AND ts>? AND ok=1", (a, time.time() - 3600))]
import statistics as _st
D = json.loads(call(f"/api/series?id={a}&hours=1", cookie=viewer).read())
assert abs(D["stddev"] - _st.pstdev(xs)) < 1e-6, (D["stddev"], _st.pstdev(xs))
# heatmap: SQL aggregation by local day/hour (client tz offset), bounds
_tz = 180                                   # minutes west of UTC (UTC-3), so local = UTC - 3 h
_loc = int((time.time() - _tz * 60) // 86400) * 86400 + _tz * 60 + 10 * 3600     # today 10:00 local, as a UTC timestamp
_hm_host = a
with _sq.connect(server.DB) as db:
    db.execute("DELETE FROM pings WHERE host_id=?", (_hm_host,))
    db.executemany("INSERT INTO pings(host_id,ts,ok,rtt) VALUES(?,?,?,?)", [(_hm_host, _loc - 86400 + 60, 1, 10.0), (_hm_host, _loc - 86400 + 120, 1, 30.0),
        (_hm_host, _loc - 86400 + 180, 0, None), (_hm_host, _loc - 8 * 86400, 1, 99.0)])      # last: older than 7 days
H = json.loads(call(f"/api/heatmap?id={_hm_host}&days=7&tz={_tz}", cookie=viewer).read())
assert H["days"] == 7 and H["cells"] == [[5, 10, 3, 1, 20.0]], H            # yesterday = row 5 of 0..6, hour 10, 3 sent, 1 lost, avg of replies
H30 = json.loads(call(f"/api/heatmap?id={_hm_host}&days=30&tz={_tz}", cookie=viewer).read())
assert sorted(c[0] for c in H30["cells"]) == [21, 28] and H30["start"] == H["start"] - 23 * 86400, H30
for _bad in ("days=8", "days=7&tz=99999", "days=7&tz=x", "days=7&id=x"):
    call(f"/api/heatmap?{_bad}" if "id=" in _bad else f"/api/heatmap?id={_hm_host}&{_bad}", cookie=viewer, expect=400)
call(f"/api/heatmap?id={_hm_host}&days=7", expect=401)           # no session
call("/api/groups/rename", dict(old="Old", new="New"), cookie=viewer, expect=403)
for bad in ("", "   ", "x" * 65):
    call("/api/groups/rename", dict(old="Old", new=bad), cookie=admin, expect=400)
call("/api/groups/rename", dict(old="Nope", new="X"), cookie=admin, expect=404)
call("/api/cping", dict(id=999999), cookie=admin, expect=404)
assert b"blitzping" in call("/cping-setup.bat").read()   # real id would open a console window, so only the miss is tested
assert "/api/trace" not in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server.py"), encoding="utf-8").read()
assert json.loads(call("/api/groups/rename", dict(old="Old", new="  New "), cookie=admin).read())["hosts"] == 2
assert [gid()[n]["grp"] for n in ("ga", "gb", "gc")] == ["New", "New", "Other"]
call("/api/groups/rename", dict(old="Other", new="New"), cookie=admin)          # onto an existing name: merge
assert gid()["gc"]["grp"] == "New"
assert any(m.startswith("Group renamed: Old -> New (2 hosts) by boss") for (m,) in _sq.connect(server.DB).execute("SELECT msg FROM log"))
for n in ("ga", "gb", "gc"):
    call("/api/hosts/delete", dict(id=gid()[n]["id"]), cookie=admin)
call("/api/users", dict(name="evil", password="evil", role="admin"), cookie=viewer, expect=403)
call("/api/password", dict(old="wrong", new="newpass123"), cookie=viewer, expect=403)
call("/api/password", dict(old="wahajpass1", new="newpass123"), cookie=viewer)          # but may change own password
call("/api/login", dict(user="wahaj", password="newpass123"))
call("/api/users", dict(name="wahaj", password="resetpass1", role="admin"), cookie=admin)   # admin resets + promotes -> old viewer session ends
call("/api/state", cookie=viewer, expect=401)
log = [m for _, m in json.loads(call("/api/log", cookie=admin).read())]
for pre in ("Login: boss (admin)", "Failed login: boss", "User created: wahaj (viewer) by boss", "Password changed: wahaj", "User updated: wahaj (admin) by boss", "CSV import"):
    assert any(m.startswith(pre) for m in log), (pre, log[:8])
# hardening from the cleanup review
call("/api/users", dict(name="boss", password="bosspass22", role="viewer"), cookie=admin, expect=400)   # cannot demote yourself
viewer2 = call("/api/login", dict(user="wahaj", password="resetpass1")).headers["Set-Cookie"].split(";")[0]
call("/api/users", dict(name="wahaj", role="viewer"), cookie=admin)                                  # demote wahaj again
viewer2 = call("/api/login", dict(user="wahaj", password="resetpass1")).headers["Set-Cookie"].split(";")[0]
call("/api/settings", dict(webhooks="https://hooks.slack.com/services/T/B/secret"), cookie=admin)
assert json.loads(call("/api/settings", cookie=admin).read())["webhooks"].endswith("/secret")
assert json.loads(call("/api/settings", cookie=viewer2).read())["webhooks"] == ""                      # viewers never see the URLs
call("/api/settings", dict(webhooks="https://x.example/y"), cookie=viewer2, expect=403)
call("/api/testwebhook", {}, cookie=viewer2, expect=403)
call("/api/rules", cookie=viewer2, expect=403)                                                          # viewers never see rules or recipients
call("/api/rules", dict(scope="all", channel="push", target="https://ntfy.sh/x", delay=0, repeat=0), cookie=viewer2, expect=403)
call("/api/rules/test", dict(id=1), cookie=viewer2, expect=403)
call("/api/rules/delete", dict(id=1), cookie=viewer2, expect=403)
assert json.loads(call("/api/rules", cookie=admin).read()) == []
call("/api/settings", dict(webhooks=""), cookie=admin)
call("/api/scan?range=127.0.0.1-1", cookie=viewer2, expect=403)                                      # scan is admin only
req = urllib.request.Request(base + "/api/settings", data=b'{"tg_chat":"x"}', headers={"Content-Type": "text/plain", "Cookie": admin})
try:
    urllib.request.urlopen(req); raise SystemExit("non-JSON POST accepted (CSRF)")
except urllib.error.HTTPError as e:
    assert e.code == 415
call("/api/hosts", dict(name="weird, name", address="127.0.0.5", ttl=0, fails_clear="", grp="G"), cookie=admin)
h5 = [h for h in json.loads(call("/api/hosts", cookie=admin).read()) if h["address"] == "127.0.0.5"][0]
assert h5["ttl"] == 1 and h5["fails_clear"] == 1, h5                                                  # clamped, monitor keeps running
rows = list(__import__("csv").reader(call("/api/hosts.csv", cookie=admin).read().decode().splitlines()))
assert ["weird, name", "127.0.0.5", "G"] == rows[[r[1] for r in rows].index("127.0.0.5")][:3]          # comma survives the round trip
assert "alert_up" in rows[0]
assert len(server.scan("127.0.0.1-99999", 100)) <= 255 and len(server.scan("::/0", 100)) <= 1024     # no runaway scans
# sign-up requests: pending until an admin approves, then a normal account
call("/api/register", dict(user="ali", password="alipass123"))
call("/api/register", dict(user="ali", password="alipass123"), expect=400)                                # name taken
call("/api/register", dict(user="bo", password="x"), expect=400)                                    # password too short
r = call("/api/login", dict(user="ali", password="alipass123"), expect=403)
assert b"waiting" in r.read()                                                                         # clear message, no session
st = json.loads(call("/api/state?since=0", cookie=admin).read())
assert st["pending"] == 1, st["pending"]
call("/api/users", dict(name="ali", role="viewer"), cookie=admin)                                     # approve
ali = call("/api/login", dict(user="ali", password="alipass123")).headers["Set-Cookie"].split(";")[0]
assert json.loads(call("/api/state?since=0", cookie=ali).read())["role"] == "viewer"
call("/api/register", dict(user="eve", password="evepass123"))
call("/api/users/delete", dict(name="eve"), cookie=admin)                                            # reject
call("/api/login", dict(user="eve", password="evepass123"), expect=403)
# role change applies at once, no re-login; sessions live in the database (they survive a restart)
call("/api/users", dict(name="ali", role="admin"), cookie=admin)
assert json.loads(call("/api/state?since=0", cookie=ali).read())["role"] == "admin"
import sqlite3
assert sqlite3.connect(server.DB).execute("SELECT COUNT(*) FROM sessions WHERE user='ali'").fetchone()[0] == 1
# updates
us = json.loads(call("/api/update/status", cookie=admin).read())
assert us["version"] == server.VERSION and us["frozen"] is False
call("/api/update/download", expect=404)                                                             # source copy has no exe to hand out
req = urllib.request.Request(base + "/api/update/upload", data=b"MZ" + b"0" * 2_000_000, headers={"Content-Type": "application/octet-stream", "Cookie": admin})
try:
    urllib.request.urlopen(req); raise SystemExit("source copy accepted an update")
except urllib.error.HTTPError as e:
    assert e.code == 400 and b"from source" in e.read()
req = urllib.request.Request(base + "/api/update/upload", data=b"MZ" + b"0" * 2_000_000, headers={"Content-Type": "application/octet-stream", "Cookie": viewer2})
try:
    urllib.request.urlopen(req); raise SystemExit("viewer could upload an update")
except urllib.error.HTTPError as e:
    assert e.code in (401, 403)
call("/api/update/check", {}, cookie=admin)
time.sleep(0.5)
assert json.loads(call("/api/update/status", cookie=admin).read())["result"] == "no update source set"
assert server.vtuple("2026.11.04.10") > server.vtuple("2026.11.04.9")
# ---------- security ----------
def raw(p, body=b"", headers=None, method="POST"):
    req = urllib.request.Request(base + p, data=body if method == "POST" else None, headers=headers or {}, method=method)
    try:
        r = urllib.request.urlopen(req); return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        try:
            body = e.read()
        except (ConnectionAbortedError, ConnectionResetError):
            body = b""                   # status arrived, then the server hung up without reading our body
        return e.code, body, e.headers
    except (ConnectionAbortedError, ConnectionResetError):
        return 0, b"", {}            # server refused and hung up without reading the body: also a pass
assert raw("/api/state", method="GET", headers={"Host": "evil.example:8800", "Cookie": admin})[0] == 421              # DNS rebinding refused
assert raw("/api/settings", b"{}", {"Host": "evil.example", "Content-Type": "application/json", "Cookie": admin})[0] == 421
assert raw("/api/state", method="GET", headers={"Sec-Fetch-Site": "cross-site", "Cookie": admin})[0] == 403          # cross-site navigation refused
assert raw("/api/update/upload", b"MZ" + b"0" * 1_500_000, {"Content-Type": "application/octet-stream"})[0] in (401, 0)  # no session: refused before reading
assert raw("/api/import", b"{" + b" " * 5_100_000 + b"}", {"Content-Type": "application/json", "Cookie": admin})[0] in (413, 0)
assert raw("/api/quit", b'{"key":"guess"}', {"Content-Type": "application/json"})[0] == 403                           # takeover needs the local secret
assert raw("/api/register", b'{"user":"shorty","password":"abc12"}', {"Content-Type": "application/json"})[0] == 400  # 8+ characters
h = raw("/", method="GET")[2]
assert h["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in h["Content-Security-Policy"] and h["X-Content-Type-Options"] == "nosniff"
assert "Python" not in (h["Server"] or "")
# signed updates: refused without a key or with a wrong signature, installed only with the right one
import http.server as _hs
PAYLOAD = b"MZ" + b"1" * 1_200_000
class Src(_hs.BaseHTTPRequestHandler):
    sig = ""
    def log_message(self, *a): pass
    def do_GET(self):
        body = b'{"version": "9999.1"}' if self.path == "/api/version" else PAYLOAD
        self.send_response(200); self.send_header("Content-Length", str(len(body)))
        if self.path != "/api/version": self.send_header("X-Blitzkrieg-Sig", Src.sig)
        self.end_headers(); self.wfile.write(body)
src = _hs.ThreadingHTTPServer(("127.0.0.1", 0), Src); threading.Thread(target=src.serve_forever, daemon=True).start()
installed = []
real_install, real_frozen = server.install_update, server.FROZEN
server.install_update = lambda data, label: installed.append(len(data)); server.FROZEN = True
with _sq.connect(server.DB) as cx:
    cx.execute("INSERT OR REPLACE INTO settings VALUES('update_source',?)", (f"http://127.0.0.1:{src.server_address[1]}",))
    cx.execute("INSERT OR REPLACE INTO settings VALUES('update_key','')")
server.check_update(); assert not installed and "no update key" in server.update_state["result"], server.update_state
with _sq.connect(server.DB) as cx:
    cx.execute("INSERT OR REPLACE INTO settings VALUES('update_key','correct-horse-battery-staple')")
Src.sig = server.update_sig(PAYLOAD, "some-other-key-1234")
server.check_update(); assert not installed and "REFUSED" in server.update_state["result"], server.update_state
Src.sig = server.update_sig(PAYLOAD, "correct-horse-battery-staple")
server.check_update(); assert installed == [len(PAYLOAD)], server.update_state
server.install_update, server.FROZEN = real_install, real_frozen
src.shutdown()
with _sq.connect(server.DB) as cx:
    cx.execute("DELETE FROM settings WHERE key IN ('update_source','update_key')")
# password guessing: locked after 5 wrong tries, even the right password is refused meanwhile
server.login_fails.clear()
for _ in range(5):
    call("/api/login", dict(user="ali", password="not-it-at-all"), expect=403)
r = call("/api/login", dict(user="ali", password="alipass123"), expect=429)
assert b"Too many wrong passwords" in r.read()
server.login_fails.clear()
call("/api/login", dict(user="ali", password="alipass123"))
# ---------- HTTPS ----------
import ssl as _ssl, http.client as _hc
tdir = tempfile.mkdtemp()
server.CERT, server.CERT_KEY = os.path.join(tdir, "t.crt"), os.path.join(tdir, "t.key")
server.CA_CERT, server.CA_KEY = os.path.join(tdir, "ca.crt"), os.path.join(tdir, "ca.key")
assert server.ensure_cert() and os.path.exists(server.CERT) and os.path.exists(server.CERT_KEY)
from cryptography import x509 as _x509
_c = _x509.load_pem_x509_certificate(open(server.CERT, "rb").read())
_san = _c.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value
assert "localhost" in _san.get_values_for_type(_x509.DNSName) and any(str(i) == "127.0.0.1" for i in _san.get_values_for_type(_x509.IPAddress))
assert server.ensure_cert()                                              # second call keeps the same files
_ca = _x509.load_pem_x509_certificate(open(server.CA_CERT, "rb").read())
assert _ca.extensions.get_extension_for_class(_x509.BasicConstraints).value.ca and _c.issuer == _ca.subject   # leaf issued by our CA
assert server.ca_der() and len(server.ca_der()) > 100
tls = server.BKServer(("127.0.0.1", 0), server.H)
tctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER); tctx.load_cert_chain(server.CERT, server.CERT_KEY); tls.ctx = tctx
threading.Thread(target=tls.serve_forever, daemon=True).start()
tport = tls.server_address[1]
cctx = _ssl.create_default_context(); cctx.load_verify_locations(server.CA_CERT); cctx.check_hostname = True   # trust only the CA, like a coworker
v = json.loads(urllib.request.urlopen(f"https://localhost:{tport}/api/version", context=cctx).read())
assert v["version"] == server.VERSION                                    # verifies against the made certificate, by name
conn = _hc.HTTPConnection("127.0.0.1", tport); conn.request("GET", "/?x=1"); r = conn.getresponse()
assert r.status == 307 and r.getheader("Location") == f"https://127.0.0.1:{tport}/?x=1", (r.status, r.getheader("Location"))
conn = _hc.HTTPConnection("127.0.0.1", tport); conn.request("GET", "/api/version"); r = conn.getresponse()
assert r.status == 200 and json.loads(r.read())["version"] == server.VERSION   # older copies can still check over http
conn = _hc.HTTPConnection("127.0.0.1", tport); conn.request("GET", "/", headers={"Host": "evil.example"}); r = conn.getresponse()
assert r.status == 421                                                   # no open redirect to a foreign name
_dl = _x509.load_pem_x509_certificate(urllib.request.urlopen(f"https://localhost:{tport}/api/cert", context=cctx).read())
assert _dl.subject == _ca.subject                                        # coworkers download the CA, not the website certificate
server.TLS = True
req = urllib.request.Request(f"https://localhost:{tport}/api/login", data=json.dumps(dict(user="ali", password="alipass123")).encode(), headers={"Content-Type": "application/json"})
_sc = urllib.request.urlopen(req, context=cctx).headers["Set-Cookie"]
assert _sc.startswith("__Host-bk=") and "; Secure" in _sc, _sc
# a changed address gets a new website certificate from the SAME CA, so coworkers never reinstall anything
_ca_before = open(server.CA_CERT, "rb").read()
_real = server.socket.gethostbyname_ex
server.socket.gethostbyname_ex = lambda h: (h, [], ["10.99.88.77"])
assert server.ensure_cert()
server.socket.gethostbyname_ex = _real
_c2 = _x509.load_pem_x509_certificate(open(server.CERT, "rb").read())
assert any(str(i) == "10.99.88.77" for i in _c2.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value.get_values_for_type(_x509.IPAddress))
assert open(server.CA_CERT, "rb").read() == _ca_before and _c2.issuer == _ca.subject
server.TLS = False
_raw = _s.create_connection(("127.0.0.1", tport)); _raw.sendall(b"\x16\x03\x01garbage"); _raw.close()   # broken handshake must not hurt
assert json.loads(urllib.request.urlopen(f"https://localhost:{tport}/api/version", context=cctx).read())["version"] == server.VERSION
tls.shutdown()
# ---------- public status page ----------
call("/status", expect=404)                                              # off by default
call("/api/settings", dict(status_page="1"), cookie=admin)
_pg = call("/status").read().decode()
assert "Status" in _pg and "<b>me</b>" in _pg and "127.0.0.1" not in _pg and "192.0.2.1" not in _pg, _pg[:300]
assert _pg.count('class="bar"') >= 2 and _pg.count("<i ") >= 60
server._status_cache_reset()
call("/api/hosts", dict(name="vis", address="127.0.0.9", grp="Shown"), cookie=admin)
call("/api/settings", dict(status_groups="Shown"), cookie=admin)
_pg = call("/status").read().decode()
assert "<b>vis</b>" in _pg and "<b>me</b>" not in _pg and "127.0.0.9" not in _pg
call("/api/settings", dict(status_page="0"), cookie=admin)
call("/status", expect=404)
call("/api/logout", {}, cookie=admin)
call("/api/state", cookie=admin, expect=401)
# Docker first admin: created at init from env vars, or a random password printed once
_cmd = "import server,tempfile;server.DB=tempfile.mkdtemp()+'/x.db';server.init();print(server.auth_required())"
_cwd = os.path.dirname(os.path.abspath(__file__))
_p = subprocess.run([sys.executable, "-c", _cmd], capture_output=True, text=True, cwd=_cwd,
                    env=dict(os.environ, BLITZKRIEG_DATA=os.path.join(tempfile.mkdtemp(), "d2"), BLITZKRIEG_ADMIN_USER="ops", BLITZKRIEG_ADMIN_PASSWORD="longenough1"))
assert _p.stdout.strip().endswith("True") and "Password:" not in _p.stdout, _p
_p = subprocess.run([sys.executable, "-c", _cmd], capture_output=True, text=True, cwd=_cwd,
                    env=dict(os.environ, BLITZKRIEG_DATA=os.path.join(tempfile.mkdtemp(), "d3")))
assert "User: admin  Password: " in _p.stdout and _p.stdout.strip().endswith("True"), _p
print("ALL OK")
