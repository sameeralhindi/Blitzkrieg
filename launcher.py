"""Blitzkrieg desktop launcher: runs the monitor, opens the browser, sits in the system tray.
Built into Blitzkrieg.exe by build.bat. If Blitzkrieg is already running on this PC, it just opens the page.
"""
import json, os, subprocess, sys, threading, time, urllib.error, urllib.request, webbrowser
import server

BACKGROUND = "--background" in sys.argv[1:]          # set when restarting after an update: no window pops up
PORT = next((int(a) for a in sys.argv[1:] if a.isdigit()), 8800)
import ssl
_ctx = ssl.create_default_context()
_ctx.check_hostname = False              # this PC's own self-made certificate
_ctx.verify_mode = ssl.CERT_NONE
_scheme = "https"                        # whichever the copy on the port answers on


def url():
    return f"{_scheme}://localhost:{PORT}"


def open_window():
    """Own app window via Edge/Chrome app mode (no tabs, no address bar); plain browser as last resort."""
    URL = url()
    for exe in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"):
        if os.path.exists(exe):
            subprocess.Popen([exe, f"--app={URL}", "--window-size=1400,860", f"--user-data-dir={os.path.join(os.environ.get('LOCALAPPDATA', server.HERE), 'Blitzkrieg', 'window')}"],
                             creationflags=0x00000008)   # DETACHED_PROCESS: closing Blitzkrieg never kills the browser profile
            return
    webbrowser.open(URL)


def running_version():
    """Version of the copy on the port, "old" if something answers without a version route, None if the port is free."""
    global _scheme
    for scheme in ("https", "http"):     # older copies speak plain http; new ones https (and redirect http)
        try:
            v = json.loads(urllib.request.urlopen(f"{scheme}://localhost:{PORT}/api/version", timeout=1, context=_ctx).read()).get("version", "old")
            _scheme = scheme
            return v
        except urllib.error.HTTPError:
            _scheme = scheme
            return "old"
        except Exception:
            continue
    return None


def fail(msg):
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, msg, "Blitzkrieg", 0x10)
    except Exception:
        print(msg)
    os._exit(1)


def port_owner():
    """PID listening on PORT (Windows), or None."""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, creationflags=0x08000000).stdout
    except Exception:
        return None
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[1].endswith(f":{PORT}") and p[3] == "LISTENING":
            return int(p[4])
    return None


def image_name(pid):
    try:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True, text=True,
                             creationflags=0x08000000).stdout
        return out.split('","')[0].strip('"\r\n ') if out.startswith('"') else ""
    except Exception:
        return ""


def remove_leftovers():
    """The exe replaced by the last self-update stays locked until its old process has exited: keep trying for 2 minutes."""
    for _ in range(24):
        left = [p for p in (sys.executable + ".old", sys.executable + ".new") if os.path.exists(p)]
        for p in left:
            try:
                os.remove(p)
            except OSError:
                pass
        if not left:
            return
        time.sleep(5)


def trust_ca():
    """Ask Windows, once, to trust this PC's Blitzkrieg CA for the current user, so the app window opens with no warning.
    Windows shows its own Security Warning; if the user says No we do not ask again for this CA."""
    if os.name != "nt" or not server.TLS or BACKGROUND:   # only when a person opened Blitzkrieg, never from a background restart
        return
    der = server.ca_der()
    if not der:
        return
    try:
        if any(c == der for c, enc, trust in ssl.enum_certificates("ROOT")):
            return
    except Exception:
        return
    import hashlib
    thumb = hashlib.sha1(der).hexdigest()
    if server.setting("ca_asked") == thumb:
        return
    with server.db() as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES('ca_asked',?)", (thumb,))
    try:
        r = subprocess.run(["certutil", "-user", "-addstore", "Root", server.CA_CERT], capture_output=True, timeout=300,
                           creationflags=0x08000000)
        server.logev("This PC now trusts its Blitzkrieg certificate" if r.returncode == 0 else
                     "Certificate not trusted on this PC (Windows prompt declined): the app window will show a warning once")
    except Exception as e:
        server.logev(f"Could not add the certificate to Windows: {e}")


def started_from_zip():
    """Explorer runs an exe inside a zip from a Temp copy that gets wiped, taking the database with it."""
    p = sys.executable.lower()
    return getattr(sys, "frozen", False) and "\\temp\\" in p and ".zip" in p


def main():
    if started_from_zip():
        fail("Blitzkrieg is running from inside the zip file.\n\n"
             "Right-click the zip, Extract All, pick a permanent folder (for example C:\\Blitzkrieg), "
             "then run install-startup.bat from there.\n\nOtherwise your hosts and settings are lost when Windows cleans its Temp folder.")
    old = running_version()
    if old == server.VERSION:          # same build already running: just show it
        trust_ca()
        open_window()
        return
    if old is not None:                # older build running: ask it to quit, then take over
        try:
            key = ""
            if os.path.exists(server.QUIT_KEY_FILE):
                key = server.quit_key()
            urllib.request.urlopen(urllib.request.Request(f"{_scheme}://localhost:{PORT}/api/quit", data=json.dumps({"version": server.VERSION, "key": key}).encode(),
                                                          headers={"Content-Type": "application/json"}), timeout=3, context=_ctx)
        except Exception:
            pass
        for _ in range(15):
            time.sleep(0.2)
            if running_version() is None:
                break
        pid = port_owner() if running_version() is not None else None
        if pid and pid not in (os.getpid(), os.getppid()) and image_name(pid).lower() == "blitzkrieg.exe":
            # too old to understand /api/quit: force-close that one process, never other programs or other copies
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=0x08000000)
            for _ in range(15):
                time.sleep(0.2)
                if running_version() is None:
                    break
    threading.Thread(target=remove_leftovers, daemon=True).start()
    server.init()
    threading.Thread(target=server.monitor, daemon=True).start()
    threading.Thread(target=server.serve, args=(PORT,), daemon=True).start()
    for _ in range(30):                # never sit in the tray while serving nothing
        time.sleep(0.5)
        if running_version() == server.VERSION:
            break
    else:
        fail(f"Blitzkrieg could not start: port {PORT} is in use by another program. "
             "Close it (or run Blitzkrieg.exe 8801) and try again.")
    trust_ca()
    if not BACKGROUND:
        open_window()
    try:
        import pystray
        from PIL import Image
        icon = pystray.Icon("Blitzkrieg", Image.open(os.path.join(server.ASSETS, "logo-64.png")), "Blitzkrieg ping monitor",
                            menu=pystray.Menu(pystray.MenuItem("Open Blitzkrieg", lambda: open_window(), default=True),
                                              pystray.MenuItem("Quit (stops monitoring)", lambda: os._exit(0))))

        def on_alert(kind, name, msg, tray, sound):      # Windows notification + sound, no browser needed
            if tray:
                icon.notify(msg, f"{kind}: {name}")
            if sound:
                import winsound
                winsound.MessageBeep(0x10 if kind == "DOWN" else 0x40)
        server.on_alert = on_alert
        icon.run()
    except Exception:
        while True:          # no tray available: keep serving until the process is killed
            time.sleep(3600)


if __name__ == "__main__":
    main()
