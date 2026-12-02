import ssl, sys, urllib.request
for s in ("https", "http"):
    try:
        urllib.request.urlopen(f"{s}://127.0.0.1:8800/api/version", timeout=4, context=ssl._create_unverified_context() if s == "https" else None)
        sys.exit(0)
    except Exception:
        pass
sys.exit(1)
