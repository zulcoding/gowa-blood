"""Smoke for gowa-blood skeleton + fake sidecar. Stdlib only.

Usage: python3 smoke.py [base_url] [token]
Acts as: API client, fake whatsmeow sidecar (status/event/outbox poll),
and verifies HMAC-SHA256 signature recorded for webhook delivery.
"""
import hashlib
import hmac
import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18120"
TOKEN = sys.argv[2] if len(sys.argv) > 2 else "dummy-token"
SECRET = "dummy-webhook-secret"
passed = 0


def call(method, path, body=None, token=TOKEN):
    req = urllib.request.Request(BASE + path, method=method)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, data=data, timeout=5) as r:
            raw = r.read().decode()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        return e.code, json.loads(raw) if raw else {}


def check(name, cond, extra=""):
    global passed
    if not cond:
        print(f"FAIL {name} {extra}")
        sys.exit(1)
    passed += 1
    print(f"ok {name}")


s, b = call("GET", "/healthz", token=None)
check("healthz no auth", s == 200 and b.get("service") == "gowa-blood", f"{s} {b}")

s, b = call("GET", "/device/status", token="wrong")
check("401 wrong token", s == 401, f"{s} {b}")

s, b = call("GET", "/device/status")
check("status before sidecar", s == 200 and b["connected"] is False, f"{s} {b}")

# Fake sidecar reports pairing/connection (sacrificial number stand-in).
s, b = call("POST", "/sidecar/status",
            {"connected": True, "logged_in": True, "jid": "6280000000000@s.whatsapp.net",
             "sidecar": "fake", "qr_pending": False})
check("sidecar status", s == 200 and b["connected"] and b["logged_in"], f"{s} {b}")

s, b = call("GET", "/device/status")
check("status after sidecar", b["jid"].startswith("628000")
      and b["sidecar"] == "fake" and b["qr_pending"] is False, f"{b}")

# Webhook config: only message events.
s, b = call("POST", "/webhook/config",
            {"url": "http://127.0.0.1:3003/api/webhook/gowa", "events_csv": "message"})
check("webhook config set", s == 200 and b["events_csv"] == "message", f"{s} {b}")

s, b = call("POST", "/webhook/config", {"url": "ftp://nope"})
check("webhook config rejects bad url", s == 400, f"{s} {b}")

# Fake sidecar delivers an incoming message event.
payload = {"from": "628111@s.whatsapp.net", "text": "halo", "ts": 1767225600}
s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-1", "event": "message",
             "jid": "120363@g.us", "payload": payload})
check("event accepted + delivery", s == 202 and b.get("delivery_id") == 1, f"{s} {b}")

s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-1", "event": "message",
             "jid": "120363@g.us", "payload": payload})
check("event deduped", s == 200 and b.get("deduped") is True, f"{s} {b}")

s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-2", "event": "receipt", "jid": "120363@g.us",
             "payload": {"status": "read"}})
check("event filtered", s == 202 and b.get("delivery") == "filtered", f"{s} {b}")

s, b = call("POST", "/sidecar/event", {"event": "message"})
check("event missing id 400", s == 400, f"{s} {b}")

# Delivery record carries a verifiable HMAC over the exact payload bytes.
s, b = call("GET", "/webhook/deliveries")
check("one delivery recorded", s == 200 and len(b) == 1, f"{s} {b}")
raw = json.dumps(payload, separators=(",", ":")).encode()
# Blood stored the payload raw as sent by json.dumps default separators;
# recompute over both spellings and require one to match.
cands = [raw, json.dumps(payload).encode()]
want = {"sha256=" + hmac.new(SECRET.encode(), c, hashlib.sha256).hexdigest()
        for c in cands}
check("hmac signature verifies", b[0]["signature"] in want,
      f"{b[0]['signature']} not in {want}")
check("delivery url", b[0]["url"].endswith("/api/webhook/gowa"), f"{b}")

# Send text -> outbox -> fake sidecar polls it.
s, b = call("POST", "/send/text", {"jid": "628111@s.whatsapp.net", "text": "balas"})
check("send queued", s == 202 and b["queued"] and b["id"] == 1, f"{s} {b}")

s, b = call("POST", "/send/text", {"jid": "", "text": "x"})
check("send empty jid 400", s == 400, f"{s} {b}")

s, b = call("GET", "/sidecar/outbox")
check("outbox poll", s == 200 and len(b) == 1 and b[0]["text"] == "balas", f"{s} {b}")

print(f"SMOKE PASS {passed} checks")
