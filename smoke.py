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

# Slice 3 pending/ack contract (fake sidecar): pending carries exact
# payload + signature; ack removes from pending; unknown id 404;
# duplicate ack idempotent; missing ok 400 (never silently false).
s, b = call("GET", "/sidecar/deliveries")
check("delivery pending with payload", s == 200 and len(b) == 1
      and b[0]["payload"]["text"] == "halo"
      and b[0]["signature"].startswith("sha256="), f"{s} {b}")

s, b = call("POST", "/sidecar/deliveries/ack", {"id": 999, "ok": True})
check("delivery ack unknown 404", s == 404, f"{s} {b}")

s, b = call("POST", "/sidecar/deliveries/ack", {"id": 1})
check("delivery ack missing ok 400", s == 400, f"{s} {b}")

s, b = call("POST", "/sidecar/deliveries/ack",
            {"id": 1, "ok": True, "attempts": 2})
check("delivery ack ok", s == 200 and b.get("acked") is True, f"{s} {b}")

s, b = call("GET", "/sidecar/deliveries")
check("delivery pending empty after ack", s == 200 and b == [], f"{s} {b}")

s, b = call("POST", "/sidecar/deliveries/ack", {"id": 1, "ok": True})
check("delivery ack duplicate deduped", s == 200 and b.get("deduped") is True,
      f"{s} {b}")

s, b = call("POST", "/sidecar/outbox/ack", {"id": 1, "ok": True})
check("outbox ack ok", s == 200 and b.get("acked") is True, f"{s} {b}")

s, b = call("GET", "/sidecar/outbox")
check("outbox pending empty after ack", s == 200 and b == [], f"{s} {b}")

s, b = call("POST", "/sidecar/outbox/ack", {"id": 999, "ok": False})
check("outbox ack unknown 404", s == 404, f"{s} {b}")

# Dead-letter path: ok=false ack also removes from pending (no
# infinite retry); the error is recorded in the JSONL ack record.
s, b = call("POST", "/send/text", {"jid": "bad-jid", "text": "x"})
check("send queued 2", s == 202 and b["id"] == 2, f"{s} {b}")
s, b = call("POST", "/sidecar/outbox/ack",
            {"id": 2, "ok": False, "error": "invalid jid"})
check("outbox dead-letter ack", s == 200, f"{s} {b}")
s, b = call("GET", "/sidecar/outbox")
check("outbox empty after dead-letter", s == 200 and b == [], f"{s} {b}")

s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-3", "event": "message", "jid": "120363@g.us",
             "payload": {"from": "628111@s.whatsapp.net", "text": "lagi"}})
check("event 3 delivery", s == 202 and b.get("delivery_id") == 2, f"{s} {b}")
s, b = call("POST", "/sidecar/deliveries/ack",
            {"id": 2, "ok": False, "attempts": 5, "error": "receiver 502"})
check("delivery dead-letter ack", s == 200, f"{s} {b}")
s, b = call("GET", "/sidecar/deliveries")
check("deliveries empty after dead-letter", s == 200 and b == [], f"{s} {b}")

# Pagination: 60 queued sends -> first page bounded at 50, ack drains.
for i in range(60):
    call("POST", "/send/text", {"jid": "628111@s.whatsapp.net", "text": "x" * 8000})
drained = 0
pages = 0
while True:
    s, b = call("GET", "/sidecar/outbox")
    if not b:
        break
    pages += 1
    check(f"outbox page {pages} bounded", s == 200 and 0 < len(b) <= 50,
          f"{s} len={len(b)}")
    drained += len(b)
    for item in b:
        call("POST", "/sidecar/outbox/ack", {"id": item["id"], "ok": True})
check("outbox backlog fully drains", drained == 60 and pages >= 2,
      f"drained={drained} pages={pages}")
s, b = call("POST", "/send/text", {"jid": "628111@s.whatsapp.net", "text": "y" * 20000})
check("send text too long 400", s == 400, f"{s} {b}")
# Dedupe repair is covered by construction: re-posting evt-3 (event +
# delivery both recorded) dedupes; a delivery-less event repairs.
s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-3", "event": "message", "jid": "120363@g.us",
             "payload": {"text": "lagi"}})
check("event+delivery deduped", s == 200 and b.get("deduped") is True, f"{s} {b}")

# Filtered event is terminal: evt-filtered was filtered under
# events_csv=message; widen config, retransmit with changed payload,
# still deduped with no delivery created.
s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-filtered", "event": "receipt", "jid": "628111@s.whatsapp.net",
             "payload": {"x": 1}})
check("receipt filtered", s == 202 and b.get("delivery") == "filtered", f"{s} {b}")
s, b = call("POST", "/webhook/config",
            {"url": "http://127.0.0.1:3003/api/webhook/gowa", "events_csv": ""})
s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-filtered", "event": "receipt", "jid": "628111@s.whatsapp.net",
             "payload": {"x": 2}})
check("filtered retransmit deduped no repair", s == 200 and b.get("deduped") is True, f"{s} {b}")
s, b = call("GET", "/sidecar/deliveries")
check("no delivery from filtered retransmit", s == 200 and b == [], f"{s} {b}")
s, b = call("POST", "/sidecar/event",
            {"event_id": "evt-big", "event": "message", "jid": "628111@s.whatsapp.net",
             "payload": {"text": "z" * 70000}})
check("oversized payload 400", s == 400, f"{s} {b}")

# Slice 4 input bounds: oversized strings 400 and must not clobber
# stored state; oversized ack error still acks (placeholder stored).
s, b = call("POST", "/send/text", {"jid": "6" * 250 + "@s.whatsapp.net", "text": "x"})
check("send oversized jid 400", s == 400, f"{s} {b}")
s, b = call("POST", "/webhook/config", {"url": "http://127.0.0.1/" + "a" * 2048})
check("webhook oversized url 400", s == 400, f"{s} {b}")
s, b = call("POST", "/webhook/config",
            {"url": "http://127.0.0.1:3003/api/webhook/gowa",
             "events_csv": "message," * 200})
check("webhook oversized events_csv 400", s == 400, f"{s} {b}")
s, b = call("GET", "/webhook/config")
check("webhook config unclobbered", s == 200 and b["events_csv"] == ""
      and b["url"].endswith("/api/webhook/gowa"), f"{s} {b}")
s, b = call("POST", "/sidecar/status", {"connected": True, "jid": "6" * 300})
check("status oversized jid 400", s == 400, f"{s} {b}")
s, b = call("POST", "/sidecar/status",
            {"connected": True, "jid": "6280000000000@s.whatsapp.net",
             "sidecar": "s" * 100})
check("status oversized sidecar 400", s == 400, f"{s} {b}")
s, b = call("GET", "/device/status")
check("status unclobbered", b["jid"].startswith("628000")
      and b["sidecar"] == "fake", f"{b}")
s, b = call("POST", "/send/text", {"jid": "628111@s.whatsapp.net", "text": "ackcap"})
check("send queued ackcap", s == 202 and b["queued"], f"{s} {b}")
ack_id = b["id"]
s, b = call("POST", "/sidecar/outbox/ack",
            {"id": ack_id, "ok": False, "error": "e" * 600})
check("ack oversized error still acks", s == 200 and b.get("acked") is True,
      f"{s} {b}")
s, b = call("GET", "/sidecar/outbox")
check("outbox empty after oversized-error ack", s == 200 and b == [], f"{s} {b}")

print(f"SMOKE PASS {passed} checks")
