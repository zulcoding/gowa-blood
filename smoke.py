"""Smoke for gowa-blood skeleton + fake sidecar. Stdlib only.

Usage: python3 smoke.py [base_url] [token] [--store PATH]
Acts as: API client, fake whatsmeow sidecar (status/event/outbox poll),
and verifies HMAC-SHA256 signature recorded for webhook delivery.
--store enables on-disk checks; CI always supplies it.
"""
import argparse
import hashlib
import hmac
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("base_url", nargs="?", default="http://127.0.0.1:18120")
parser.add_argument("token", nargs="?", default="dummy-token")
parser.add_argument("--store", type=Path, help="test shell's JSONL file")
parser.add_argument("--legacy", choices=("url", "events_csv"))
phase = parser.add_mutually_exclusive_group()
phase.add_argument("--seed", action="store_true", help="create the legacy fixture and exit")
phase.add_argument("--retry", action="store_true", help="check terminal replay after restart")
args = parser.parse_args()
if (args.legacy and not args.store) or ((args.seed or args.retry) and not args.legacy):
    parser.error("--legacy requires --store; --seed/--retry require --legacy")

BASE = args.base_url
TOKEN = args.token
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


def stored_rows():
    return [json.loads(line) for line in args.store.read_text(encoding="utf-8").splitlines()]


def smoke_legacy(case):
    url = "http://127.0.0.1:3003/api/webhook/gowa"
    long_url = url + "/" + "x" * (2048 - len(url))  # exactly 2049 ASCII bytes
    long_events = "message," + "x" * 1017  # 1025 bytes, still matches message
    config_reason = "legacy_webhook_config_oversized"
    repair_reason = "legacy_webhook_url_oversized"
    new_id = "legacy-config-event"
    pending_id = "legacy-pending"
    control_id = "legacy-repairable"
    rows = [
        {"kind": "webhook_config", "url": long_url if case == "url" else url,
         "events_csv": long_events if case == "events_csv" else "message"},
        {"kind": "event", "event_id": pending_id, "event": "message", "jid": "test",
         "disposition": "pending_delivery", "webhook_url": long_url, "payload": {"original": 1}},
        {"kind": "event", "event_id": control_id, "event": "message", "jid": "test",
         "disposition": "pending_delivery", "webhook_url": url + "/original",
         "payload": {"original": 2}},
    ]
    seed = "".join(json.dumps(row) + "\n" for row in rows).encode("utf-8")
    if args.seed:
        with args.store.open("xb") as fixture:
            fixture.write(seed)
        return
    check("legacy fixture bytes intact", args.store.read_bytes().startswith(seed))

    def post_event(event_id, event="message"):
        return call("POST", "/sidecar/event", {"event_id": event_id, "event": event,
                                              "payload": {"retry": True}})

    if not args.retry:
        s, b = post_event(new_id)
        check("legacy config reports terminal acceptance",
              (s, b) == (202, {"accepted": True, "delivery": config_reason}), f"{s} {b}")
        s, b = post_event(pending_id, "receipt")
        check("legacy repair reports terminal dedupe",
              (s, b) == (200, {"deduped": True, "delivery": repair_reason}), f"{s} {b}")
        s, b = call("GET", "/sidecar/deliveries")
        check("no legacy delivery pending", (s, b) == (200, []), f"{s} {b}")
        check("no legacy delivery stored", not any(r["kind"] == "delivery" for r in stored_rows()))
        check("legacy fixture bytes unchanged", args.store.read_bytes().startswith(seed))

        s, b = call("POST", "/webhook/config", {"url": url, "events_csv": "message"})
        check("bounded replacement config accepted", (s, b) == (200, {"url": url, "events_csv": "message"}))
        s, b = post_event(control_id, "receipt")
        check("bounded legacy snapshot still repairs", (s, b) == (202, {"accepted": True,
              "delivery_id": 1, "repaired": True}), f"{s} {b}")
        s, b = post_event("legacy-fresh")
        check("new identity delivers after config replacement",
              (s, b) == (202, {"accepted": True, "delivery_id": 2}), f"{s} {b}")

    before = args.store.read_bytes()
    for event_id, reason in ((new_id, config_reason), (pending_id, repair_reason)):
        s, b = post_event(event_id)
        check(f"{event_id} remains terminal after config replacement",
              (s, b) == (200, {"deduped": True, "delivery": reason}), f"{s} {b}")
    check("terminal dedupe does not append", args.store.read_bytes() == before)

    records = stored_rows()
    check("legacy event identity preserved", [r for r in records if r["kind"] == "event"
          and r.get("event_id") == pending_id] == [rows[1]])
    check("legacy repair disposition persisted once", [r for r in records
          if r["kind"] == "event_disposition"] == [
              {"kind": "event_disposition", "event_id": pending_id, "disposition": repair_reason}
          ])
    check("legacy config disposition persisted without copying URL", [r for r in records
          if r["kind"] == "event" and r.get("event_id") == new_id] == [
              {"kind": "event", "event_id": new_id, "event": "message", "jid": "",
               "disposition": config_reason, "webhook_url": "", "payload": {"retry": True}}
          ])
    deliveries = [r for r in records if r["kind"] == "delivery"]
    check("only bounded deliveries stored", [(r["event_id"], r["event"], r["url"], r["payload"])
          for r in deliveries] == [(control_id, "message", url + "/original", {"original": 2}),
                                    ("legacy-fresh", "message", url, {"retry": True})])


if args.legacy:
    smoke_legacy(args.legacy)
    if not args.seed:
        label = "restart" if args.retry else "migration"
        print(f"SMOKE PASS legacy {args.legacy} {label}: {passed} checks")
    sys.exit(0)

s, b = call("GET", "/healthz", token=None)
check("healthz no auth", s == 200 and b.get("service") == "gowa-blood", f"{s} {b}")

s, b = call("GET", "/device/status", token="wrong")
check("401 wrong token", s == 401, f"{s} {b}")

s, b = call("GET", "/device/status")
check("status before sidecar", s == 200 and b["connected"] is False, f"{s} {b}")

# No-webhook disposition is observable even when the initial reply is lost.
no_webhook_event = {"event_id": "evt-no-config", "event": "message"}
s, b = call("POST", "/sidecar/event", no_webhook_event)
check("no webhook reports terminal acceptance",
      (s, b) == (202, {"accepted": True, "delivery": "no_webhook_configured"}), f"{s} {b}")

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
s, b = call("POST", "/sidecar/event", no_webhook_event)
check("no webhook terminal reason survives config replacement",
      (s, b) == (200, {"deduped": True, "delivery": "no_webhook_configured"}), f"{s} {b}")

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
check("filtered retransmit deduped with terminal reason",
      (s, b) == (200, {"deduped": True, "delivery": "filtered"}), f"{s} {b}")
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
original_error = "e" * 600
s, b = call("POST", "/sidecar/outbox/ack",
            {"id": ack_id, "ok": False, "error": original_error})
check("ack oversized error still acks", s == 200 and b.get("acked") is True,
      f"{s} {b}")
s, b = call("GET", "/sidecar/outbox")
check("outbox empty after oversized-error ack", s == 200 and b == [], f"{s} {b}")
if args.store:
    acks = [r for r in stored_rows() if r["kind"] == "outbox_ack" and r["id"] == ack_id]
    check("oversized-error ack placeholder persisted", acks == [
        {"kind": "outbox_ack", "id": ack_id, "ok": False, "attempts": 0,
         "error": "error truncated (too long)"}
    ])
    check("original 600-byte error absent from JSONL", original_error.encode() not in args.store.read_bytes())
else:
    print("NOT RUN: persisted ack checks (pass --store PATH)")

print(f"SMOKE PASS {passed} checks")
