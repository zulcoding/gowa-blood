"""Smoke for gowa-blood skeleton + fake sidecar. Stdlib only.

Usage: python3 smoke.py [base_url] [token] [--store PATH]
Acts as: API client, fake whatsmeow sidecar (status/event/outbox poll),
and verifies HMAC-SHA256 signature recorded for webhook delivery.
--store enables on-disk checks; use a disposable store (smoke tests chmod it).
CI always supplies it.
"""
import argparse
import hashlib
import hmac
import json
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("base_url", nargs="?", default="http://127.0.0.1:18120")
parser.add_argument("token", nargs="?", default="dummy-token")
parser.add_argument("--store", type=Path, help="test shell's JSONL file")
scenario = parser.add_mutually_exclusive_group()
scenario.add_argument("--legacy", choices=("url", "events_csv"))
scenario.add_argument("--reject-broad-mode", action="store_true",
                      help="verify the shell rejects appends to a seeded 0644 store")
scenario.add_argument("--fail-sync", type=Path, metavar="COUNT_FILE",
                      help="exercise uncertain writes via the shell's preloaded sync shim")
phase = parser.add_mutually_exclusive_group()
phase.add_argument("--seed", action="store_true", help="create the legacy fixture and exit")
phase.add_argument("--retry", action="store_true", help="check replay after restart")
args = parser.parse_args()
if (args.legacy or args.reject_broad_mode or args.fail_sync) and not args.store:
    parser.error("special smoke scenarios require --store")
if args.seed and not args.legacy:
    parser.error("--seed requires --legacy")
if args.retry and not (args.legacy or args.fail_sync):
    parser.error("--retry requires --legacy or --fail-sync")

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


def check_store_revalidation(*cases):
    # The JSONL is still OS-readable, but replay/poll must reject its mode.
    # Only run against the disposable smoke store.
    before = args.store.read_bytes()
    args.store.chmod(0o644)
    try:
        for name, request, _ in cases:
            result = call(*request)
            check(f"{name} rejects readable 0644 store",
                  result == (500, {"error": "storage read failed"}), str(result))
        check("revalidation failure leaves bytes unchanged", args.store.read_bytes() == before)
        check("revalidation does not chmod store", stat.S_IMODE(args.store.stat().st_mode) == 0o644)
    finally:
        args.store.chmod(0o600)
    for name, request, expected in cases:
        result = call(*request)
        check(f"{name} recovers after chmod 0600", result == expected, str(result))
    check("successful revalidation does not append", args.store.read_bytes() == before)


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
    if not args.retry:
        check_store_revalidation((
            "persisted legacy disposition replay",
            ("POST", "/sidecar/event", {"event_id": pending_id, "event": "message"}),
            (200, {"deduped": True, "delivery": repair_reason}),
        ))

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


def smoke_durable_retry(count_file):
    event_path = "/sidecar/event"
    ack_path = "/sidecar/outbox/ack"
    event = {"event_id": "uncertain-event", "event": "message"}
    restart_event = {"event_id": "uncertain-restart", "event": "message"}
    ack = {"id": 1, "ok": True}
    event_ok = (200, {"deduped": True, "delivery": "no_webhook_configured"})
    ack_ok = (200, {"acked": True, "deduped": True})
    append_failure = (500, {"error": "storage write failed"})
    replay_failure = (500, {"error": "storage sync failed"})

    def post(name, path, body, expected):
        actual = call("POST", path, body)
        check(name, actual == expected, f"got {actual}, expected {expected}")

    def arm(scope):
        count_file.write_text(f"1 {scope}\n", encoding="ascii")

    def consumed(scope):
        check(f"injected {scope} sync failure consumed",
              count_file.read_text(encoding="ascii") == f"0 {scope}\n")

    def one_record(kind, field, identity):
        rows = [r for r in stored_rows() if r["kind"] == kind and r.get(field) == identity]
        check(f"one visible {kind} record for {identity}", len(rows) == 1, f"got {len(rows)}")
        return rows[0]

    def recover(path, body, expected):
        before = args.store.read_bytes()
        post("retry succeeds after failure exhausted", path, body, expected)
        check("retry does not rewrite or append", args.store.read_bytes() == before)

    if args.retry:
        one_record("event", "event_id", restart_event["event_id"])
        one_record("outbox_ack", "id", ack["id"])
        before = args.store.read_bytes()
        check("directory sync fault armed before restart",
              count_file.read_text(encoding="ascii") == "1 dir\n")
        post("event replay after restart must sync parent", event_path, restart_event,
             replay_failure)
        consumed("dir")
        recover(event_path, restart_event, event_ok)

        arm("file")
        post("ack replay after restart must sync file", ack_path, ack, replay_failure)
        consumed("file")
        recover(ack_path, ack, ack_ok)
        check("failed and recovered replays leave store unchanged", args.store.read_bytes() == before)
        return

    check("fault test starts without a store", not args.store.exists())
    arm("file")
    post("uncertain event append fails (LD_PRELOAD must intercept sync)",
         event_path, event, append_failure)
    consumed("file")
    check("only the uncertain event row is stored", len(stored_rows()) == 1)
    row = one_record("event", "event_id", event["event_id"])
    check("uncertain terminal disposition is visible", row["disposition"] == "no_webhook_configured")
    recover(event_path, event, event_ok)

    for mode in ("dir-einval", "dir-enotsup"):
        unsupported_event = {"event_id": f"uncertain-{mode}", "event": "message"}
        arm(mode)
        post(f"fresh append rejects unsupported parent flush ({mode})",
             event_path, unsupported_event, append_failure)
        consumed(mode)
        one_record("event", "event_id", unsupported_event["event_id"])
        recover(event_path, unsupported_event, event_ok)

    post("seed an outbox item", "/send/text", {"jid": "test@s.whatsapp.net", "text": "seed"},
         (202, {"id": 1, "queued": True}))
    arm("dir")
    post("uncertain ack append fails on parent sync", ack_path, ack, append_failure)
    consumed("dir")
    row = one_record("outbox_ack", "id", ack["id"])
    check("uncertain ack outcome is visible", row["ok"] is True)
    recover(ack_path, ack, ack_ok)

    # Leave a different event uncertain until the shell has been restarted.
    arm("file")
    post("leave event uncertain for restart", event_path, restart_event, append_failure)
    consumed("file")
    one_record("event", "event_id", restart_event["event_id"])


if args.fail_sync:
    smoke_durable_retry(args.fail_sync)
    print(f"SMOKE PASS durable retry {'restart' if args.retry else 'initial'}: {passed} checks")
    sys.exit(0)

if args.legacy:
    smoke_legacy(args.legacy)
    if not args.seed:
        label = "restart" if args.retry else "migration"
        print(f"SMOKE PASS legacy {args.legacy} {label}: {passed} checks")
    sys.exit(0)

if args.reject_broad_mode:
    before = args.store.read_bytes()
    check("nonempty 0644 store fixture", bool(before) and stat.S_IMODE(args.store.stat().st_mode) == 0o644)
    s, b = call("POST", "/send/text", {"jid": "628111@s.whatsapp.net", "text": "must not append"})
    check("append to 0644 store rejected", (s, b) == (500, {"error": "storage read failed"}), f"{s} {b}")
    check("0644 store bytes unchanged", args.store.read_bytes() == before)
    check("0644 store not chmodded", stat.S_IMODE(args.store.stat().st_mode) == 0o644)
    print(f"SMOKE PASS broad store mode: {passed} checks")
    sys.exit(0)

s, b = call("GET", "/healthz", token=None)
check("healthz no auth", s == 200 and b.get("service") == "gowa-blood", f"{s} {b}")

s, b = call("GET", "/device/status", token="wrong")
check("401 wrong token", s == 401, f"{s} {b}")

s, b = call("GET", "/device/status")
check("status before sidecar", s == 200 and b["connected"] is False, f"{s} {b}")

for path in ("/sidecar/outbox", "/sidecar/deliveries"):
    s, b = call("GET", path)
    check(f"{path} empty before first append", (s, b) == (200, []), f"{s} {b}")
if args.store:
    check("fresh store absent before first append", not args.store.exists())

# No-webhook disposition is observable even when the initial reply is lost.
no_webhook_event = {"event_id": "evt-no-config", "event": "message"}
s, b = call("POST", "/sidecar/event", no_webhook_event)
check("no webhook reports terminal acceptance",
      (s, b) == (202, {"accepted": True, "delivery": "no_webhook_configured"}), f"{s} {b}")
if args.store:
    check("fresh store created 0600", stat.S_IMODE(args.store.stat().st_mode) == 0o600)
else:
    print("NOT RUN: fresh store mode check (pass --store PATH)")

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
message_event = {"event_id": "evt-1", "event": "message", "jid": "120363@g.us", "payload": payload}
s, b = call("POST", "/sidecar/event", message_event)
check("event accepted + delivery", s == 202 and b.get("delivery_id") == 1, f"{s} {b}")

s, b = call("POST", "/sidecar/event", message_event)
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
pending_outbox = b

# Slice 3 pending/ack contract (fake sidecar): pending carries exact
# payload + signature; ack removes from pending; unknown id 404;
# duplicate ack idempotent; missing ok 400 (never silently false).
s, b = call("GET", "/sidecar/deliveries")
check("delivery pending with payload", s == 200 and len(b) == 1
      and b[0]["payload"]["text"] == "halo"
      and b[0]["signature"].startswith("sha256="), f"{s} {b}")

if args.store:
    check_store_revalidation(
        ("event dedupe", ("POST", "/sidecar/event", message_event), (200, {"deduped": True})),
        ("terminal event replay", ("POST", "/sidecar/event", no_webhook_event),
         (200, {"deduped": True, "delivery": "no_webhook_configured"})),
        ("pending outbox", ("GET", "/sidecar/outbox"), (200, pending_outbox)),
        ("pending delivery", ("GET", "/sidecar/deliveries"), (200, b)),
    )
else:
    print("NOT RUN: store revalidation checks (pass --store PATH)")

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

if args.store:
    ack_body = {"id": 1, "ok": True}
    deduped_ack = (200, {"acked": True, "deduped": True})
    check_store_revalidation(
        ("delivery ack replay", ("POST", "/sidecar/deliveries/ack", ack_body), deduped_ack),
        ("outbox ack replay", ("POST", "/sidecar/outbox/ack", ack_body), deduped_ack),
    )

s, b = call("POST", "/sidecar/outbox/ack", {"id": 999, "ok": False})
check("outbox ack unknown 404", s == 404, f"{s} {b}")

send_two = {"jid": "bad-jid", "text": "x"}
event_three = {"event_id": "evt-3", "event": "message", "jid": "120363@g.us",
               "payload": {"from": "628111@s.whatsapp.net", "text": "lagi"}}
if args.store:
    # ID 1 is already acked in each queue and a message webhook is set.
    # CI runs unprivileged: 0200 blocks reads there even if root can bypass it.
    before = args.store.read_bytes()
    args.store.chmod(0o200)
    try:
        for request in (
            ("POST", "/send/text", send_two),
            ("POST", "/sidecar/event", event_three),
            ("POST", "/sidecar/status", {"connected": False}),
            ("POST", "/webhook/config", {"url": "http://127.0.0.1:3003/changed"}),
            ("POST", "/sidecar/outbox/ack", {"id": 1, "ok": True}),
            ("POST", "/sidecar/deliveries/ack", {"id": 1, "ok": True}),
            ("GET", "/device/status"),
            ("GET", "/webhook/config"),
            ("GET", "/webhook/deliveries"),
            ("GET", "/sidecar/outbox"),
            ("GET", "/sidecar/deliveries"),
        ):
            result = call(*request)
            check(f"{' '.join(request[:2])} rejects 0200 store",
                  result == (500, {"error": "storage read failed"}), str(result))
        check("0200 store not chmodded", stat.S_IMODE(args.store.stat().st_mode) == 0o200)
    finally:
        args.store.chmod(0o600)
    check("0200 store bytes unchanged", args.store.read_bytes() == before)
else:
    print("NOT RUN: write-only store checks (pass --store PATH)")

# Retry the same send and event after restoring 0600. Neither can be
# suppressed by the old ID 1 ack or by a terminal no-webhook disposition.
s, b = call("POST", "/send/text", send_two)
check("send queued 2", s == 202 and b["id"] == 2, f"{s} {b}")
s, b = call("GET", "/sidecar/outbox")
check("outbox ID 2 pending", (s, b) == (200, [{"kind": "outbox", "id": 2, **send_two}]), f"{s} {b}")
s, b = call("POST", "/sidecar/event", event_three)
check("event 3 delivery", s == 202 and b.get("delivery_id") == 2, f"{s} {b}")
s, b = call("GET", "/sidecar/deliveries")
check("delivery ID 2 pending with configured URL", s == 200 and len(b) == 1
      and b[0]["id"] == 2 and b[0]["event_id"] == event_three["event_id"]
      and b[0]["url"] == "http://127.0.0.1:3003/api/webhook/gowa", f"{s} {b}")

# Dead-letter path: ok=false ack also removes from pending (no
# infinite retry); the error is recorded in the JSONL ack record.
s, b = call("POST", "/sidecar/outbox/ack",
            {"id": 2, "ok": False, "error": "invalid jid"})
check("outbox dead-letter ack", s == 200, f"{s} {b}")
s, b = call("GET", "/sidecar/outbox")
check("outbox empty after dead-letter", s == 200 and b == [], f"{s} {b}")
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
