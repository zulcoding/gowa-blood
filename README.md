# gowa-blood

Our own GOWA shell in the Blood language, hybrid spike: Blood owns the
REST API, auth, webhook config/signing, dedupe and storage; a sidecar
(Go whatsmeow, decided in [AUDIT.md](AUDIT.md)) owns only the
WhatsApp protocol. Slice 0/1 skeleton (fake sidecar in `smoke.py`) +
slice 2 real sidecar in `sidecar/` (QR pairing + status, no
send/receive yet).

Spike only: Blood 0.0.24 pre-alpha, TLS/crypto unaudited, dummy
token/secret, loopback only. Sacrificial/test number only in later
slices; never Kira, never steal Kira's single webhook, wacall OFF,
live GOWA v9.12.0 + wac untouched. Cutover/deploy/publish = Rizky.

## API (Bearer `GOWA_BLOOD_TOKEN`, default `dummy-token`)

- `GET /healthz` — no auth
- `GET /device/status` — last sidecar-reported connection state
- `POST /send/text {jid, text}` → `202 {id, queued}` (outbox)
- `GET /webhook/config`, `POST /webhook/config {url, events_csv}`
  (empty `events_csv` = all events)
- `GET /webhook/deliveries` — signed delivery intents
  (`signature: sha256=<hmac-sha256 hex>` over exact payload bytes,
  secret `GOWA_BLOOD_WEBHOOK_SECRET`); real HTTP delivery + retry is
  slice 3

Sidecar contract (fake in smoke; real Go whatsmeow in `sidecar/`):

- `POST /sidecar/status {connected, logged_in, jid, sidecar, qr_pending}`
- `POST /sidecar/event {event_id, event, jid, payload}` — deduped by
  `event_id`, filtered by webhook config, delivery intent recorded
  (real sidecar emits these in slice 3)
- `GET /sidecar/outbox` — queued sends (slice 3)

## Sidecar (slice 2)

Go whatsmeow daemon, loopback only (`SIDECAR_LISTEN`, default
`127.0.0.1:18121`), isolated SQLite session store (`SIDECAR_DB`,
default `sidecar-session.db`, mattn cgo driver — modernc pure-Go
compile OOM-killed the build VM).
Reports status to the Blood shell on every connection event + 15s
heartbeat; whatsmeow auto-reconnect handles drops. QR pairing when no
stored session: `GET /qr` / `GET /qr.png` (Bearer token) and PNG file
`SIDECAR_QR_PNG` — **scan with a sacrificial/test number only, never
Kira**. No message send/receive yet, no call features.

```sh
cd sidecar && go build -o gowa-blood-sidecar . && ./gowa-blood-sidecar
```

Storage: append-only JSONL (`GOWA_BLOOD_DATA`, default
`gowa-blood.jsonl`). bsqlite is viable per AUDIT.md and gets its own
probe slice (clock-stopped + hash-key gotchas) before replacing JSONL.
Port `GOWA_BLOOD_PORT` (default 18120).

## Build + smoke (Blood 0.0.24 pinned)

```sh
blood pkg lock
blood check
blood build --release --opt 3 -o gowa-blood
GOWA_BLOOD_DATA=/tmp/gowa-blood.jsonl ./gowa-blood &
python3 smoke.py http://127.0.0.1:18120 dummy-token
```

`smoke.py` plays API client + fake sidecar and verifies the recorded
HMAC signature against Python `hmac`.

Verified 2026-12-27 locally (x86_64, Blood 0.0.24 release tarball,
SHA256 checked): `blood check` ok, release binary 1,100,968 B,
RSS ~2.7 MiB idle, smoke **17/17 pass** (healthz, 401, status before/
after fake sidecar, webhook config + bad-url reject, event accept/
dedupe/filter/400, HMAC verifies, send queue + outbox poll), restart
persistence from JSONL confirmed. CI downloads the same pinned,
checksummed tarball and really compiles + smokes (the upstream
installer tracks HEAD; the release artifact does not).
