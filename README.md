# gowa-blood

Our own GOWA shell in the Blood language, hybrid spike: Blood owns the
REST API, auth, webhook config/signing, dedupe and storage; a sidecar
(Go whatsmeow, decided in [AUDIT.md](AUDIT.md)) owns the WhatsApp
protocol and outbound HTTP delivery (Blood TLS unaudited). Slice 0/1
skeleton (fake sidecar in `smoke.py`), slice 2 real sidecar (QR
pairing + status), slice 3 send/receive + webhook delivery (below).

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
- `GET /webhook/deliveries` — all signed delivery records
  (`signature: sha256=<hmac-sha256 hex>` over exact payload bytes,
  secret `GOWA_BLOOD_WEBHOOK_SECRET`)

Sidecar contract (fake in smoke; real Go whatsmeow in `sidecar/`):

- `POST /sidecar/status {connected, logged_in, jid, sidecar, qr_pending}`
- `POST /sidecar/event {event_id, event, jid, payload}` — deduped by
  `event_id`, filtered by webhook config, delivery intent recorded
  with exact payload bytes + signature + url
- `GET /sidecar/outbox` — pending queued sends (no ack record yet)
- `POST /sidecar/outbox/ack {id, ok, error?}` — send result
- `GET /sidecar/deliveries` — pending deliveries for the worker
- `POST /sidecar/deliveries/ack {id, ok, attempts?, error?}`

Ack contract: unknown id → 404, missing/non-bool `ok` → 400,
duplicate ack → 200 `deduped` (idempotent) after syncing the store.
Acked items leave the pending lists and stay acked across restart
(JSONL ack records).

Input bounds (slice 4): new records cap stored strings — send/status
`jid` ≤256 B, `text` ≤16384 B, webhook `url` ≤2048 B, `events_csv`
≤1024 B, status `sidecar` ≤64 B, event `event_id` ≤512 B / `event`
≤128 B / `payload` ≤65536 B; oversized → 400 and stored state is not
clobbered. Ack `error` >512 B is stored as `error truncated (too long)`
instead of rejected, avoiding a poison ack retry loop (the real sidecar
already caps its errors at 300 B).

Pre-slice-4 JSONL is not rewritten. If the latest persisted webhook
config exceeds either cap, `/sidecar/event` records the new event with
an empty webhook snapshot and terminal disposition
`legacy_webhook_config_oversized`; it returns `202` with `accepted: true`
and the reason in `delivery`. No delivery is created. To resume delivery
of **new** events, replace the config with a bounded one via
`POST /webhook/config`; `GET /webhook/config` still shows the stored config.

If a previously recorded `pending_delivery` event has no delivery and
its original URL exceeds 2048 B, retry appends a terminal
`event_disposition` (`legacy_webhook_url_oversized`) keyed by the original
`event_id`, without rewriting or truncating the URL or creating a delivery.
It returns `200` with `deduped: true` and that reason in `delivery`.
Terminal reasons (including `filtered` and `no_webhook_configured`) are
returned on later retries, even after config replacement or restart.
Already-recorded deliveries are not changed.

The Go sidecar records terminal non-delivery outcomes under
`${SIDECAR_SPOOL}.blocked/` (default `sidecar-spool.jsonl.blocked/`),
one private JSON file per event ID. Each file contains only the exact
`event_id` and a bounded `reason`; unknown reasons are recorded as
`unknown_terminal_disposition` rather than copying shell text. The
worker logs the reason and record path, not the ID, URL or payload.
It fsyncs the record and directories before removing the spool item.
If recording fails, the item stays spooled and the worker logs the
failure. A recorded identity is not POSTed again, even after restart.

To recover, inspect the private blocked file and correlate `event_id`
with the Blood JSONL. Replace an oversized/missing config or correct the
filter to restore delivery for **new** events. Blocked events are not
requeued automatically; if a missed event must be delivered, reconcile
it manually with the receiver. Keep blocked files for dedupe and audit;
deleting one is not a replay mechanism. Treat these files as sensitive:
event IDs can contain WhatsApp identifiers.

## Sidecar (slice 2 + 3)

Go whatsmeow daemon, loopback only (`SIDECAR_LISTEN`, default
`127.0.0.1:18121`), isolated SQLite session store (`SIDECAR_DB`,
default `sidecar-session.db`, mattn cgo driver — modernc pure-Go
compile OOM-killed the build VM).
Reports status to the Blood shell on every connection event + 15s
heartbeat; a supervisor owns reconnect (fresh client per attempt).
QR pairing when no
stored session: `GET /qr` / `GET /qr.png` (Bearer token) and PNG file
`SIDECAR_QR_PNG` — **scan with a sacrificial/test number only, never
Kira**. No call features.

Slice 3 workers (`sidecar/workers.go`, poll every 2s):

- **Webhook delivery**: POSTs the exact recorded payload bytes to the
  configured URL with `X-Hub-Signature-256: sha256=…`,
  `X-Gowa-Delivery-Id`, JSON content type; max 5 attempts, exponential
  backoff (1s→30s cap), 10s/attempt timeout, redirects never followed
  (3xx = failure), response body capped/discarded. Final failure acks
  `ok=false` (dead-letter, no infinite retry). SSRF guard: http/https
  only, no URL credentials, metadata hostnames and link-local/metadata
  IPs blocked at validation and at dial time (resolved IPs checked);
  loopback/private receivers are allowed because the URL is
  operator-configured in this spike — do not expose webhook config to
  untrusted input.
- **Outbox send**: only while the current-generation client is
  connected + logged in; JID validated (`s.whatsapp.net`/`g.us`/`lid`),
  invalid JID / empty text ack `ok=false` final, transient disconnect
  leaves the item pending.
- **Receive**: incoming `events.Message` → `POST /sidecar/event`
  (`event_id=wa:<chat>:<sender>:<id>`, text/caption only, no media
  download); own messages, status/broadcast and history-sync replays
  ignored.

Semantics are **at-least-once**: a crash or ack failure after a
successful POST/send redelivers/resends next poll — receivers dedupe
on `X-Gowa-Delivery-Id` / `event_id`. Payloads, message text, tokens
and secrets are never logged.

```sh
cd sidecar && go build -o gowa-blood-sidecar . && ./gowa-blood-sidecar
```

Storage: append-only JSONL (`GOWA_BLOOD_DATA`, default
`gowa-blood.jsonl`). The store must be a regular file with mode exactly
`0600` (owner read/write, no other permissions or special bits). A
missing store is treated as empty; a non-private or unreadable store
returns HTTP `500` on storage-backed routes, including informational
GETs, rather than resetting IDs, ignoring config, or reporting an empty
queue. An append requests creation mode `0600`, subject to umask. If
umask removes either owner bit, the first append fails without writing
JSONL bytes and may leave a narrower file that subsequent requests reject.
The shell does not chmod files automatically. Stop the shell, verify the
path is the intended regular file, run `chmod 600 -- "$store"`, then
restart with a umask that preserves owner read/write (e.g. `022`). Keep
the store in an operator-controlled directory; permission checks cannot
undo earlier exposure.

Appends, deduped event and ACK replies, and worker polls of an existing
store require a successful sync and close of both the file and its
parent directory. Unsupported parent flushes (`EINVAL` or `ENOTSUP`)
fail closed too. A storage `500` after an event or ACK POST does not
imply rollback: bytes may already be readable. Retry the same ID on the
same endpoint; a deduped reply still requires a successful sync. Status,
webhook config and delivery-history GETs validate and read the store but
do not perform this sync.

bsqlite is viable per AUDIT.md and gets its own probe slice
(clock-stopped + hash-key gotchas) before replacing JSONL.
Port `GOWA_BLOOD_PORT` (default 18120).

## Build + smoke (Blood 0.0.24 pinned)

```sh
blood pkg lock
blood check
blood build --release --opt 3 -o gowa-blood
store_dir=$(mktemp -d)
GOWA_BLOOD_DATA="$store_dir/fresh.jsonl" ./gowa-blood &
pid=$!
# Wait for /healthz before running smoke.
python3 smoke.py --store "$store_dir/fresh.jsonl"
kill "$pid"
```

`smoke.py` plays API client + fake sidecar and verifies the recorded
HMAC signature against Python `hmac`. CI also checks the persisted ack
placeholder and absence of the original error, checks fresh `0600`
creation under umask `022`, and checks `0644` append rejection without
mutation. The fresh-store smoke also tests `0644` rejection for event and
ack replays and worker polls. With ID 1 already acked in both queues and a
webhook configured, `0200` makes storage-backed routes return `500`
without changing bytes. Restoring `0600` lets the same send and event
produce pending ID 2 records using the existing state. The unprivileged
CI run covers the OS-level write-only case; a local root run can bypass OS
read permissions and only checks the application's mode guard. CI also
runs separate seeded legacy config cases (oversized URL or filter),
including terminal dedupe across restart and a bounded snapshot repair
control. CI repairs legacy fixture permissions with `chmod 600` before
starting the shell.

A Linux test-only `LD_PRELOAD` shim injects file and parent sync errors.
Smoke checks that a failed event or ACK append can leave one visible
record, that replay still fails after restart while sync is faulted,
and that retry recovers without a second append. It also checks that
appends fail closed on unsupported parent flushes. This is sync-error
injection, not a crash or power-loss test.

Verified 2026-12-27 locally (slice 0–2, x86_64, Blood 0.0.24 release
tarball, SHA256 checked): `blood check` ok, release binary
1,100,968 B, RSS ~2.7 MiB idle, smoke **17/17 pass**, restart
persistence from JSONL confirmed. Slice 3 extends smoke with the
pending/ack contract and adds Go worker tests (delivery
signature/exact bytes, retry, dead-letter, SSRF block, redirect
refusal, outbox invalid-JID/disconnected/transient, message emit);
slice 3 is verified by CI at the PR head only (blood check/build +
smoke + `go vet`/`go test`/`go build`), not by a live WhatsApp
session — pairing/send/receive on a sacrificial number is still
unproven. CI downloads the same pinned, checksummed tarball and
really compiles + smokes (the upstream installer tracks HEAD; the
release artifact does not).
