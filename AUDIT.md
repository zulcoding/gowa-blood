# Slice 0 audit — GOWA Blood hybrid (2026-12-27)

Checked against `anomalyco/blood` **v0.0.24** (published 2026-12-26) via
GitHub API file reads at tag `v0.0.24`, plus local toolchain
`blood-0.0.24-linux-x86_64.tar.gz` (SHA256 verified against release
`SHA256SUMS.txt`: `e17a8736…eda94` OK). Plan: `~/workspace/whatsapp-digest/gowa-blood-plan-2026-12-27.md`.

## (a) Blood primitives

### pkg/http WebSocket client — EXISTS (sans-IO core + conn driver)
- `pkg/http/websocket.blood`: RFC 6455 handshake/frame helpers
  (`websocket_accept_key`, `ws_encode_frame`, `ws_decode_frame` with
  `WsFrame`/`WsDecoded`), explicitly "No sockets, timers or unsafe code".
- `pkg/http/client/ws_client.blood`: `WsClient`/`WsConn` with
  `WsClient.connect(host, path, nonce, …)`, `receive(bytes, mut events)`,
  `WsEvent.Opened`, `WsPhase.Open`; deterministic unit/split-byte/rejection/
  loopback tests in `pkg/http/ws_client_tests.blood`.
- Verdict: a pure-Blood protocol client would not need to write WS framing,
  but the client core is byte-fed (sans-IO style) — socket/TLS driving,
  ping/pong policy, reconnect are ours to wire. Hybrid does not need it.

### std.crypto — most Noise/Signal primitives present, unaudited
Present at v0.0.24 (`std/crypto/`): `x25519` (+`x25519_shared` failing on
low-order points), `aes_gcm` (`AesGcmKey`), `hkdf_sha256/384/512`
extract+expand, `hmac_sha256/384/512` + verify, `sha256/512`, `sha1`
(legacy), `chacha20_poly1305`, `ed25519`, `argon2`, `scrypt`, `pbkdf2`,
`blake2b/s`, `sha3`. CI checks: BINSEC/Rel, ctgrind, Wycheproof (with
documented gaps; arm64 only static udiv/sdiv check). README warning stands:
**early pre-alpha, unaudited, do not use in production**, APIs will change.
Gaps for a pure-Blood WhatsApp client (code search at v0.0.24, 0 hits):
- **AES-CBC**: AES core (`aes.blood`) is package-internal backing for GCM;
  no public CBC mode — WhatsApp media crypto needs AES-256-CBC + HKDF.
- **XEdDSA**: Signal identity signing is X25519-key EdDSA-style; only plain
  `ed25519` exists, XEdDSA sign/verify would be new code.
- **Noise protocol, double ratchet, sender keys, LTHash app-state,
  binary-node codec, protobuf**: none exist; all new, security-critical.
Verdict: primitives make pure-Blood *possible later*, not safe/cheap now.
Hybrid stays. HMAC-SHA256 (webhook signing) is present and used in the
skeleton, verified against Python `hmac` in smoke.

### bsqlite — real engine, viable, with sharp edges
`pkg/bsqlite` is a pure-Blood SQLite 3 reader + transaction engine + WAL
writer: typed `?` binding (values never interpolated), `Database.open`
(reader) / `open_rw` / `open_writer`, prepare/bind/step, savepoints,
FK/triggers/views/FTS5, WAL durability controls, C ABI + Wasm snapshot.
Sharp edges that matter for us:
- **Clock stopped by default** at 2026-12-15 16:00 UTC until
  `db.set_clock_wall_ns(...)` — SQL `now`/defaults silently wrong if missed.
- Writer admission checks; rollback-mode writer = exclusive lease;
  WAL frame limit 262,144 frames/commit generation.
- Default constructors retain all-zero hash key (HashDoS) unless
  `*_with_key` + `std.sys.Random` key for untrusted data.
- No `WITH RECURSIVE`, `RIGHT/FULL JOIN`, `ATTACH`, `EXPLAIN`.
Verdict: viable for slice 1+ storage (dedupe/outbox/deliveries with real
indexes beat JSONL O(file) scans), but skeleton ships JSONL first (proven
in mailbox-blood) and bsqlite gets its own probe slice with the clock/key
gotchas handled explicitly. Do not share the file with C SQLite writers
until interop (`oracle/acid.sh`) is run by us.

## (b) Sidecar choice: Go whatsmeow vs whatsapp-rust

| | tulir/whatsmeow (Go) | oxidezap/whatsapp-rust |
|---|---|---|
| Stars / forks / pushed (2026-12-27) | 8,192 / 1,378 / 2026-12-22 | 1,286 / 242 / 2026-12-27 |
| Created / open issues | 2021-10-06 / 161 | 2025-07-01 / 7 |
| License | MPL-2.0 | MIT |
| Releases | no GitHub releases (pin commit) | v0.7.0 Aug, v0.8.0 Nov, v0.9.0 2026-12-18, breaking releases |
| Maturity | Powers mautrix-whatsapp + Beeper WhatsApp bridge in production for years (maintainer is a Beeper engineer); also the stack under GOWA v9.12.0 we already run for Kira | ~1.5y old, very active (809 PRs in ~4 months), used by ZapFast desktop (5,300+ stars), Oxidezap client, ESP32 client, and the WASM bridge Baileys 7.0 depends on; still pre-1.0, single dominant contributor, no Beeper-scale production pedigree, mobile registration explicitly unverified in production |
| Bus factor | Solo maintainer, pre-1.0 breaking changes | Single dominant contributor, pre-1.0 breaking changes |
| Features vs wac needs | QR/pairing, receive+history sync, send text/media, groups, mentions — all proven in our prod | QR/pairing, E2E DM/group, media, history sync, groups/newsletters, even calls (we must keep calls OFF) |
| Runtime cost | Go binary, ~25 MB RSS (their comparison) | ~9 MB RSS claimed; Tokio + SQLite defaults |
| Risk | MPL-2.0 file-level copyleft (fine: unmodified lib, own code separate); Go GC | Younger Signal engine rewrite (sans-IO, reads old records); breaking API churn; smaller user base to surface ban/restriction edge cases |

**Decision: Go whatsmeow sidecar for the spike.** Reasons: (1) it is the
exact protocol stack already trusted with Kira — shadow comparison vs
GOWA v9.12.0 then isolates *our shell* as the only variable; (2) wac needs
are narrow and all proven there; (3) whatsapp-rust's advantages (RSS,
MIT, sans-IO core, whatspec) matter for a later pure/FFI track, not for
proving the shell. Revisit whatsapp-rust at slice 4 shadow results or if
Go sidecar RSS/ops hurts; whatspec is the spec source if pure-Blood ever
starts. FFI into Blood is rejected for now: Blood FFI + unaudited crypto
boundary adds risk with zero wac benefit over a process boundary.
Reliability verdict (Rizky asked 2026-12-27): whatsapp-rust is credible
and fast-moving but **not yet as proven as whatsmeow** — no multi-year
production bridge pedigree. If Rust is ever proposed for the sidecar, it
must first pass a reconnect/long-run soak on a sacrificial number
(≥7 days, forced disconnects, history-sync completeness vs whatsmeow)
before touching anything Kira-adjacent.

Transport Blood↔sidecar: loopback HTTP/JSON (skeleton contract below).
Unix socket/stdio can replace it later without changing message shapes;
loopback HTTP is what both Go and Rust do trivially and what smoke tests
already prove. Bind 127.0.0.1 only, shared dummy token in spike.

## (c) Skeleton contract (this repo, fake sidecar in smoke.py)

Blood REST (Bearer token, dummy in spike):
- `GET /healthz` (no auth), `GET /device/status`
- `POST /send/text {jid,text}` → `202 {id,queued}` (outbox record)
- `GET|POST /webhook/config {url,events_csv}` (empty csv = all events)
- `GET /webhook/deliveries` (signed delivery intents; real POST = slice 3)
Sidecar contract (fake in smoke, Go whatsmeow in slice 2):
- `POST /sidecar/status {connected,logged_in,jid}`
- `POST /sidecar/event {event_id,event,jid,payload}` → dedupe by
  `event_id`, event filter, HMAC-SHA256 `sha256=<hex>` over exact payload
  bytes recorded with the delivery intent
- `GET /sidecar/outbox` → queued sends for the sidecar to execute

## Gates (unchanged)
Sacrificial/test number only; never Kira, never steal Kira's single
webhook; wacall OFF, no call features; dummy tokens, no prod secrets;
live GOWA v9.12.0 + wac untouched; shadow only with separate number;
cutover/deploy/publish = Rizky; review gate 95, Dot+Gemini, Gemini final.

## Slice 3 addendum (2026-12-28)

Webhook delivery + retry, outbox send execution and incoming-message
emit implemented in the Go sidecar (`sidecar/workers.go`), not Blood:
Blood TLS is unaudited, Go owns outbound HTTPS. Blood records the
exact payload bytes + HMAC signature + URL; the sidecar POSTs those
bytes unchanged (signature stays valid), bounded attempts/backoff,
no redirect following, metadata/link-local SSRF block at validate +
dial time (loopback/private allowed: operator-configured spike URL).
Pending = no ack record in JSONL; ack unknown-id 404, duplicate
idempotent, `ok` must be explicit bool. At-least-once semantics
documented in README. Verified by CI at exact PR head (blood
check/build + extended smoke + go vet/test/build with httptest fake
shell/receiver); live pairing/send/receive on a sacrificial number
remains unproven. Gates unchanged: never Kira, wacall OFF, live
GOWA/wac untouched, cutover/deploy/publish = Rizky.

## Slice 4 addendum (2026-12-28)

Input-bounds hardening in the Blood shell: caps on every previously
unbounded stored string (send/status jid, webhook url/events_csv,
status sidecar name), oversized → 400 without clobbering stored
config/status; ack error >512 B stored as a placeholder rather than
rejected (poison-ack avoidance; sidecar truncates to 300 already).
Smoke covers each cap, unclobbered state, and the persisted placeholder
with no original 600-byte error in JSONL (GOWA-S4-02).

Legacy JSONL policy (F-LEGACY-BOUNDS): no in-place rewrite and no URL
truncation. A latest config with `url` >2048 B or `events_csv` >1024 B
produces a terminal event (`legacy_webhook_config_oversized`, empty URL
snapshot, explicit 202 response); neither branch creates a delivery.
Repair of a delivery-less pending event with an oversized original URL
appends an `event_disposition` (`legacy_webhook_url_oversized`), reports
explicit 200 dedupe, and preserves the original record and identity.
Terminal retries remain deduped after restart/replacement; a bounded
original snapshot still repairs. Already-recorded deliveries are not
rewritten or quarantined. CI seeds each legacy config case independently
and checks responses, persisted dispositions, preserved record bytes,
and that only the bounded control/fresh deliveries are appended.

Worker visibility (F-LEGACY-OBSERVABILITY): the sidecar reads a bounded
1 KiB event acknowledgment, distinguishing a pending delivery intent or
ordinary dedupe from terminal non-delivery. Terminal outcomes are logged
and recorded by exact `event_id` in private files beside the spool
(0600 files in a 0700 directory, file sync before atomic rename, then
sync of the blocked directory and its parent before removing the spool
item). The files hold no URL, payload, separate JID or raw shell error;
unknown reasons use a fixed code. Failed writes leave the item spooled;
a persisted block drains locally without re-POST, even after restart.
Operators inspect `${SIDECAR_SPOOL}.blocked/`, correct config/filter for
new events, and manually reconcile past misses. No automatic replay.
Fake-shell Go tests cover both legacy reasons, other terminal outcomes,
normal delivery/dedupe, malformed and oversized replies, and failure to
persist a blocked record. Blood smoke checks terminal reasons on replay.

No live change; gates unchanged (never Kira, wacall OFF,
live GOWA/wac untouched, deploy/publish = Rizky). bsqlite probe and
slice-4 shadow on a sacrificial number remain later, separate slices.

## Slice 5 addendum — private, synced JSONL appends and replay

Blood v0.0.24 opens the JSONL store in append mode with creation mode
`0600` (subject to umask) and checks the open descriptor's raw `st_mode`
before writing. Only regular files with mode exactly `0600` are accepted;
other modes are rejected without writing JSONL bytes or chmodding them.
If umask removes an owner bit, the first append can leave an empty file
with a narrower mode. Future requests reject it until the operator
verifies the path and restores `0600` (and corrects umask for new files).
Appends, replays, and worker polls of an existing store share the same
barrier: `Fs.sync(fd, std.os.SyncMode.Stable)` (`fsync` on Linux) and a
checked close on the file, then the same sync and checked close on its
parent directory. Unlike Blood 0.0.24's `Fs.sync_dir_os`, the barrier
does not suppress `EINVAL`/`ENOTSUP` from an unsupported parent flush.
A write or sync failure returns HTTP `500` but can leave complete or
partial bytes. The replay sync addresses complete records; it does not
roll back a write or repair a torn JSONL row.

A1: previously readable does not mean durable. Ordinary event dedupe,
terminal replay (including a persisted legacy disposition), and duplicate
outbox/delivery acks sync the existing store before returning success
when no new append occurs. The replay helper opens the store read-write
without creating, truncating or following a final symlink; it rechecks
the descriptor and requires file sync, close and parent sync to succeed.
A missing store cannot back a replay success. Worker polls read the
snapshot before syncing and return `500` on read, validation or sync
failure instead of giving the sidecar work or hiding a read error as an
empty queue. A genuinely absent store returns an empty queue.

A2: a write-only `0200` store previously accepted appends after a read
failure. A send could reuse an acked ID, and an inbound event could be
marked terminal because its webhook config could not be read. Now all
storage-backed routes reject bad mode or read errors with `500`; only
an absent store is treated as empty. Event dedupe, config lookup and ID
allocation use one request snapshot. Informational GETs validate and read
without performing replay sync or authorizing external work. The storage
checks assume an operator-controlled directory: they do not synchronize
concurrent replacement of the store path or changes to its permissions.

CI smoke uses a fresh store under umask `022`, a seeded `0644` file for
append rejection, and legacy fixtures repaired explicitly with
`chmod 600`. The fresh-store flow also temporarily sets `0644` for event
replays, duplicate acks and pending polls, and the legacy flow checks the
same guard for a persisted disposition override. With outbox and delivery
ID 1 already acked and webhook config set, the fresh-store flow sets
`0200` and checks that all storage-backed routes return `500` without a
byte change. After restoring `0600`, the same send and event produce
pending ID 2 records and the delivery uses the saved config. CI runs
unprivileged; a local root run does not establish OS-level denial of
reads from a write-only file.

F-DURABLE-RETRY (#5): A test-only Linux `LD_PRELOAD` shim injects file
and parent sync failures at `fsync`/`fdatasync`. Smoke checks that
uncertain event and ACK appends return `storage write failed` with one
record visible, and that fresh appends reject `EINVAL`/`ENOTSUP` from
the parent flush. After a process restart, replay with a parent fault
(event) or file fault (ACK) must return `storage sync failed`. Retrying
the same ID once sync succeeds dedupes without appending. This does not
simulate a crash or power loss; actual durability depends on the
filesystem and device honoring the flush.
