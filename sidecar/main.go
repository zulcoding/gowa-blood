// Command sidecar is the Go whatsmeow protocol daemon for gowa-blood.
//
// Slice 2: QR pairing + status reporting. Slice 3 (workers.go):
// webhook delivery with retry, outbox send execution, incoming
// message emit. No call features ever (wacall OFF), sacrificial/test
// number only, never Kira.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/skip2/go-qrcode"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
	// mattn cgo driver: modernc.org/sqlite pure-Go compile OOM-killed this
	// VM (and bloats CI); cgo is fine for a sidecar binary.
	_ "github.com/mattn/go-sqlite3"
)

type config struct {
	bloodURL   string
	token      string
	listen     string
	dbPath     string
	qrPNGPath  string
	spoolPath  string
	heartbeat  time.Duration
	httpClient *http.Client
	// Slice 3 worker tuning (fixed defaults; tests override).
	pollInterval     time.Duration
	deliveryAttempts int
	deliveryBackoff  time.Duration
	deliveryTimeout  time.Duration
	sendTimeout      time.Duration
}

func configFromEnv() config {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return config{
		bloodURL:         get("GOWA_BLOOD_URL", "http://127.0.0.1:18120"),
		token:            get("GOWA_BLOOD_TOKEN", "dummy-token"),
		listen:           get("SIDECAR_LISTEN", "127.0.0.1:18121"),
		dbPath:           get("SIDECAR_DB", "sidecar-session.db"),
		qrPNGPath:        get("SIDECAR_QR_PNG", "sidecar-qr.png"),
		spoolPath:        get("SIDECAR_SPOOL", "sidecar-spool.jsonl"),
		heartbeat:        15 * time.Second,
		httpClient:       &http.Client{Timeout: 5 * time.Second},
		pollInterval:     2 * time.Second,
		deliveryAttempts: 5,
		deliveryBackoff:  time.Second,
		deliveryTimeout:  10 * time.Second,
		sendTimeout:      30 * time.Second,
	}
}

// state is the sidecar's view of the WhatsApp connection, reported to
// the Blood shell and served on /status.
type state struct {
	mu        sync.Mutex
	connected bool
	// authenticated is set only when the current connection has
	// authenticated (Connected event) and cleared on any transport
	// loss; whatsmeow's IsLoggedIn stays set across plain disconnects.
	authenticated bool
	loggedIn      bool
	jid           string
	qrCode        string
	qrExpires     time.Time
}

type statusJSON struct {
	Connected bool   `json:"connected"`
	LoggedIn  bool   `json:"logged_in"`
	JID       string `json:"jid"`
	Sidecar   string `json:"sidecar"`
	QRPending bool   `json:"qr_pending"`
}

func (s *state) snapshot() statusJSON {
	s.mu.Lock()
	defer s.mu.Unlock()
	return statusJSON{
		Connected: s.connected,
		LoggedIn:  s.loggedIn && s.connected,
		JID:       s.jid,
		Sidecar:   "whatsmeow",
		QRPending: s.qrCode != "" && time.Now().Before(s.qrExpires),
	}
}

func (s *state) setQR(code string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.qrCode = code
	s.qrExpires = time.Now().Add(ttl)
}

func (s *state) clearQR() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.qrCode = ""
	s.qrExpires = time.Time{}
}

// qr returns the current pairing code and expiry, or empty if none/expired.
func (s *state) qr() (string, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.qrCode == "" || !time.Now().Before(s.qrExpires) {
		return "", time.Time{}
	}
	return s.qrCode, s.qrExpires
}

func (s *state) setConn(connected, loggedIn bool, jid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = connected
	s.loggedIn = loggedIn
	if jid == "-" {
		s.jid = ""
	} else if jid != "" {
		s.jid = jid
	}
	if loggedIn {
		s.qrCode = ""
		s.qrExpires = time.Time{}
	}
}

func (s *state) setConnected(connected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = connected
	if !connected {
		s.loggedIn = false
	}
}

type sidecar struct {
	cfg      config
	state    *state
	reportMu sync.Mutex
	clientMu sync.Mutex
	client   *whatsmeow.Client
	gen      uint64
	genCtx   context.Context
	genStop  context.CancelFunc
	// Slice 3 seams (nil = real whatsmeow / guarded delivery client).
	sendText       func(ctx context.Context, jid types.JID, text string) error
	ready          func() bool
	deliveryClient *http.Client
}

func signalWake(wake chan struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

// setClient installs a generation with its lease context: retire()
// cancels it, so async work started by this generation (message
// emit, outbox send) cannot outlive retirement.
func (sc *sidecar) setClient(gen uint64, c *whatsmeow.Client, ctx context.Context, stop context.CancelFunc) {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	sc.gen = gen
	sc.client = c
	sc.genCtx = ctx
	sc.genStop = stop
}

// isCurrent rejects callbacks from retired clients of older attempts.
func (sc *sidecar) isCurrent(gen uint64) bool {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	return sc.gen == gen
}

// retire invalidates a generation immediately (before backoff), so a
// delayed callback from that client can never mutate state again.
func (sc *sidecar) retire(gen uint64) {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	if sc.gen == gen {
		sc.gen = 0
		sc.client = nil
		if sc.genStop != nil {
			sc.genStop()
		}
		sc.genCtx = nil
		sc.genStop = nil
	}
}

// genContext returns the lease context for gen, or nil if retired.
func (sc *sidecar) genContext(gen uint64) context.Context {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	if sc.gen != gen {
		return nil
	}
	return sc.genCtx
}

// withCurrent runs fn under clientMu iff gen is still current, making
// validation + state mutation atomic against retire().
func (sc *sidecar) withCurrent(gen uint64, fn func()) bool {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	if sc.gen != gen {
		return false
	}
	fn()
	return true
}

func (sc *sidecar) currentClient() *whatsmeow.Client {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	return sc.client
}

func (sc *sidecar) currentClientGen() (uint64, *whatsmeow.Client) {
	sc.clientMu.Lock()
	defer sc.clientMu.Unlock()
	return sc.gen, sc.client
}

func (sc *sidecar) reportStatus(ctx context.Context) {
	// Serialize snapshot+POST so a slow earlier report can never
	// overwrite a newer status in the Blood shell.
	sc.reportMu.Lock()
	defer sc.reportMu.Unlock()
	body, err := json.Marshal(sc.state.snapshot())
	if err != nil {
		log.Printf("report status marshal: %v", err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		sc.cfg.bloodURL+"/sidecar/status", bytes.NewReader(body))
	if err != nil {
		log.Printf("report status request: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sc.cfg.token)
	resp, err := sc.cfg.httpClient.Do(req)
	if err != nil {
		// Blood shell may not be up yet; heartbeat retries.
		log.Printf("report status: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("report status: blood shell returned %s", resp.Status)
	}
}

func (sc *sidecar) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sc.cfg.token {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (sc *sidecar) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "gowa-blood-sidecar"})
	})
	mux.HandleFunc("GET /status", sc.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, sc.state.snapshot())
	}))
	mux.HandleFunc("GET /qr", sc.auth(func(w http.ResponseWriter, r *http.Request) {
		code, expires := sc.state.qr()
		if code == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no qr pending"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"code": code, "expires_at": expires.UTC().Format(time.RFC3339),
		})
	}))
	mux.HandleFunc("GET /qr.png", sc.auth(func(w http.ResponseWriter, r *http.Request) {
		code, _ := sc.state.qr()
		if code == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no qr pending"})
			return
		}
		png, err := qrcode.Encode(code, qrcode.Medium, 512)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "qr encode failed"})
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	return mux
}

func validateLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return &net.AddrError{Err: "SIDECAR_LISTEN must be loopback", Addr: addr}
	}
	return nil
}

func chmod600(path string) {
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		log.Printf("chmod 600 %s: %v", path, err)
	}
}

// ensurePrivateFile fails closed: the session DB must end up 0600 or
// startup aborts instead of running with a world-readable session.
func ensurePrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return &os.PathError{Op: "privacy", Path: path, Err: os.ErrPermission}
	}
	return nil
}

// publishQRFile atomically replaces the QR PNG via a private temp
// file + rename, so an existing permissive file can never be written
// in place and observed with old permissions.
func publishQRFile(path string, png []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(png); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// consumeQR handles one QR channel: codes expire per evt.Timeout
// (first code ~60s, rotations ~20s), terminal events clear state and
// remove the PNG so no stale QR is ever served or left on disk.
func (sc *sidecar) consumeQR(ctx context.Context, qrChan <-chan whatsmeow.QRChannelItem, wake chan struct{}) {
	// Channel closure without a terminal item must not leave stale QR.
	succeeded := false
	defer func() {
		sc.state.clearQR()
		_ = os.Remove(sc.cfg.qrPNGPath)
		sc.reportStatus(ctx)
		if !succeeded {
			signalWake(wake)
		}
	}()
	for {
		var evt whatsmeow.QRChannelItem
		var ok bool
		select {
		case <-ctx.Done():
			return
		case evt, ok = <-qrChan:
			if !ok {
				return
			}
		}
		switch evt.Event {
		case "code":
			ttl := evt.Timeout
			if ttl <= 0 {
				ttl = 20 * time.Second
			}
			sc.state.setQR(evt.Code, ttl)
			png, err := qrcode.Encode(evt.Code, qrcode.Medium, 512)
			if err != nil {
				log.Printf("qr encode: %v", err)
			} else if err := publishQRFile(sc.cfg.qrPNGPath, png); err != nil {
				// Fail closed: never leave a possibly-permissive QR.
				_ = os.Remove(sc.cfg.qrPNGPath)
				log.Printf("publish qr png: %v", err)
			}
			log.Printf("qr code ready ttl=%s (scan with sacrificial number only), png=%s", ttl, sc.cfg.qrPNGPath)
		case "success":
			succeeded = true
			sc.state.clearQR()
			_ = os.Remove(sc.cfg.qrPNGPath)
			log.Printf("qr pairing success")
		case "timeout":
			sc.state.clearQR()
			_ = os.Remove(sc.cfg.qrPNGPath)
			log.Printf("qr pairing timed out")
		case "error":
			sc.state.clearQR()
			_ = os.Remove(sc.cfg.qrPNGPath)
			log.Printf("qr pairing error: %v", evt.Error)
		default:
			sc.state.clearQR()
			_ = os.Remove(sc.cfg.qrPNGPath)
			log.Printf("qr event %s", evt.Event)
		}
		sc.reportStatus(ctx)
	}
}

func main() {
	cfg := configFromEnv()
	if err := validateLoopback(cfg.listen); err != nil {
		log.Fatalf("listen: %v", err)
	}
	sc := &sidecar{cfg: cfg, state: &state{}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Pre-create the session DB 0600 and escape URI metacharacters so
	// the DSN opens exactly this literal path (a raw %20 in the path
	// would otherwise decode to a different, world-readable file).
	if err := ensurePrivateFile(cfg.dbPath); err != nil {
		log.Fatalf("session db privacy: %v", err)
	}
	dsnPath := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(cfg.dbPath)
	container, err := sqlstore.New(ctx, "sqlite3",
		"file:"+dsnPath+"?_foreign_keys=on",
		waLog.Stdout("DB", "INFO", true))
	if err != nil {
		log.Fatalf("open session store: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(cfg.dbPath + suffix); err == nil {
			if err := ensurePrivateFile(cfg.dbPath + suffix); err != nil {
				log.Fatalf("session db privacy: %v", err)
			}
		}
	}
	// makeClient builds a FRESH whatsmeow client (and fresh device after
	// logout) for one connection attempt. Reusing a client leaks QR
	// handlers on failed dials and cannot recover from logout
	// (ErrDeviceDeleted); retiring the whole client per attempt avoids
	// both. Wake is scoped to the attempt so a stale wake from a failed
	// attempt can never abort the next healthy one.
	makeClient := func(gen uint64, wake chan struct{}) (*whatsmeow.Client, error) {
		deviceStore, err := container.GetFirstDevice(ctx)
		if err != nil {
			return nil, err
		}
		if deviceStore.Deleted {
			deviceStore = container.NewDevice()
		}
		client := whatsmeow.NewClient(deviceStore, waLog.Stdout("Client", "INFO", true))
		// Supervisor is the SINGLE reconnect owner (incl. the 515
		// post-pair restart): whatsmeow auto-reconnect would race the
		// replacement client with a retired client's delayed reconnect.
		client.EnableAutoReconnect = false
		client.InitialAutoReconnect = false
		// 515 post-pair restart is also supervisor-owned; whatsmeow
		// emits ManualLoginReconnect instead of reconnecting itself.
		client.DisableLoginAutoReconnect = true
		if proxy := os.Getenv("SIDECAR_PROXY"); proxy != "" {
			if err := client.SetProxyAddress(proxy); err != nil {
				return nil, err
			}
		}
		client.AddEventHandler(func(evt interface{}) {
			if msg, ok := evt.(*events.Message); ok {
				// Spool durably first (synchronous, generation-
				// checked atomically), then POST bound to this
				// generation's lease context. The spool worker
				// retries with the stable event_id until Blood
				// acks, so shell downtime cannot lose webhooks.
				handled := sc.withCurrent(gen, func() {
					if evt2, ok2 := convertMessage(msg); ok2 {
						if err := sc.spoolAppend(evt2); err != nil {
							log.Printf("spool append: %v", err)
						}
					}
				})
				if handled {
					if gctx := sc.genContext(gen); gctx != nil {
						go sc.processSpool(gctx)
					}
				}
				return
			}
			handled := sc.withCurrent(gen, func() {
				switch v := evt.(type) {
				case *events.Connected:
					defer signalWake(wake)
					jid := ""
					if client.Store.ID != nil {
						jid = client.Store.ID.String()
					}
					sc.state.setConn(true, client.IsLoggedIn(), jid)
					log.Printf("connected jid=%s", jid)
				case *events.Disconnected:
					sc.state.setConn(false, false, "")
					signalWake(wake)
					log.Printf("disconnected")
				case *events.LoggedOut:
					sc.state.setConn(false, false, "-")
					signalWake(wake)
					log.Printf("logged out on_connect=%v reason=%v", v.OnConnect, v.Reason)
				case *events.PairSuccess:
					sc.state.setConn(true, false, v.ID.String())
					sc.state.clearQR()
					_ = os.Remove(cfg.qrPNGPath)
					log.Printf("pair success jid=%s", v.ID)
				case *events.StreamReplaced:
					sc.state.setConn(false, false, "")
					signalWake(wake)
					log.Printf("stream replaced by another session")
				case *events.ManualLoginReconnect:
					sc.state.setConn(false, false, "")
					signalWake(wake)
					log.Printf("manual login reconnect requested (515)")
				case *events.TemporaryBan:
					log.Printf("temporary ban code=%v expire=%v", v.Code, v.Expire)
				case *events.ConnectFailure:
					sc.state.setConn(false, false, "")
					signalWake(wake)
					log.Printf("connect failure reason=%v message=%s", v.Reason, v.Message)
				default:
					log.Printf("event %T (unhandled)", evt)
				}
			})
			if handled {
				sc.reportStatus(ctx)
			}
		})
		return client, nil
	}

	// Supervisor: fresh client per attempt until authenticated; after
	// that, wait for a wake (disconnect/logout) and start over fresh.
	go func() {
		backoff := 5 * time.Second
		var gen uint64
		for {
			gen++
			wake := make(chan struct{}, 1)
			client, err := makeClient(gen, wake)
			if err != nil {
				log.Printf("make client: %v (retry in %s)", err, backoff)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				continue
			}
			attemptCtx, cancelAttempt := context.WithCancel(ctx)
			sc.setClient(gen, client, attemptCtx, cancelAttempt)
			if client.Store.ID == nil {
				qrChan, err := client.GetQRChannel(attemptCtx)
				if err != nil {
					log.Printf("qr channel: %v", err)
				} else {
					go sc.consumeQR(attemptCtx, qrChan, wake)
				}
			}
			err = client.ConnectContext(ctx)
			if err != nil && !client.IsConnected() {
				log.Printf("connect: %v (retry in %s)", err, backoff)
				sc.state.setConn(false, false, "")
				sc.reportStatus(ctx)
				cancelAttempt()
				sc.retire(gen)
				client.Disconnect()
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < 60*time.Second {
					backoff *= 2
				}
				continue
			}
			backoff = 5 * time.Second
			sc.reportStatus(ctx)
			// Connected (maybe unpaired) or authenticated: wait for
			// this attempt's wake, then retire the client and retry
			// fresh unless still authenticated (auto-reconnect may
			// have restored it; then keep waiting on same wake).
			for {
				select {
				case <-ctx.Done():
					cancelAttempt()
					return
				case <-wake:
				}
				if client.IsConnected() && client.IsLoggedIn() {
					continue
				}
				break
			}
			cancelAttempt()
			sc.retire(gen)
			client.Disconnect()
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}
	}()
	sc.reportStatus(ctx)
	go sc.runWorkers(ctx)

	go func() {
		t := time.NewTicker(cfg.heartbeat)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sc.state.setConnected(sc.currentClient() != nil && sc.currentClient().IsConnected())
				sc.reportStatus(ctx)
			}
		}
	}()

	srv := &http.Server{Addr: cfg.listen, Handler: sc.routes()}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = os.Remove(cfg.qrPNGPath)
		_ = srv.Shutdown(shutdownCtx)
		if c := sc.currentClient(); c != nil {
			c.Disconnect()
		}
	}()
	log.Printf("sidecar listening on %s (loopback), blood=%s db=%s", cfg.listen, cfg.bloodURL, cfg.dbPath)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
	// Synchronous cleanup: never exit leaving a QR PNG behind.
	_ = os.Remove(cfg.qrPNGPath)
	if c := sc.currentClient(); c != nil {
		c.Disconnect()
	}
}
