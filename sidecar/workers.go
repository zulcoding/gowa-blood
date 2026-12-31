package main

// Slice 3 workers: webhook delivery (with retry), outbox send
// execution, and incoming-message emit to the Blood shell.
//
// Semantics are at-least-once throughout: a crash or ack failure
// after a successful webhook POST / WhatsApp send redelivers /
// resends on the next poll. Receivers must dedupe (delivery id
// header / event_id). No payload, text, secret or token is logged.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

var errNotReady = errors.New("sidecar not connected/logged in")

type outboxItem struct {
	ID   uint64 `json:"id"`
	JID  string `json:"jid"`
	Text string `json:"text"`
}

type deliveryItem struct {
	ID        uint64          `json:"id"`
	URL       string          `json:"url"`
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

type ackRequest struct {
	ID       uint64 `json:"id"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Attempts int    `json:"attempts,omitempty"`
}

const (
	maxPollItems   = 50
	maxBloodBody   = 1 << 20
	maxRespDrain   = 64 << 10
	maxEmitText    = 8192
	maxAckErrorLen = 300
)

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func ackError(err error) string {
	if err == nil {
		return ""
	}
	return truncate(err.Error(), maxAckErrorLen)
}

// bloodDo performs one Bearer-authenticated loopback call to the
// Blood shell. Response bodies are capped; errors never carry the
// request payload.
func (sc *sidecar) bloodDo(ctx context.Context, method, path string, body []byte, maxBytes int64) ([]byte, error) {
	// Bound every shell call even if the caller ctx has no deadline
	// and the configured client has no Timeout: a hung shell must
	// not stall a worker phase forever (Neon P2 starvation).
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, sc.cfg.bloodURL+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+sc.cfg.token)
	client := sc.cfg.httpClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("blood shell %s %s: response exceeds %d bytes", method, path, maxBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("blood shell %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return data, nil
}

func (sc *sidecar) bloodGet(ctx context.Context, path string, out interface{}) error {
	data, err := sc.bloodDo(ctx, http.MethodGet, path, nil, maxBloodBody)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func (sc *sidecar) bloodPost(ctx context.Context, path string, v interface{}) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = sc.bloodDo(ctx, http.MethodPost, path, body, maxBloodBody)
	return err
}

func (sc *sidecar) ack(ctx context.Context, path string, ack ackRequest) {
	if err := sc.bloodPost(ctx, path, ack); err != nil {
		// Item stays pending and will be retried (at-least-once).
		log.Printf("ack %s id=%d: %v", path, ack.ID, err)
	}
}

// ---------- webhook delivery ----------

var metadataHostnames = map[string]bool{
	"metadata.google.internal": true,
	"metadata":                 true,
	"instance-data":            true,
}

// blockedIP reports cloud-metadata / link-local addresses. Loopback
// and RFC1918 are allowed: the webhook URL is operator-configured
// (spike, dummy config), and local receivers are the normal case.
// The guard exists so a config mistake cannot point delivery at a
// cloud metadata endpoint.
func blockedIP(ip net.IP) bool {
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true // 169.254.0.0/16, fe80::/10 (incl. 169.254.169.254)
	}
	// Well-known metadata addresses outside link-local ranges.
	return ip.Equal(net.ParseIP("100.100.100.200")) ||
		ip.Equal(net.ParseIP("fd00:ec2::254"))
}

func validateWebhookURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("webhook url scheme %q not allowed", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("webhook url has no host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("webhook url must not contain credentials")
	}
	if metadataHostnames[strings.ToLower(host)] {
		return nil, fmt.Errorf("webhook url host %s blocked (metadata)", host)
	}
	if ip := net.ParseIP(host); ip != nil && blockedIP(ip) {
		return nil, fmt.Errorf("webhook url host %s blocked (metadata/link-local)", host)
	}
	return u, nil
}

// guardedDialContext resolves the host itself and refuses to dial
// metadata/link-local addresses, so a public hostname resolving to
// 169.254.169.254 is blocked at dial time (best-effort anti-rebind
// for an operator-set URL; loopback/private stay allowed).
func guardedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if ip := net.ParseIP(host); ip != nil {
		if blockedIP(ip) {
			return nil, fmt.Errorf("dial %s blocked (metadata/link-local)", host)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	if metadataHostnames[strings.ToLower(host)] {
		return nil, fmt.Errorf("dial %s blocked (metadata)", host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, a := range addrs {
		if blockedIP(a.IP) {
			lastErr = fmt.Errorf("dial %s blocked (metadata/link-local)", host)
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dial %s: no addresses", host)
	}
	return nil, lastErr
}

func (sc *sidecar) deliveryHTTPClient() *http.Client {
	if sc.deliveryClient != nil {
		return sc.deliveryClient
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           guardedDialContext,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
		// Never follow redirects: a 3xx is a delivery failure, so a
		// receiver cannot bounce the signed payload to another origin.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// deliverOne POSTs the exact recorded payload bytes with the
// recorded signature. Bounded attempts with exponential backoff;
// the final error dead-letters via ack ok=false (no infinite retry).
func (sc *sidecar) deliverOne(ctx context.Context, d deliveryItem) (int, error) {
	u, err := validateWebhookURL(d.URL)
	if err != nil {
		return 0, err
	}
	if len(d.Payload) == 0 {
		return 0, fmt.Errorf("delivery %d has no payload", d.ID)
	}
	if !strings.HasPrefix(d.Signature, "sha256=") {
		return 0, fmt.Errorf("delivery %d has no sha256 signature", d.ID)
	}
	maxAttempts := sc.cfg.deliveryAttempts
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if maxAttempts > 10 {
		maxAttempts = 10
	}
	backoff := sc.cfg.deliveryBackoff
	if backoff <= 0 {
		backoff = time.Second
	}
	timeout := sc.cfg.deliveryTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := sc.deliveryHTTPClient()
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			wait := backoff << (attempt - 2)
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return attempt - 1, ctx.Err()
			case <-time.After(wait):
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, d.URL,
			bytes.NewReader(d.Payload))
		if err != nil {
			cancel()
			return attempt - 1, fmt.Errorf("invalid webhook url")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hub-Signature-256", d.Signature)
		req.Header.Set("X-Gowa-Delivery-Id", fmt.Sprintf("%d", d.ID))
		req.Header.Set("User-Agent", "gowa-blood-sidecar/0.1")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			// Host only: full URL query could carry operator tokens.
			lastErr = fmt.Errorf("post %s: %v", u.Host, unwrapURLError(err))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRespDrain))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			return attempt, nil
		}
		lastErr = fmt.Errorf("post %s: receiver returned %s", u.Host, resp.Status)
	}
	return maxAttempts, lastErr
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func (sc *sidecar) processDeliveries(ctx context.Context) error {
	var items []deliveryItem
	if err := sc.bloodGet(ctx, "/sidecar/deliveries", &items); err != nil {
		return err
	}
	for i, d := range items {
		if i >= maxPollItems {
			break
		}
		attempts, err := sc.deliverOne(ctx, d)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sc.ack(ctx, "/sidecar/deliveries/ack", ackRequest{
			ID: d.ID, OK: err == nil, Error: ackError(err), Attempts: attempts,
		})
		if err != nil {
			log.Printf("delivery id=%d dead-lettered after %d attempts: %v", d.ID, attempts, err)
		}
	}
	return nil
}

// ---------- outbox send ----------

func (sc *sidecar) isReady() bool {
	if sc.ready != nil {
		return sc.ready()
	}
	c := sc.currentClient()
	return c != nil && c.IsConnected() && c.IsLoggedIn()
}

func (sc *sidecar) doSend(ctx context.Context, jid types.JID, text string) error {
	// Bound the send: a hung whatsmeow SendMessage must not stall
	// the outbox phase (and, pre-concurrency, every other phase).
	timeout := sc.cfg.sendTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if sc.sendText != nil {
		return sc.sendText(ctx, jid, text)
	}
	gen, c := sc.currentClientGen()
	gctx := sc.genContext(gen)
	if c == nil || gctx == nil || !c.IsConnected() || !c.IsLoggedIn() {
		return errNotReady
	}
	// Send bound to the generation lease: retirement cancels it.
	sendCtx, cancelSend := context.WithCancel(ctx)
	stop := context.AfterFunc(gctx, cancelSend)
	defer stop()
	defer cancelSend()
	_, err := c.SendMessage(sendCtx, jid, &waE2E.Message{Conversation: proto.String(text)})
	if err != nil && gctx.Err() != nil {
		return errNotReady
	}
	return err
}

func validSendJID(jid types.JID) bool {
	if jid.User == "" {
		return false
	}
	switch jid.Server {
	case types.DefaultUserServer, types.GroupServer, types.HiddenUserServer:
		return true
	}
	return false
}

func (sc *sidecar) processOutbox(ctx context.Context) error {
	if !sc.isReady() {
		return nil // leave everything pending until logged in
	}
	var items []outboxItem
	if err := sc.bloodGet(ctx, "/sidecar/outbox", &items); err != nil {
		return err
	}
	for i, item := range items {
		if i >= maxPollItems {
			break
		}
		if strings.TrimSpace(item.Text) == "" {
			sc.ack(ctx, "/sidecar/outbox/ack", ackRequest{ID: item.ID, Error: "empty text"})
			continue
		}
		jid, err := types.ParseJID(item.JID)
		if err != nil || !validSendJID(jid) {
			sc.ack(ctx, "/sidecar/outbox/ack", ackRequest{ID: item.ID, Error: "invalid jid"})
			continue
		}
		err = sc.doSend(ctx, jid, item.Text)
		switch {
		case err == nil:
			sc.ack(ctx, "/sidecar/outbox/ack", ackRequest{ID: item.ID, OK: true})
		case errors.Is(err, errNotReady) || errors.Is(err, whatsmeow.ErrNotConnected) ||
			errors.Is(err, whatsmeow.ErrNotLoggedIn) || ctx.Err() != nil:
			// Transient: leave pending, retry next poll.
			log.Printf("outbox id=%d deferred (not ready)", item.ID)
			return nil
		default:
			sc.ack(ctx, "/sidecar/outbox/ack", ackRequest{ID: item.ID, Error: ackError(err)})
		}
	}
	return nil
}

// ---------- incoming message emit ----------

type sidecarEvent struct {
	EventID string                 `json:"event_id"`
	Event   string                 `json:"event"`
	JID     string                 `json:"jid"`
	Payload map[string]interface{} `json:"payload"`
}

func messageText(m *waE2E.Message) string {
	if m == nil {
		return ""
	}
	if t := m.GetConversation(); t != "" {
		return t
	}
	if t := m.GetExtendedTextMessage().GetText(); t != "" {
		return t
	}
	if t := m.GetImageMessage().GetCaption(); t != "" {
		return t
	}
	if t := m.GetVideoMessage().GetCaption(); t != "" {
		return t
	}
	return m.GetDocumentMessage().GetCaption()
}

// convertMessage maps a whatsmeow message to the Blood event
// contract. Own messages, status/broadcast, and history-sync
// replays are ignored; no media is downloaded (caption only).
func convertMessage(v *events.Message) (sidecarEvent, bool) {
	if v == nil || v.Info.IsFromMe || v.SourceWebMsg != nil {
		return sidecarEvent{}, false
	}
	chat := v.Info.Chat
	if chat == types.StatusBroadcastJID || chat.Server == types.BroadcastServer {
		return sidecarEvent{}, false
	}
	if v.Info.ID == "" {
		return sidecarEvent{}, false
	}
	return sidecarEvent{
		EventID: "wa:" + chat.String() + ":" + v.Info.Sender.String() + ":" + string(v.Info.ID),
		Event:   "message",
		JID:     chat.String(),
		Payload: map[string]interface{}{
			"from":         v.Info.Sender.String(),
			"chat":         chat.String(),
			"text":         truncate(messageText(v.Message), maxEmitText),
			"ts":           v.Info.Timestamp.Unix(),
			"push_name":    truncate(v.Info.PushName, 128),
			"is_group":     v.Info.IsGroup,
			"message_type": v.Info.Type,
			"media_type":   v.Info.MediaType,
		},
	}, true
}

// ---- durable inbound spool ----
// Events are appended (0600, fsync) before any POST attempt and
// removed after a delivery acknowledgement or a durable blocked record.
// Retries reuse the stable event_id; Blood dedupes and repairs missing
// delivery intents.

var spoolMu sync.Mutex

// spoolProcessMu serializes processSpool: it is called both by the
// poll loop and per incoming message (go processSpool), and the
// per-operation spoolMu alone let two processors read the same
// events, POST duplicates, and race spoolRemove's shared .tmp file
// (Neon P2). TryLock: a concurrent caller returns immediately; the
// active processor (or next poll) drains the spool.
var spoolProcessMu sync.Mutex

func (sc *sidecar) spoolFile() string {
	if sc.cfg.spoolPath != "" {
		return sc.cfg.spoolPath
	}
	return "sidecar-spool.jsonl"
}

func (sc *sidecar) spoolAppend(evt sidecarEvent) error {
	line, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	spoolMu.Lock()
	defer spoolMu.Unlock()
	f, err := os.OpenFile(sc.spoolFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func (sc *sidecar) spoolRead() ([]sidecarEvent, error) {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	data, err := os.ReadFile(sc.spoolFile())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []sidecarEvent
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var evt sidecarEvent
		if err := json.Unmarshal([]byte(line), &evt); err == nil && evt.EventID != "" {
			out = append(out, evt)
		}
	}
	return out, nil
}

// spoolRemove rewrites the spool without the acked event_id
// (atomic temp+rename, 0600).
func (sc *sidecar) spoolRemove(eventID string) error {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	data, err := os.ReadFile(sc.spoolFile())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var keep []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var evt sidecarEvent
		if err := json.Unmarshal([]byte(line), &evt); err == nil && evt.EventID == eventID {
			continue
		}
		keep = append(keep, line)
	}
	tmp := sc.spoolFile() + ".tmp"
	content := ""
	if len(keep) > 0 {
		content = strings.Join(keep, "\n") + "\n"
	}
	// Crash-safe replace: fsync temp before rename, fsync parent
	// dir after, so a crash cannot lose fsynced unacked records.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, sc.spoolFile()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirectory(filepath.Dir(sc.spoolFile()))
}

// processSpool POSTs spooled events in order. A terminal response drains
// only after its blocked record is durable. On failure it leaves the
// remaining spool for the next poll.
func (sc *sidecar) processSpool(ctx context.Context) {
	if !spoolProcessMu.TryLock() {
		return
	}
	defer spoolProcessMu.Unlock()
	events, err := sc.spoolRead()
	if err != nil {
		log.Printf("spool read: %v", err)
		return
	}
	for i, evt := range events {
		if i >= maxPollItems {
			break // bounded per poll; rest next poll
		}
		if ctx.Err() != nil {
			return
		}
		reason, err := sc.readBlockedEvent(evt.EventID)
		if err != nil {
			log.Printf("read blocked event (spool retained): %v", err)
			return
		}
		if reason == "" {
			emitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			reason, err = sc.postSpooledEvent(emitCtx, evt)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("emit spooled event (will retry): %v", err)
				}
				return
			}
			if reason != "" {
				if err := sc.recordBlockedEvent(evt.EventID, reason); err != nil {
					log.Printf("persist blocked event (%s; spool retained): %v", reason, err)
					return
				}
			}
		}
		if reason != "" {
			// Also covers a restart after rename but before the directory sync.
			if err := sc.syncBlockedEvents(); err != nil {
				log.Printf("sync blocked event (%s; spool retained): %v", reason, err)
				return
			}
			log.Printf("inbound webhook blocked (%s); record: %s", reason, sc.blockedEventPath(evt.EventID))
		}
		if err := sc.spoolRemove(evt.EventID); err != nil {
			log.Printf("spool remove: %v", err)
			return
		}
	}
}

// runWorkers polls the Blood shell until ctx ends. Each phase runs
// in its own goroutine so a slow phase (delivery retries with
// backoff, a hung send, a large spool) cannot starve the others
// (Neon P2); every phase's calls are individually time-bounded
// (bloodDo, deliverOne attempts, doSend, spool emit). Delivery
// runs regardless of WhatsApp login; outbox only when the current
// client is connected + logged in.
func (sc *sidecar) runWorkers(ctx context.Context) {
	interval := sc.cfg.pollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	var wg sync.WaitGroup
	phase := func(name string, fn func(context.Context) error) {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				log.Printf("%s poll: %v", name, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
	wg.Add(3)
	go phase("spool", func(ctx context.Context) error {
		sc.processSpool(ctx)
		return nil
	})
	go phase("delivery", sc.processDeliveries)
	go phase("outbox", sc.processOutbox)
	wg.Wait()
}
