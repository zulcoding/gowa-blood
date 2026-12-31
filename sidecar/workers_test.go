package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// fakeShell stands in for the Blood shell's sidecar contract.
type fakeShell struct {
	mu         sync.Mutex
	outbox     []outboxItem
	deliveries []deliveryItem
	acks       map[string][]ackRequest
	events     []sidecarEvent
}

func newFakeShell(t *testing.T) (*fakeShell, *httptest.Server) {
	t.Helper()
	fs := &fakeShell{acks: map[string][]ackRequest{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sidecar/outbox", func(w http.ResponseWriter, r *http.Request) {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		writeJSON(w, http.StatusOK, fs.outbox)
	})
	mux.HandleFunc("GET /sidecar/deliveries", func(w http.ResponseWriter, r *http.Request) {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		writeJSON(w, http.StatusOK, fs.deliveries)
	})
	for _, path := range []string{"/sidecar/outbox/ack", "/sidecar/deliveries/ack"} {
		p := path
		mux.HandleFunc("POST "+p, func(w http.ResponseWriter, r *http.Request) {
			var ack ackRequest
			if err := json.NewDecoder(r.Body).Decode(&ack); err != nil {
				t.Errorf("ack decode: %v", err)
			}
			fs.mu.Lock()
			fs.acks[p] = append(fs.acks[p], ack)
			fs.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]bool{"acked": true})
		})
	}
	mux.HandleFunc("POST /sidecar/event", func(w http.ResponseWriter, r *http.Request) {
		var evt sidecarEvent
		if err := json.NewDecoder(r.Body).Decode(&evt); err != nil {
			t.Errorf("event decode: %v", err)
		}
		fs.mu.Lock()
		fs.events = append(fs.events, evt)
		fs.mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]interface{}{"accepted": true, "delivery_id": 1})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return fs, srv
}

func (fs *fakeShell) ackList(path string) []ackRequest {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]ackRequest(nil), fs.acks[path]...)
}

func TestDeliverySuccessExactBytesAndSignature(t *testing.T) {
	fs, shell := newFakeShell(t)
	payload := []byte(`{"from":"628111@s.whatsapp.net","text":"halo"}`)
	var gotBody []byte
	var gotSig, gotCT, gotID string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Hub-Signature-256")
		gotCT = r.Header.Get("Content-Type")
		gotID = r.Header.Get("X-Gowa-Delivery-Id")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	fs.deliveries = []deliveryItem{{ID: 7, URL: receiver.URL + "/hook",
		Payload: payload, Signature: "sha256=abc123"}}

	sc := testSidecar(shell.URL)
	if err := sc.processDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(gotBody) != string(payload) {
		t.Errorf("body = %s, want exact %s", gotBody, payload)
	}
	if gotSig != "sha256=abc123" || gotCT != "application/json" || gotID != "7" {
		t.Errorf("headers sig=%q ct=%q id=%q", gotSig, gotCT, gotID)
	}
	acks := fs.ackList("/sidecar/deliveries/ack")
	if len(acks) != 1 || !acks[0].OK || acks[0].ID != 7 || acks[0].Attempts != 1 {
		t.Errorf("acks = %+v", acks)
	}
}

func TestDeliveryRetryThenSuccess(t *testing.T) {
	fs, shell := newFakeShell(t)
	var mu sync.Mutex
	calls := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	fs.deliveries = []deliveryItem{{ID: 1, URL: receiver.URL,
		Payload: []byte(`{}`), Signature: "sha256=x"}}

	sc := testSidecar(shell.URL)
	if err := sc.processDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	acks := fs.ackList("/sidecar/deliveries/ack")
	if len(acks) != 1 || !acks[0].OK || acks[0].Attempts != 3 {
		t.Errorf("acks = %+v, want ok after 3 attempts", acks)
	}
}

func TestDeliveryFinalFailureDeadLetters(t *testing.T) {
	fs, shell := newFakeShell(t)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer receiver.Close()
	fs.deliveries = []deliveryItem{{ID: 2, URL: receiver.URL,
		Payload: []byte(`{}`), Signature: "sha256=x"}}

	sc := testSidecar(shell.URL) // deliveryAttempts = 3 in test config
	if err := sc.processDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	acks := fs.ackList("/sidecar/deliveries/ack")
	if len(acks) != 1 || acks[0].OK || acks[0].Attempts != 3 ||
		!strings.Contains(acks[0].Error, "502") {
		t.Errorf("acks = %+v, want dead-letter after 3", acks)
	}
}

func TestDeliverySSRFBlocked(t *testing.T) {
	for _, raw := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://100.100.100.200/",
		"ftp://127.0.0.1/hook",
		"http://user:pass@127.0.0.1/hook",
	} {
		if _, err := validateWebhookURL(raw); err == nil {
			t.Errorf("%s accepted, want blocked", raw)
		}
	}
	// Loopback/private operator receivers stay allowed.
	for _, raw := range []string{"http://127.0.0.1:3003/hook", "https://192.168.1.5/hook"} {
		if _, err := validateWebhookURL(raw); err != nil {
			t.Errorf("%s blocked: %v", raw, err)
		}
	}
	fs, shell := newFakeShell(t)
	fs.deliveries = []deliveryItem{{ID: 3, URL: "http://169.254.169.254/latest/meta-data/",
		Payload: []byte(`{}`), Signature: "sha256=x"}}
	sc := testSidecar(shell.URL)
	if err := sc.processDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	acks := fs.ackList("/sidecar/deliveries/ack")
	if len(acks) != 1 || acks[0].OK || !strings.Contains(acks[0].Error, "blocked") {
		t.Errorf("acks = %+v, want blocked dead-letter", acks)
	}
}

func TestDeliveryRedirectNotFollowed(t *testing.T) {
	fs, shell := newFakeShell(t)
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	fs.deliveries = []deliveryItem{{ID: 4, URL: redirector.URL,
		Payload: []byte(`{}`), Signature: "sha256=x"}}
	sc := testSidecar(shell.URL)
	sc.cfg.deliveryAttempts = 2
	if err := sc.processDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if targetHits != 0 {
		t.Errorf("redirect target hit %d times, want 0", targetHits)
	}
	acks := fs.ackList("/sidecar/deliveries/ack")
	if len(acks) != 1 || acks[0].OK {
		t.Errorf("acks = %+v, want failure ack", acks)
	}
}

func TestOutboxInvalidJIDAckedFinal(t *testing.T) {
	fs, shell := newFakeShell(t)
	fs.outbox = []outboxItem{{ID: 1, JID: "not-a-jid", Text: "halo"},
		{ID: 2, JID: "628111@broadcast", Text: "halo"}}
	sent := 0
	sc := testSidecar(shell.URL)
	sc.ready = func() bool { return true }
	sc.sendText = func(ctx context.Context, jid types.JID, text string) error {
		sent++
		return nil
	}
	if err := sc.processOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sent != 0 {
		t.Errorf("sender called %d times for invalid JIDs", sent)
	}
	acks := fs.ackList("/sidecar/outbox/ack")
	if len(acks) != 2 || acks[0].OK || acks[1].OK {
		t.Errorf("acks = %+v, want 2 final failures", acks)
	}
}

func TestOutboxDisconnectedLeavesPending(t *testing.T) {
	fs, shell := newFakeShell(t)
	fs.outbox = []outboxItem{{ID: 1, JID: "628111@s.whatsapp.net", Text: "halo"}}
	sc := testSidecar(shell.URL)
	sc.ready = func() bool { return false }
	sc.sendText = func(ctx context.Context, jid types.JID, text string) error {
		t.Error("sender must not run while disconnected")
		return nil
	}
	if err := sc.processOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if acks := fs.ackList("/sidecar/outbox/ack"); len(acks) != 0 {
		t.Errorf("acks = %+v, want none (still pending)", acks)
	}
}

func TestOutboxSendSuccessAndTransient(t *testing.T) {
	fs, shell := newFakeShell(t)
	fs.outbox = []outboxItem{{ID: 1, JID: "628111@s.whatsapp.net", Text: "balas"}}
	var gotJID types.JID
	var gotText string
	sc := testSidecar(shell.URL)
	sc.ready = func() bool { return true }
	sc.sendText = func(ctx context.Context, jid types.JID, text string) error {
		gotJID, gotText = jid, text
		return nil
	}
	if err := sc.processOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotJID.String() != "628111@s.whatsapp.net" || gotText != "balas" {
		t.Errorf("sent to %s text %q", gotJID, gotText)
	}
	acks := fs.ackList("/sidecar/outbox/ack")
	if len(acks) != 1 || !acks[0].OK {
		t.Errorf("acks = %+v", acks)
	}

	// Transient not-ready from the sender leaves the item pending.
	fs2, shell2 := newFakeShell(t)
	fs2.outbox = []outboxItem{{ID: 9, JID: "628111@s.whatsapp.net", Text: "x"}}
	sc2 := testSidecar(shell2.URL)
	sc2.ready = func() bool { return true }
	sc2.sendText = func(ctx context.Context, jid types.JID, text string) error {
		return errNotReady
	}
	if err := sc2.processOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if acks := fs2.ackList("/sidecar/outbox/ack"); len(acks) != 0 {
		t.Errorf("transient acks = %+v, want none", acks)
	}

	// Non-transient send error dead-letters.
	fs3, shell3 := newFakeShell(t)
	fs3.outbox = []outboxItem{{ID: 10, JID: "628111@s.whatsapp.net", Text: "x"}}
	sc3 := testSidecar(shell3.URL)
	sc3.ready = func() bool { return true }
	sc3.sendText = func(ctx context.Context, jid types.JID, text string) error {
		return errors.New("send rejected")
	}
	if err := sc3.processOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	acks = fs3.ackList("/sidecar/outbox/ack")
	if len(acks) != 1 || acks[0].OK || !strings.Contains(acks[0].Error, "rejected") {
		t.Errorf("acks = %+v, want dead-letter", acks)
	}
}

func TestConvertAndEmitMessage(t *testing.T) {
	chat := types.NewJID("120363", types.GroupServer)
	sender := types.NewJID("628111", types.DefaultUserServer)
	msg := &events.Message{
		Info: types.MessageInfo{
			MessageSource: types.MessageSource{Chat: chat, Sender: sender, IsGroup: true},
			ID:            "ABC123",
			Timestamp:     time.Unix(1767225600, 0),
			PushName:      "Tester",
		},
		Message: &waE2E.Message{Conversation: proto.String("halo grup")},
	}
	evt, ok := convertMessage(msg)
	if !ok {
		t.Fatal("normal message rejected")
	}
	if evt.Event != "message" || evt.JID != "120363@g.us" ||
		!strings.Contains(evt.EventID, "ABC123") ||
		evt.Payload["text"] != "halo grup" || evt.Payload["from"] != "628111@s.whatsapp.net" {
		t.Errorf("evt = %+v", evt)
	}

	own := *msg
	own.Info.IsFromMe = true
	if _, ok := convertMessage(&own); ok {
		t.Error("own message must be ignored")
	}
	status := *msg
	status.Info.Chat = types.StatusBroadcastJID
	if _, ok := convertMessage(&status); ok {
		t.Error("status broadcast must be ignored")
	}

	fs, shell := newFakeShell(t)
	sc := testSidecar(shell.URL)
	sc.cfg.spoolPath = t.TempDir() + "/spool.jsonl"
	if err := sc.spoolAppend(evt); err != nil {
		t.Fatal(err)
	}
	sc.processSpool(context.Background())
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.events) != 1 || fs.events[0].EventID != evt.EventID {
		t.Errorf("emitted = %+v", fs.events)
	}
}

func TestSpoolRetryAfterShellDown(t *testing.T) {
	// Shell down: event stays spooled, nothing lost.
	sc := testSidecar("http://127.0.0.1:1")
	sc.cfg.spoolPath = t.TempDir() + "/spool.jsonl"
	evt := sidecarEvent{EventID: "wa:x:1", Event: "message", JID: "1@s.whatsapp.net",
		Payload: map[string]interface{}{"text": "halo"}}
	if err := sc.spoolAppend(evt); err != nil {
		t.Fatal(err)
	}
	sc.processSpool(context.Background())
	left, err := sc.spoolRead()
	if err != nil || len(left) != 1 {
		t.Fatalf("spool after failed emit = %v, %v", left, err)
	}
	// Shell up: same stable event_id delivered, spool drained.
	fs, shell := newFakeShell(t)
	sc.cfg.bloodURL = shell.URL
	sc.processSpool(context.Background())
	left, _ = sc.spoolRead()
	if len(left) != 0 {
		t.Fatalf("spool not drained: %v", left)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.events) != 1 || fs.events[0].EventID != "wa:x:1" {
		t.Errorf("events = %+v", fs.events)
	}
	fi, err := os.Stat(sc.cfg.spoolPath)
	if err == nil && fi.Mode().Perm() != 0o600 {
		t.Errorf("spool mode = %o", fi.Mode().Perm())
	}
}

func TestRetireCancelsGenerationLease(t *testing.T) {
	sc := testSidecar("http://127.0.0.1:1")
	ctx, cancel := context.WithCancel(context.Background())
	sc.setClient(3, nil, ctx, cancel)
	if sc.genContext(3) == nil {
		t.Fatal("lease missing")
	}
	sc.retire(3)
	if ctx.Err() == nil {
		t.Error("retire must cancel generation lease")
	}
	if sc.genContext(3) != nil {
		t.Error("retired generation must have no lease")
	}
}

func TestProcessSpoolConcurrentNoDuplicate(t *testing.T) {
	// Regression (Neon P2): processSpool runs from the poll loop and
	// per incoming message; concurrent processors must not POST the
	// same spooled event twice or race the spool rewrite.
	var mu sync.Mutex
	seen := map[string]int{}
	shell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var evt sidecarEvent
		_ = json.NewDecoder(r.Body).Decode(&evt)
		time.Sleep(30 * time.Millisecond) // widen the race window
		mu.Lock()
		seen[evt.EventID]++
		mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]interface{}{"accepted": true, "delivery_id": 1})
	}))
	defer shell.Close()
	sc := testSidecar(shell.URL)
	sc.cfg.spoolPath = t.TempDir() + "/spool.jsonl"
	for _, id := range []string{"wa:a:1", "wa:a:2", "wa:a:3"} {
		evt := sidecarEvent{EventID: id, Event: "message", JID: "1@s.whatsapp.net",
			Payload: map[string]interface{}{"text": "halo"}}
		if err := sc.spoolAppend(evt); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc.processSpool(context.Background())
		}()
	}
	wg.Wait()
	sc.processSpool(context.Background()) // drain anything TryLock skipped
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		t.Fatalf("emitted = %v, want 3 unique events", seen)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("event %s emitted %d times, want 1", id, n)
		}
	}
	if left, _ := sc.spoolRead(); len(left) != 0 {
		t.Errorf("spool not drained: %v", left)
	}
}

func TestOutboxSendTimeoutBounded(t *testing.T) {
	// Regression (Neon P2): a hung send must time out, not stall the
	// outbox phase forever.
	fs, shell := newFakeShell(t)
	fs.outbox = []outboxItem{{ID: 9, JID: "628111@s.whatsapp.net", Text: "halo"}}
	sc := testSidecar(shell.URL)
	sc.cfg.sendTimeout = 20 * time.Millisecond
	sc.ready = func() bool { return true }
	sc.sendText = func(ctx context.Context, jid types.JID, text string) error {
		<-ctx.Done() // hang until the send deadline fires
		return ctx.Err()
	}
	done := make(chan error, 1)
	go func() { done <- sc.processOutbox(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("processOutbox hung past send timeout")
	}
	acks := fs.ackList("/sidecar/outbox/ack")
	if len(acks) != 1 || acks[0].OK || acks[0].ID != 9 {
		t.Errorf("acks = %+v, want one ok=false ack for id 9", acks)
	}
}

func TestWorkersSpoolNotStarvedByBlockedOutbox(t *testing.T) {
	// Regression (Neon P2): phases run concurrently, so a blocked
	// outbox send cannot starve spool emit.
	fs, shell := newFakeShell(t)
	fs.outbox = []outboxItem{{ID: 5, JID: "628111@s.whatsapp.net", Text: "halo"}}
	sc := testSidecar(shell.URL)
	sc.cfg.spoolPath = t.TempDir() + "/spool.jsonl"
	sc.cfg.sendTimeout = 10 * time.Second
	sc.ready = func() bool { return true }
	release := make(chan struct{})
	sc.sendText = func(ctx context.Context, jid types.JID, text string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	evt := sidecarEvent{EventID: "wa:b:1", Event: "message", JID: "1@s.whatsapp.net",
		Payload: map[string]interface{}{"text": "halo"}}
	if err := sc.spoolAppend(evt); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sc.runWorkers(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for {
		fs.mu.Lock()
		n := len(fs.events)
		fs.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("spool event starved by blocked outbox send")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
}
