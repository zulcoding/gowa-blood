package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func newSpoolResponseShell(t *testing.T, status int, body string) (*sidecar, sidecarEvent, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	// Contains path separators and non-ASCII bytes to exercise exact ID
	// preservation without using the raw ID as a file name.
	evt := sidecarEvent{EventID: "wa:chat/user:café:1", Event: "message", JID: "private-jid",
		Payload: map[string]interface{}{"text": "private-message"}}
	shell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sent sidecarEvent
		if r.Method != http.MethodPost || r.URL.Path != "/sidecar/event" ||
			json.NewDecoder(r.Body).Decode(&sent) != nil || sent.EventID != evt.EventID {
			t.Error("unexpected spooled event POST")
		}
		calls.Add(1)
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(shell.Close)
	sc := testSidecar(shell.URL)
	sc.cfg.spoolPath = t.TempDir() + "/spool.jsonl"
	if err := sc.spoolAppend(evt); err != nil {
		t.Fatal(err)
	}
	return sc, evt, &calls
}

func requireSpoolCount(t *testing.T, sc *sidecar, n int) {
	t.Helper()
	if left, err := sc.spoolRead(); err != nil || len(left) != n {
		t.Fatalf("spool count=%d, want %d (err=%v)", len(left), n, err)
	}
}

func requireBlockedRecord(t *testing.T, sc *sidecar, id, reason string) {
	t.Helper()
	path := sc.blockedEventPath(id)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() > maxBlockedRecordBytes {
		t.Fatalf("blocked record mode=%o size=%d", info.Mode().Perm(), info.Size())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]string
	if err := json.Unmarshal(raw, &row); err != nil || len(row) != 2 || row["event_id"] != id || row["reason"] != reason {
		t.Fatal("blocked record must contain only the exact event ID and safe reason")
	}
	files, err := os.ReadDir(sc.blockedEventsDir())
	if err != nil || len(files) != 1 {
		t.Fatalf("want one blocked record, got %d (err=%v)", len(files), err)
	}
}

func TestProcessSpoolRecordsTerminalEventReplies(t *testing.T) {
	for _, tt := range []struct {
		name, body, reason string
		status             int
	}{
		{"legacy config", `{"accepted":true,"delivery":"legacy_webhook_config_oversized"}`, "legacy_webhook_config_oversized", 202},
		{"legacy config dedupe", `{"deduped":true,"delivery":"legacy_webhook_config_oversized"}`, "legacy_webhook_config_oversized", 200},
		{"legacy repair", `{"deduped":true,"delivery":"legacy_webhook_url_oversized"}`, "legacy_webhook_url_oversized", 200},
		{"filtered replay", `{"deduped":true,"delivery":"filtered"}`, "filtered", 200},
		{"no config", `{"accepted":true,"delivery":"no_webhook_configured"}`, "no_webhook_configured", 202},
		{"unknown redacted", `{"accepted":true,"delivery":"http://receiver/private"}`, "unknown_terminal_disposition", 202},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sc, evt, calls := newSpoolResponseShell(t, tt.status, tt.body)
			sc.processSpool(context.Background())
			requireSpoolCount(t, sc, 0)
			requireBlockedRecord(t, sc, evt.EventID, tt.reason)
			// A re-spooled copy (including after restart) drains locally;
			// changed shell configuration cannot re-POST this identity.
			restarted := testSidecar(sc.cfg.bloodURL)
			restarted.cfg.spoolPath = sc.cfg.spoolPath
			if err := restarted.spoolAppend(evt); err != nil {
				t.Fatal(err)
			}
			restarted.processSpool(context.Background())
			requireSpoolCount(t, restarted, 0)
			requireBlockedRecord(t, restarted, evt.EventID, tt.reason)
			if calls.Load() != 1 {
				t.Fatalf("terminal event POSTed %d times", calls.Load())
			}
		})
	}
}

func TestProcessSpoolAcknowledgements(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		status     int
		remaining  int
	}{
		{"queued", `{"accepted":true,"delivery_id":1}`, 202, 0},
		{"repaired", `{"accepted":true,"delivery_id":2,"repaired":true}`, 202, 0},
		{"deduped", `{"deduped":true}`, 200, 0},
		{"bad JSON", `{"accepted":`, 202, 1},
		{"ambiguous accepted", `{"accepted":true}`, 202, 1},
		{"ambiguous terminal", `{"accepted":true,"delivery_id":1,"delivery":"filtered"}`, 202, 1},
		{"null disposition", `{"deduped":true,"delivery":null}`, 200, 1},
		{"oversized reply", `{"deduped":true}` + strings.Repeat(" ", maxEventReplyBytes), 200, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sc, _, calls := newSpoolResponseShell(t, tt.status, tt.body)
			sc.processSpool(context.Background())
			requireSpoolCount(t, sc, tt.remaining)
			if _, err := os.Stat(sc.blockedEventsDir()); !os.IsNotExist(err) {
				t.Fatalf("unexpected blocked record directory: %v", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("event POST count=%d", calls.Load())
			}
		})
	}
}

func TestProcessSpoolRetainsEventWhenBlockedWriteFails(t *testing.T) {
	sc, evt, calls := newSpoolResponseShell(t, 200, `{"deduped":true,"delivery":"legacy_webhook_url_oversized"}`)
	// Fail persistence after the initial lookup, not before the POST.
	shell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := os.WriteFile(sc.blockedEventsDir(), []byte("not a directory"), 0o600); err != nil {
			t.Error(err)
		}
		calls.Add(1)
		w.WriteHeader(200)
		_, _ = fmt.Fprint(w, `{"deduped":true,"delivery":"legacy_webhook_url_oversized"}`)
	}))
	t.Cleanup(shell.Close)
	originalURL := sc.cfg.bloodURL
	sc.cfg.bloodURL = shell.URL
	sc.processSpool(context.Background())
	requireSpoolCount(t, sc, 1)
	if calls.Load() != 1 {
		t.Fatalf("expected terminal POST before write failure; got %d calls", calls.Load())
	}
	if err := os.Remove(sc.blockedEventsDir()); err != nil {
		t.Fatal(err)
	}
	sc.cfg.bloodURL = originalURL
	sc.processSpool(context.Background())
	requireSpoolCount(t, sc, 0)
	requireBlockedRecord(t, sc, evt.EventID, "legacy_webhook_url_oversized")
	if calls.Load() != 2 {
		t.Fatalf("expected one retry after repairing storage; got %d calls", calls.Load())
	}
}

func TestProcessSpoolDoesNotRepostAfterBlockedSpoolRewriteFails(t *testing.T) {
	sc, evt, calls := newSpoolResponseShell(t, 202, `{"accepted":true,"delivery":"legacy_webhook_config_oversized"}`)
	obstacle := sc.spoolFile() + ".tmp"
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	sc.processSpool(context.Background())
	requireSpoolCount(t, sc, 1)
	requireBlockedRecord(t, sc, evt.EventID, "legacy_webhook_config_oversized")
	if err := os.Remove(obstacle); err != nil {
		t.Fatal(err)
	}
	sc.processSpool(context.Background())
	requireSpoolCount(t, sc, 0)
	if calls.Load() != 1 {
		t.Fatalf("durably blocked event POSTed %d times", calls.Load())
	}
}
