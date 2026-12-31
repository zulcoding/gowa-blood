package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"unicode/utf8"
)

const (
	maxEventReplyBytes    = 1024
	maxEventIDBytes       = 512  // Blood /sidecar/event contract
	maxBlockedRecordBytes = 4096 // includes JSON escaping of the event ID
	unknownTerminalReason = "unknown_terminal_disposition"
)

func blockedReason(disposition string) string {
	switch disposition {
	case "legacy_webhook_config_oversized", "legacy_webhook_url_oversized", "filtered", "no_webhook_configured":
		return disposition
	default:
		// A future terminal reason must not turn into success or a retry
		// loop. Do not copy arbitrary response strings into files or logs.
		return unknownTerminalReason
	}
}

// postSpooledEvent returns an empty reason only for a delivery intent or
// an ordinary dedupe. Invalid responses are retryable protocol failures.
func (sc *sidecar) postSpooledEvent(ctx context.Context, evt sidecarEvent) (string, error) {
	body, err := json.Marshal(evt)
	if err != nil {
		return "", errors.New("cannot encode spooled event")
	}
	data, err := sc.bloodDo(ctx, http.MethodPost, "/sidecar/event", body, maxEventReplyBytes)
	if err != nil {
		return "", err
	}
	var reply struct {
		Accepted   bool            `json:"accepted"`
		Deduped    bool            `json:"deduped"`
		DeliveryID uint64          `json:"delivery_id"`
		Delivery   json.RawMessage `json:"delivery"`
	}
	invalid := errors.New("invalid Blood event acknowledgement")
	if err := json.Unmarshal(data, &reply); err != nil || reply.Accepted == reply.Deduped {
		return "", invalid
	}
	if reply.Delivery != nil {
		var disposition string
		if json.Unmarshal(reply.Delivery, &disposition) != nil || disposition == "" || reply.DeliveryID != 0 {
			return "", invalid
		}
		return blockedReason(disposition), nil
	}
	if (reply.Accepted && reply.DeliveryID == 0) || (reply.Deduped && reply.DeliveryID != 0) {
		return "", invalid
	}
	return "", nil
}

type blockedEvent struct {
	EventID string `json:"event_id"`
	Reason  string `json:"reason"`
}

func (sc *sidecar) blockedEventsDir() string {
	return sc.spoolFile() + ".blocked"
}

func (sc *sidecar) blockedEventPath(eventID string) string {
	// Keep the stable ID out of path components and logs; only the private
	// record needs the exact ID (which can contain WhatsApp identifiers).
	name := fmt.Sprintf("%x.json", sha256.Sum256([]byte(eventID)))
	return filepath.Join(sc.blockedEventsDir(), name)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (sc *sidecar) syncBlockedEvents() error {
	if err := syncDirectory(sc.blockedEventsDir()); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(sc.blockedEventsDir()))
}

func checkBlockedDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("blocked-event directory must be private (0700)")
	}
	return nil
}

// The worker accesses these files under spoolProcessMu. Each event has
// one record, atomically renamed after fsync. A retry after a crash or
// a spool rewrite failure can finish locally without re-POSTing.
func (sc *sidecar) readBlockedEvent(eventID string) (string, error) {
	if err := checkBlockedDirectory(sc.blockedEventsDir()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	path := sc.blockedEventPath(eventID)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return "", errors.New("blocked-event record must be a private regular file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBlockedRecordBytes+1))
	if err != nil {
		return "", err
	}
	var row blockedEvent
	if len(data) > maxBlockedRecordBytes || json.Unmarshal(data, &row) != nil ||
		row.EventID != eventID || blockedReason(row.Reason) != row.Reason {
		return "", errors.New("invalid blocked-event record")
	}
	return row.Reason, nil
}

func (sc *sidecar) recordBlockedEvent(eventID, reason string) error {
	if eventID == "" || len(eventID) > maxEventIDBytes || !utf8.ValidString(eventID) || blockedReason(reason) != reason {
		return errors.New("invalid blocked-event identity or reason")
	}
	data, err := json.Marshal(blockedEvent{EventID: eventID, Reason: reason})
	if err != nil {
		return err
	}
	if len(data)+1 > maxBlockedRecordBytes {
		return errors.New("blocked-event record exceeds size limit")
	}
	dir := sc.blockedEventsDir()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkBlockedDirectory(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".blocked-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), sc.blockedEventPath(eventID))
}
