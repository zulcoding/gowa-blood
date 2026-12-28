package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func testSidecar(bloodURL string) *sidecar {
	return &sidecar{
		cfg: config{
			bloodURL:         bloodURL,
			token:            "dummy-token",
			heartbeat:        time.Second,
			httpClient:       &http.Client{Timeout: 2 * time.Second},
			pollInterval:     10 * time.Millisecond,
			deliveryAttempts: 3,
			deliveryBackoff:  time.Millisecond,
			deliveryTimeout:  2 * time.Second,
		},
		state: &state{},
	}
}

func TestReportStatusPostsToBloodShell(t *testing.T) {
	var got statusJSON
	var gotAuth string
	blood := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sidecar/status" {
			t.Errorf("path = %s", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}))
	defer blood.Close()

	sc := testSidecar(blood.URL)
	sc.state.setConn(true, true, "6280000000000@s.whatsapp.net")
	sc.reportStatus(context.Background())

	if gotAuth != "Bearer dummy-token" {
		t.Errorf("auth = %q", gotAuth)
	}
	if !got.Connected || !got.LoggedIn || got.Sidecar != "whatsmeow" ||
		got.JID != "6280000000000@s.whatsapp.net" || got.QRPending {
		t.Errorf("status = %+v", got)
	}
}

func TestQRStateExpiry(t *testing.T) {
	s := &state{}
	if code, _ := s.qr(); code != "" {
		t.Errorf("empty qr = %q", code)
	}
	s.setQR("2@abc", time.Minute)
	if code, _ := s.qr(); code != "2@abc" {
		t.Errorf("qr = %q", code)
	}
	if !s.snapshot().QRPending {
		t.Error("qr_pending should be true")
	}
	s.setQR("2@old", -time.Second)
	if code, _ := s.qr(); code != "" {
		t.Errorf("expired qr = %q", code)
	}
	if s.snapshot().QRPending {
		t.Error("qr_pending should be false after expiry")
	}
	// Login clears any pending QR.
	s.setQR("2@abc", time.Minute)
	s.setConn(true, true, "6280000000000@s.whatsapp.net")
	if code, _ := s.qr(); code != "" {
		t.Errorf("qr after login = %q", code)
	}
}

func TestRoutesAuthAndQR(t *testing.T) {
	sc := testSidecar("http://127.0.0.1:1")
	srv := httptest.NewServer(sc.routes())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %v %v", resp, err)
	}
	resp.Body.Close()

	resp, err = http.Get(srv.URL + "/status")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status no auth = %v %v", resp, err)
	}
	resp.Body.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/qr", nil)
	req.Header.Set("Authorization", "Bearer dummy-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("qr none = %v %v", resp, err)
	}
	resp.Body.Close()

	sc.state.setQR("2@testcode", time.Minute)
	req, _ = http.NewRequest("GET", srv.URL+"/qr.png", nil)
	req.Header.Set("Authorization", "Bearer dummy-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("qr.png = %v %v", resp, err)
	}
	resp.Body.Close()
}

func TestConfigDefaultsLoopback(t *testing.T) {
	t.Setenv("GOWA_BLOOD_URL", "")
	t.Setenv("SIDECAR_LISTEN", "")
	cfg := configFromEnv()
	if cfg.listen != "127.0.0.1:18121" {
		t.Errorf("listen = %s, want loopback default", cfg.listen)
	}
	if cfg.bloodURL != "http://127.0.0.1:18120" {
		t.Errorf("bloodURL = %s", cfg.bloodURL)
	}
}

func TestValidateLoopback(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:18121", "localhost:18121", "[::1]:18121"} {
		if err := validateLoopback(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:18121", "192.168.1.5:18121", ":18121", "example.com:18121"} {
		if err := validateLoopback(bad); err == nil {
			t.Errorf("%s accepted, want loopback rejection", bad)
		}
	}
}

func TestLogoutClearsJID(t *testing.T) {
	s := &state{}
	s.setConn(true, true, "6280000000000@s.whatsapp.net")
	s.setConn(false, false, "-")
	if snap := s.snapshot(); snap.JID != "" || snap.LoggedIn || snap.Connected {
		t.Errorf("after logout = %+v", snap)
	}
}

func TestEnsurePrivateFile(t *testing.T) {
	path := t.TempDir() + "/session.db"
	if err := ensurePrivateFile(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", fi.Mode().Perm())
	}
	// Existing world-readable file gets tightened.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateFile(path); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Stat(path)
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode after = %o", fi.Mode().Perm())
	}
}

func TestLoggedInMaskedByTransport(t *testing.T) {
	s := &state{}
	s.setConn(true, true, "6280000000000@s.whatsapp.net")
	if !s.snapshot().LoggedIn {
		t.Error("connected+auth should report logged_in")
	}
	s.setConnected(false)
	if s.snapshot().LoggedIn {
		t.Error("transport drop must clear logged_in")
	}
}

func TestGenerationGuard(t *testing.T) {
	sc := testSidecar("http://127.0.0.1:1")
	sc.setClient(1, nil, context.Background(), func() {})
	if !sc.isCurrent(1) {
		t.Error("gen1 should be current")
	}
	sc.setClient(2, nil, context.Background(), func() {})
	if sc.isCurrent(1) {
		t.Error("retired gen1 must be rejected")
	}
	if !sc.isCurrent(2) {
		t.Error("gen2 should be current")
	}
}

func TestPublishQRFilePrivateAtomic(t *testing.T) {
	path := t.TempDir() + "/qr.png"
	if err := os.WriteFile(path, []byte("old"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := publishQRFile(path, []byte("newpng")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(path)
	if string(b) != "newpng" {
		t.Errorf("content = %q", b)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("temp file left behind")
	}
}

func TestRetireInvalidatesGeneration(t *testing.T) {
	sc := testSidecar("http://127.0.0.1:1")
	sc.setClient(7, nil, context.Background(), func() {})
	sc.retire(7)
	if sc.isCurrent(7) {
		t.Error("retired generation must not be current during backoff")
	}
	ran := false
	if sc.withCurrent(7, func() { ran = true }) || ran {
		t.Error("retired callback must not mutate state")
	}
	sc.setClient(8, nil, context.Background(), func() {})
	sc.retire(7) // stale retire must not kill current
	if !sc.isCurrent(8) {
		t.Error("stale retire killed current generation")
	}
}
