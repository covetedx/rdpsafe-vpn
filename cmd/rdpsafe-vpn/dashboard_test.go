package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/covetedx/rdpsafe-vpn/internal/manager"
	"github.com/covetedx/rdpsafe-vpn/internal/tunnel"
	"github.com/covetedx/rdpsafe-vpn/internal/verify"
	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
)

type stubTunnel struct{}

func (s *stubTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errors.New("stub")
}
func (s *stubTunnel) HealthCheck(ctx context.Context) error { return nil }
func (s *stubTunnel) SetBypassLAN(enabled bool)             {}
func (s *stubTunnel) Stats() tunnel.Stats                   { return tunnel.Stats{HasHandshake: true, HandshakeAge: 4} }
func (s *stubTunnel) Close() error                          { return nil }

type stubSysProxy struct {
	mu          sync.Mutex
	supported   bool
	enabled     bool
	enableCalls int
	restoreCall int
	lastAddr    string
}

func (s *stubSysProxy) Supported() bool { return s.supported }
func (s *stubSysProxy) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}
func (s *stubSysProxy) Enable(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = true
	s.enableCalls++
	s.lastAddr = addr
	return nil
}
func (s *stubSysProxy) Restore() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = false
	s.restoreCall++
	return nil
}

func randKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func makeTestConf(t *testing.T, priv, psk, ep string) []byte {
	t.Helper()
	return []byte(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.66.0.2/32
DNS = 10.64.0.1

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s
`, priv, randKey(t), psk, ep))
}

func newTestDashboard(t *testing.T) (*Dashboard, *manager.Manager, *stubSysProxy) {
	t.Helper()
	sp := &stubSysProxy{supported: true}
	var mgr *manager.Manager
	var err error
	mgr, err = manager.New(manager.Options{
		DataDir: t.TempDir(),
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (manager.TunnelRunner, error) {
			return &stubTunnel{}, nil
		},
		OnDisconnect: func() {
			_ = sp.Restore()
			if mgr != nil {
				_ = mgr.SetSystemProxyFlag(false, false)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Shutdown)

	d := NewDashboard(mgr, sp, "127.0.0.1:10809", "127.0.0.1:10808", "1.0.0")
	d.verifyFn = func(ctx context.Context) verify.Result {
		return verify.Result{
			DirectIP:  "198.51.100.10",
			ProxyIP:   "203.0.113.77",
			Socks5IP:  "203.0.113.77",
			Protected: true,
			Country:   "Germany",
			City:      "Frankfurt",
		}
	}
	return d, mgr, sp
}

func TestDashboardSecurityGuardsAndLoopbackChecks(t *testing.T) {
	d, _, _ := newTestDashboard(t)
	h := d.Handler()

	if !isLoopbackListenAddr("127.0.0.1:10810") || !isLoopbackListenAddr("[::1]:10810") || !isLoopbackListenAddr("localhost:10810") {
		t.Fatalf("expected loopback addresses to be allowed")
	}
	if isLoopbackListenAddr("0.0.0.0:10810") || isLoopbackListenAddr(":10810") || isLoopbackListenAddr("192.168.1.10:10810") {
		t.Fatalf("expected non-loopback addresses to be rejected for UI")
	}
	if got := dashboardBrowserURL("127.0.0.1:10810"); got != "http://127.0.0.1:10810" {
		t.Fatalf("unexpected browser URL %q", got)
	}
	if got := dashboardBrowserURL("[::1]:10810"); got != "http://[::1]:10810" {
		t.Fatalf("unexpected IPv6 browser URL %q", got)
	}
	if !isUnderDir("/tmp/zip123/rdpsafe", "/tmp") || isUnderDir("/opt/rdpsafe", "/tmp") {
		t.Fatalf("unexpected isUnderDir result")
	}

	req := httptest.NewRequest(http.MethodGet, "http://evil.example:10810/api/status", nil)
	req.Host = "evil.example:10810"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS-rebind GET Host, got %d", rec.Code)
	}

	postEvil := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/disconnect", nil)
	postEvil.Host = "127.0.0.1:10810"
	postEvil.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postEvil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	postPortMismatch := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/disconnect", nil)
	postPortMismatch.Host = "127.0.0.1:10810"
	postPortMismatch.Header.Set("Origin", "http://127.0.0.1:9999")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postPortMismatch)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for port-mismatched Origin, got %d", rec.Code)
	}

	postCrossSite := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/disconnect", nil)
	postCrossSite.Host = "127.0.0.1:10810"
	postCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, postCrossSite)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}
}

func TestDashboardFullFlowAndNoKeyLeakAndNoXSS(t *testing.T) {
	d, _, sp := newTestDashboard(t)
	h := d.Handler()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10810/", nil)
	req.Host = "127.0.0.1:10810"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", rec.Code)
	}
	htmlBody := rec.Body.String()
	if !strings.Contains(htmlBody, "RDPSafe VPN") {
		t.Fatalf("HTML missing title RDPSafe VPN")
	}
	if strings.Contains(htmlBody, "innerHTML") {
		t.Fatalf("index.html must not use innerHTML (XSS guard)")
	}

	priv := randKey(t)
	psk := randKey(t)
	confBytes := makeTestConf(t, priv, psk, "198.51.100.1:51820")

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("de-fra-01.conf")
	_, _ = w.Write(confBytes)
	_ = zw.Close()

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, _ := mw.CreateFormFile("file", "bundle.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()

	impReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/import", &mpBuf)
	impReq.Host = "127.0.0.1:10810"
	impReq.Header.Set("Origin", "http://127.0.0.1:10810")
	impReq.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, impReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("import zip expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), priv) || strings.Contains(rec.Body.String(), psk) {
		t.Fatalf("import response leaked private or preshared key")
	}

	for _, ep := range []string{"/api/profiles", "/api/status"} {
		rec = httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10810"+ep, nil)
		r.Host = "127.0.0.1:10810"
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, rec.Code)
		}
		if strings.Contains(rec.Body.String(), priv) || strings.Contains(rec.Body.String(), psk) {
			t.Fatalf("GET %s leaked private or preshared key", ep)
		}
	}

	spEarly := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/sysproxy", strings.NewReader(`{"enabled":true}`))
	spEarly.Host = "127.0.0.1:10810"
	spEarly.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, spEarly)
	if rec.Code != http.StatusConflict {
		t.Fatalf("enabling sysproxy while disconnected should return 409, got %d", rec.Code)
	}

	connReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/connect", strings.NewReader(`{"name":"de-fra-01.conf"}`))
	connReq.Host = "127.0.0.1:10810"
	connReq.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, connReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	spOn := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/sysproxy", strings.NewReader(`{"enabled":true}`))
	spOn.Host = "127.0.0.1:10810"
	spOn.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, spOn)
	if rec.Code != http.StatusOK || !sp.Enabled() {
		t.Fatalf("sysproxy enable failed: code=%d enabled=%v", rec.Code, sp.Enabled())
	}

	verReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/verify", nil)
	verReq.Host = "127.0.0.1:10810"
	verReq.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify expected 200, got %d", rec.Code)
	}
	var vr verify.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &vr); err != nil || !vr.Protected {
		t.Fatalf("unexpected verify response: %s", rec.Body.String())
	}

	discReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10810/api/disconnect", nil)
	discReq.Host = "127.0.0.1:10810"
	discReq.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, discReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("disconnect expected 200, got %d", rec.Code)
	}
	if sp.Enabled() {
		t.Fatalf("expected disconnect to restore system proxy")
	}
}

func TestListenWithFallbackAndPortNotice(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyAddr := busy.Addr().String()

	if ln, _, _, err := listenWithFallback(busyAddr, false); err == nil {
		_ = ln.Close()
		t.Fatalf("expected strict listen on busy port %s to fail", busyAddr)
	}

	ln, actual, switched, err := listenWithFallback(busyAddr, true)
	if err != nil {
		t.Fatalf("expected fallback listen to succeed, got %v", err)
	}
	defer ln.Close()
	if !switched || actual == busyAddr {
		t.Fatalf("expected switched=true and new addr != %s, got actual=%s switched=%v", busyAddr, actual, switched)
	}

	d, _, _ := newTestDashboard(t)
	d.SetPortNotice("Default port 10808 busy; switched to " + actual)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10810/api/status", nil)
	req.Host = "127.0.0.1:10810"
	d.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "port_notice") {
		t.Fatalf("expected port_notice in /api/status, got %d %s", rec.Code, rec.Body.String())
	}
}
