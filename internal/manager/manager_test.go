package manager

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/tunnel"
	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
)

func genKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func sampleConf(t *testing.T, endpoint string) []byte {
	t.Helper()
	return []byte(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.66.0.2/32
DNS = 10.64.0.1

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s
`, genKey(t), genKey(t), endpoint))
}

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fakeTunnel struct {
	endpoint   string
	bypassLAN  atomic.Bool
	healthErr  atomic.Value
	closed     atomic.Bool
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	streams    atomic.Int64
	dialCalled atomic.Int32
}

func (f *fakeTunnel) SetHealthErr(err error) {
	if err == nil {
		f.healthErr.Store("")
		return
	}
	f.healthErr.Store(err.Error())
}

func (f *fakeTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	f.dialCalled.Add(1)
	if f.closed.Load() {
		return nil, errors.New("closed")
	}
	return nil, errors.New("mock dial")
}

func (f *fakeTunnel) HealthCheck(ctx context.Context) error {
	if f.closed.Load() {
		return errors.New("closed")
	}
	if v, ok := f.healthErr.Load().(string); ok && v != "" {
		return errors.New(v)
	}
	return nil
}

func (f *fakeTunnel) SetBypassLAN(enabled bool) {
	f.bypassLAN.Store(enabled)
}

func (f *fakeTunnel) Stats() tunnel.Stats {
	return tunnel.Stats{
		TxBytes:       f.txBytes.Load(),
		RxBytes:       f.rxBytes.Load(),
		ActiveStreams: f.streams.Load(),
		HasHandshake:  true,
		HandshakeAge:  3,
	}
}

func (f *fakeTunnel) Close() error {
	f.closed.Store(true)
	return nil
}

func TestProfileStoreImportZipDeleteAndSettingsPersistence(t *testing.T) {
	dir := t.TempDir()

	m, err := New(Options{
		DataDir: dir,
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			ft := &fakeTunnel{endpoint: cfg.Peers[0].Endpoint()}
			ft.SetBypassLAN(bypassLAN)
			return ft, nil
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer m.Shutdown()

	if _, err := m.ImportConf("../../evil.conf", sampleConf(t, "198.51.100.1:51820")); err == nil {
		t.Fatalf("expected path traversal import to fail")
	}

	sum, err := m.ImportConf("de-fra-01", sampleConf(t, "198.51.100.1:51820"))
	if err != nil {
		t.Fatalf("ImportConf failed: %v", err)
	}
	if sum.Name != "de-fra-01.conf" || sum.Endpoint != "198.51.100.1:51820" {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	z := makeZip(t, map[string][]byte{
		"bundle/nl-ams-01.conf": sampleConf(t, "198.51.100.2:51820"),
		"../escape.conf":        sampleConf(t, "198.51.100.9:51820"),
		"notes.txt":             []byte("ignore"),
	})
	imported, err := m.ImportZip(z)
	if err != nil {
		t.Fatalf("ImportZip failed: %v", err)
	}
	if len(imported) != 1 || imported[0].Name != "nl-ams-01.conf" {
		t.Fatalf("unexpected zip imports: %+v", imported)
	}

	list, err := m.ListProfiles()
	if err != nil {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(list))
	}

	if err := m.ConnectProfile("de-fra-01.conf"); err != nil {
		t.Fatalf("ConnectProfile failed: %v", err)
	}
	if m.ActiveDialer() == nil {
		t.Fatalf("expected active dialer after connect")
	}
	if err := m.SetBypassLAN(false); err != nil {
		t.Fatalf("SetBypassLAN failed: %v", err)
	}
	if err := m.SetAutoFailover(true); err != nil {
		t.Fatalf("SetAutoFailover failed: %v", err)
	}

	if err := m.DeleteProfile("../de-fra-01.conf"); err == nil {
		t.Fatalf("expected traversal delete to fail")
	}
	if err := m.DeleteProfile("de-fra-01.conf"); err != nil {
		t.Fatalf("DeleteProfile active profile failed: %v", err)
	}
	if m.ActiveDialer() != nil {
		t.Fatalf("deleting active profile must disconnect tunnel")
	}

	m.Shutdown()

	m2, err := New(Options{DataDir: dir})
	if err != nil {
		t.Fatalf("reopen New failed: %v", err)
	}
	defer m2.Shutdown()

	st := m2.Settings()
	if st.BypassLAN != false || st.AutoFailover != true {
		t.Fatalf("settings not persisted: %+v", st)
	}
}

func TestConnectEphemeralDoesNotWriteToProfilesDir(t *testing.T) {
	dir := t.TempDir()
	m, err := New(Options{
		DataDir: dir,
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			return &fakeTunnel{endpoint: cfg.Peers[0].Endpoint()}, nil
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer m.Shutdown()

	cfg, err := wgconf.Parse(sampleConf(t, "198.51.100.50:51820"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectEphemeral("cli.conf", cfg); err != nil {
		t.Fatalf("ConnectEphemeral failed: %v", err)
	}
	snap := m.Status()
	if snap.State != StateConnected || !snap.Ephemeral || snap.ActiveProfile != "cli.conf" {
		t.Fatalf("unexpected ephemeral status: %+v", snap)
	}

	entries, err := os.ReadDir(filepath.Join(dir, "profiles"))
	if err != nil {
		t.Fatalf("ReadDir profiles failed: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ephemeral connect must not write files to profiles dir, got %d", len(entries))
	}
}

func TestAutoFailoverRotatesAfterTwoHealthFailures(t *testing.T) {
	dir := t.TempDir()

	var mu sync.Mutex
	tunnels := make(map[string]*fakeTunnel)

	m, err := New(Options{
		DataDir:          dir,
		FailoverInterval: 40 * time.Millisecond,
		HealthTimeout:    200 * time.Millisecond,
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			ep := cfg.Peers[0].Endpoint()
			ft := &fakeTunnel{endpoint: ep}
			if ep == "198.51.100.1:51820" {
				ft.SetHealthErr(errors.New("timeout"))
			}
			mu.Lock()
			tunnels[ep] = ft
			mu.Unlock()
			return ft, nil
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer m.Shutdown()

	if _, err := m.ImportConf("01-bad.conf", sampleConf(t, "198.51.100.1:51820")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ImportConf("02-good.conf", sampleConf(t, "198.51.100.2:51820")); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAutoFailover(true); err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectProfile("01-bad.conf"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := m.Status()
		if snap.ActiveProfile == "02-good.conf" && snap.State == StateConnected && snap.FailoverCount >= 1 {
			mu.Lock()
			old := tunnels["198.51.100.1:51820"]
			mu.Unlock()
			if old == nil || !old.closed.Load() {
				t.Fatalf("expected old tunnel to be closed during failover")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected auto-failover to rotate to 02-good.conf, got status: %+v", m.Status())
}

func TestFailedProfileSwitchClearsMetadataAndCallsOnDisconnect(t *testing.T) {
	dir := t.TempDir()
	var discCalls atomic.Int32

	m, err := New(Options{
		DataDir: dir,
		OnDisconnect: func() {
			discCalls.Add(1)
		},
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			if cfg.Peers[0].Endpoint() == "198.51.100.99:51820" {
				return nil, errors.New("endpoint unreachable")
			}
			return &fakeTunnel{endpoint: cfg.Peers[0].Endpoint()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown()

	if _, err := m.ImportConf("good.conf", sampleConf(t, "198.51.100.1:51820")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ImportConf("bad.conf", sampleConf(t, "198.51.100.99:51820")); err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectProfile("good.conf"); err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectProfile("bad.conf"); err == nil {
		t.Fatalf("expected bad.conf connect to fail")
	}

	snap := m.Status()
	if snap.State != StateStandby || snap.ActiveProfile != "" || snap.Endpoint != "" {
		t.Fatalf("expected cleared standby metadata after failed switch, got %+v", snap)
	}
	if discCalls.Load() == 0 {
		t.Fatalf("expected OnDisconnect to fire when switching away from active tunnel fails")
	}
}

type blockingHealthTunnel struct {
	fakeTunnel
	inHealth chan struct{}
	release  chan struct{}
}

func (b *blockingHealthTunnel) HealthCheck(ctx context.Context) error {
	select {
	case b.inHealth <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.release:
		return errors.New("stale health error")
	}
}

func TestStaleHealthCheckDoesNotCorruptStandbyOrNewTunnel(t *testing.T) {
	dir := t.TempDir()
	bt := &blockingHealthTunnel{
		inHealth: make(chan struct{}, 1),
		release:  make(chan struct{}),
	}

	m, err := New(Options{
		DataDir:          dir,
		FailoverInterval: 30 * time.Millisecond,
		HealthTimeout:    2 * time.Second,
		TunnelFactory: func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			return bt, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown()

	if _, err := m.ImportConf("a.conf", sampleConf(t, "198.51.100.1:51820")); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAutoFailover(true); err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectProfile("a.conf"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-bt.inHealth:
	case <-time.After(time.Second):
		t.Fatal("health check never started")
	}

	m.Disconnect()
	close(bt.release)
	time.Sleep(60 * time.Millisecond)

	snap := m.Status()
	if snap.State != StateStandby || snap.LastError != "" {
		t.Fatalf("stale health check corrupted standby state: %+v", snap)
	}
}
