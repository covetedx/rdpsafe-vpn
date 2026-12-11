package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/proxy"
	"github.com/covetedx/rdpsafe-vpn/internal/tunnel"
	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
)

const (
	StateStandby      = "standby"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
)

type TunnelRunner interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	HealthCheck(ctx context.Context) error
	SetBypassLAN(enabled bool)
	Stats() tunnel.Stats
	Close() error
}

type Settings struct {
	LastProfile  string `json:"last_profile"`
	BypassLAN    bool   `json:"bypass_lan"`
	AutoFailover bool   `json:"auto_failover"`
	SystemProxy  bool   `json:"system_proxy"`
	Socks5Listen string `json:"socks5_listen"`
	HTTPListen   string `json:"http_listen"`
	UIListen     string `json:"ui_listen"`
}

func DefaultSettings() Settings {
	return Settings{
		BypassLAN:    true,
		AutoFailover: false,
		SystemProxy:  false,
		Socks5Listen: "127.0.0.1:10808",
		HTTPListen:   "127.0.0.1:10809",
		UIListen:     "127.0.0.1:10810",
	}
}

type Options struct {
	DataDir          string
	DialGuard        tunnel.DialGuard
	TunnelFactory    func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error)
	FailoverInterval time.Duration
	HealthTimeout    time.Duration
	OnDisconnect     func()
}

type StatusSnapshot struct {
	State         string  `json:"state"`
	ActiveProfile string  `json:"active_profile"`
	Ephemeral     bool    `json:"ephemeral"`
	Endpoint      string  `json:"endpoint"`
	DNS           string  `json:"dns"`
	MTU           int     `json:"mtu"`
	HasIPv6       bool    `json:"has_ipv6"`
	HasReserved   bool    `json:"has_reserved"`
	BypassLAN     bool    `json:"bypass_lan"`
	AutoFailover  bool    `json:"auto_failover"`
	SystemProxy   bool    `json:"system_proxy"`
	Socks5Listen  string  `json:"socks5_listen"`
	HTTPListen    string  `json:"http_listen"`
	TxBytes       uint64  `json:"tx_bytes"`
	RxBytes       uint64  `json:"rx_bytes"`
	TxMbps        float64 `json:"tx_mbps"`
	RxMbps        float64 `json:"rx_mbps"`
	ActiveStreams int64   `json:"active_streams"`
	HandshakeAge  int64   `json:"handshake_age_sec"`
	HasHandshake  bool    `json:"has_handshake"`
	ConnectedSec  int64   `json:"connected_sec"`
	ProfileCount  int     `json:"profile_count"`
	LastError     string  `json:"last_error"`
	FailoverCount int     `json:"failover_count"`
}

type Manager struct {
	dataDir          string
	profilesDir      string
	settingsPath     string
	tunnelFactory    func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error)
	failoverInterval time.Duration
	healthTimeout    time.Duration
	onDisconnect     func()

	opMu    sync.Mutex
	stateMu sync.RWMutex

	settings      Settings
	state         string
	active        TunnelRunner
	activeName    string
	activeSummary wgconf.ProfileSummary
	ephemeral     bool
	connectedAt   time.Time
	lastError     string
	failoverCount int
	consecFails   int

	lastSampleAt time.Time
	lastTxBytes  uint64
	lastRxBytes  uint64
	txMbps       float64
	rxMbps       float64

	ctx      context.Context
	cancel   context.CancelFunc
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func New(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("data directory required")
	}
	profilesDir := filepath.Join(opts.DataDir, "profiles")
	if err := os.MkdirAll(profilesDir, 0700); err != nil {
		return nil, fmt.Errorf("create profiles directory: %w", err)
	}

	factory := opts.TunnelFactory
	if factory == nil {
		guard := opts.DialGuard
		factory = func(cfg *wgconf.Config, bypassLAN bool) (TunnelRunner, error) {
			return tunnel.StartWithGuard(cfg, bypassLAN, guard)
		}
	}
	foInterval := opts.FailoverInterval
	if foInterval <= 0 {
		foInterval = 60 * time.Second
	}
	hTimeout := opts.HealthTimeout
	if hTimeout <= 0 {
		hTimeout = 6 * time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		dataDir:          opts.DataDir,
		profilesDir:      profilesDir,
		settingsPath:     filepath.Join(opts.DataDir, "settings.json"),
		tunnelFactory:    factory,
		failoverInterval: foInterval,
		healthTimeout:    hTimeout,
		onDisconnect:     opts.OnDisconnect,
		settings:         DefaultSettings(),
		state:            StateStandby,
		lastSampleAt:     time.Now(),
		ctx:              ctx,
		cancel:           cancel,
		stopCh:           make(chan struct{}),
	}
	_ = m.loadSettings()

	m.wg.Add(2)
	go m.rateLoop()
	go m.failoverLoop()

	return m, nil
}

func (m *Manager) DataDir() string {
	return m.dataDir
}

func (m *Manager) loadSettings() error {
	raw, err := os.ReadFile(m.settingsPath)
	if err != nil {
		return err
	}
	st := DefaultSettings()
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if st.Socks5Listen == "" {
		st.Socks5Listen = "127.0.0.1:10808"
	}
	if st.HTTPListen == "" {
		st.HTTPListen = "127.0.0.1:10809"
	}
	if st.UIListen == "" {
		st.UIListen = "127.0.0.1:10810"
	}
	m.stateMu.Lock()
	m.settings = st
	m.stateMu.Unlock()
	return nil
}

func (m *Manager) saveSettingsLocked() error {
	raw, err := json.MarshalIndent(m.settings, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(m.settingsPath, raw, 0600)
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validateDirectName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "/\\") {
		return "", fmt.Errorf("invalid profile name %q", raw)
	}
	return wgconf.SanitizeProfileName(trimmed)
}

func (m *Manager) profilePath(name string) (string, string, error) {
	safe, err := validateDirectName(name)
	if err != nil {
		return "", "", err
	}
	full := filepath.Join(m.profilesDir, safe)
	if filepath.Dir(full) != m.profilesDir {
		return "", "", fmt.Errorf("invalid profile path %q", name)
	}
	return safe, full, nil
}

func (m *Manager) Settings() Settings {
	m.stateMu.RLock()
	st := m.settings
	m.stateMu.RUnlock()
	return st
}

func (m *Manager) SetListenAddrs(socks5, httpAddr, uiAddr string) {
	m.stateMu.Lock()
	if socks5 != "" {
		m.settings.Socks5Listen = socks5
	}
	if httpAddr != "" {
		m.settings.HTTPListen = httpAddr
	}
	if uiAddr != "" {
		m.settings.UIListen = uiAddr
	}
	m.stateMu.Unlock()
}

func (m *Manager) SetSystemProxyFlag(enabled bool, persist bool) error {
	m.stateMu.Lock()
	m.settings.SystemProxy = enabled
	var err error
	if persist {
		err = m.saveSettingsLocked()
	}
	m.stateMu.Unlock()
	return err
}

func (m *Manager) SetBypassLAN(enabled bool) error {
	m.stateMu.Lock()
	m.settings.BypassLAN = enabled
	active := m.active
	err := m.saveSettingsLocked()
	m.stateMu.Unlock()
	if active != nil {
		active.SetBypassLAN(enabled)
	}
	return err
}

func (m *Manager) SetAutoFailover(enabled bool) error {
	m.stateMu.Lock()
	m.settings.AutoFailover = enabled
	if !enabled {
		m.consecFails = 0
	}
	err := m.saveSettingsLocked()
	m.stateMu.Unlock()
	return err
}

func (m *Manager) ImportConf(name string, data []byte) (wgconf.ProfileSummary, error) {
	cfg, err := wgconf.Parse(data)
	if err != nil {
		return wgconf.ProfileSummary{}, err
	}
	safe, full, err := m.profilePath(name)
	if err != nil {
		return wgconf.ProfileSummary{}, err
	}
	if err := writeFileAtomic(full, data, 0600); err != nil {
		return wgconf.ProfileSummary{}, err
	}
	return cfg.Summary(safe), nil
}

func (m *Manager) ImportZip(data []byte) ([]wgconf.ProfileSummary, error) {
	extracted, err := wgconf.ExtractZip(data)
	if err != nil {
		return nil, err
	}
	if len(extracted) == 0 {
		return nil, errors.New("no valid WireGuard .conf files found in zip")
	}
	out := make([]wgconf.ProfileSummary, 0, len(extracted))
	for _, item := range extracted {
		safe, full, err := m.profilePath(item.Name)
		if err != nil {
			continue
		}
		if err := writeFileAtomic(full, item.Data, 0600); err != nil {
			return out, err
		}
		out = append(out, item.Config.Summary(safe))
	}
	if len(out) == 0 {
		return nil, errors.New("no valid profiles could be imported")
	}
	return out, nil
}

func (m *Manager) ListProfiles() ([]wgconf.ProfileSummary, error) {
	entries, err := os.ReadDir(m.profilesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []wgconf.ProfileSummary
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".conf") {
			continue
		}
		cfg, _, err := wgconf.ParseFile(filepath.Join(m.profilesDir, entry.Name()))
		if err != nil {
			continue
		}
		out = append(out, cfg.Summary(entry.Name()))
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (m *Manager) DeleteProfile(name string) error {
	safe, full, err := m.profilePath(name)
	if err != nil {
		return err
	}
	m.opMu.Lock()
	m.stateMu.RLock()
	isActive := !m.ephemeral && m.activeName == safe
	m.stateMu.RUnlock()
	if isActive {
		m.disconnectLocked(true)
	}
	err = os.Remove(full)
	if err == nil {
		m.stateMu.Lock()
		if m.settings.LastProfile == safe {
			m.settings.LastProfile = ""
			_ = m.saveSettingsLocked()
		}
		m.stateMu.Unlock()
	}
	m.opMu.Unlock()
	return err
}

func (m *Manager) ConnectProfile(name string) error {
	safe, full, err := m.profilePath(name)
	if err != nil {
		return err
	}
	cfg, _, err := wgconf.ParseFile(full)
	if err != nil {
		return err
	}
	return m.connectInternal(safe, cfg, false)
}

func (m *Manager) ConnectEphemeral(label string, cfg *wgconf.Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	if strings.TrimSpace(label) == "" {
		label = "ephemeral.conf"
	}
	return m.connectInternal(label, cfg, true)
}

func (m *Manager) connectInternal(name string, cfg *wgconf.Config, ephemeral bool) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.RLock()
	bypass := m.settings.BypassLAN
	old := m.active
	m.stateMu.RUnlock()

	if old != nil {
		_ = old.Close()
	}

	tun, err := m.tunnelFactory(cfg, bypass)
	if err != nil {
		m.stateMu.Lock()
		m.active = nil
		m.activeName = ""
		m.activeSummary = wgconf.ProfileSummary{}
		m.ephemeral = false
		m.state = StateStandby
		m.connectedAt = time.Time{}
		m.consecFails = 0
		m.txMbps = 0
		m.rxMbps = 0
		m.lastTxBytes = 0
		m.lastRxBytes = 0
		m.lastError = err.Error()
		m.stateMu.Unlock()
		if old != nil && m.onDisconnect != nil {
			m.onDisconnect()
		}
		return err
	}

	m.stateMu.Lock()
	m.active = tun
	m.activeName = name
	m.activeSummary = cfg.Summary(name)
	m.ephemeral = ephemeral
	m.state = StateConnected
	m.connectedAt = time.Now()
	m.lastError = ""
	m.consecFails = 0
	m.lastTxBytes = 0
	m.lastRxBytes = 0
	m.txMbps = 0
	m.rxMbps = 0
	m.lastSampleAt = time.Now()
	if !ephemeral {
		m.settings.LastProfile = name
		_ = m.saveSettingsLocked()
	}
	m.stateMu.Unlock()
	return nil
}

func (m *Manager) disconnectLocked(notify bool) {
	m.stateMu.Lock()
	old := m.active
	m.active = nil
	m.activeName = ""
	m.activeSummary = wgconf.ProfileSummary{}
	m.ephemeral = false
	m.state = StateStandby
	m.connectedAt = time.Time{}
	m.consecFails = 0
	m.txMbps = 0
	m.rxMbps = 0
	m.lastTxBytes = 0
	m.lastRxBytes = 0
	m.stateMu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	if notify && m.onDisconnect != nil {
		m.onDisconnect()
	}
}

func (m *Manager) Disconnect() {
	m.opMu.Lock()
	m.disconnectLocked(true)
	m.opMu.Unlock()
}

func (m *Manager) Shutdown() {
	m.stopOnce.Do(func() {
		m.cancel()
		close(m.stopCh)
	})
	m.wg.Wait()
	m.opMu.Lock()
	m.disconnectLocked(true)
	m.opMu.Unlock()
}

func (m *Manager) ActiveDialer() proxy.DialFunc {
	m.stateMu.RLock()
	active := m.active
	m.stateMu.RUnlock()
	if active == nil {
		return nil
	}
	return active.DialContext
}

func (m *Manager) countProfiles() int {
	entries, err := os.ReadDir(m.profilesDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".conf") {
			n++
		}
	}
	return n
}

func (m *Manager) Status() StatusSnapshot {
	profileCount := m.countProfiles()

	m.stateMu.RLock()
	active := m.active
	snap := StatusSnapshot{
		State:         m.state,
		ActiveProfile: m.activeName,
		Ephemeral:     m.ephemeral,
		Endpoint:      m.activeSummary.Endpoint,
		DNS:           m.activeSummary.DNS,
		MTU:           m.activeSummary.MTU,
		HasIPv6:       m.activeSummary.HasIPv6,
		HasReserved:   m.activeSummary.HasReserved,
		BypassLAN:     m.settings.BypassLAN,
		AutoFailover:  m.settings.AutoFailover,
		SystemProxy:   m.settings.SystemProxy,
		Socks5Listen:  m.settings.Socks5Listen,
		HTTPListen:    m.settings.HTTPListen,
		TxMbps:        m.txMbps,
		RxMbps:        m.rxMbps,
		ProfileCount:  profileCount,
		LastError:     m.lastError,
		FailoverCount: m.failoverCount,
	}
	if !m.connectedAt.IsZero() && m.state == StateConnected {
		snap.ConnectedSec = int64(time.Since(m.connectedAt).Seconds())
	}
	m.stateMu.RUnlock()

	if active != nil {
		st := active.Stats()
		snap.TxBytes = st.TxBytes
		snap.RxBytes = st.RxBytes
		snap.ActiveStreams = st.ActiveStreams
		snap.HandshakeAge = st.HandshakeAge
		snap.HasHandshake = st.HasHandshake
	}
	return snap
}

func (m *Manager) rateLoop() {
	defer m.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-t.C:
			m.stateMu.RLock()
			active := m.active
			m.stateMu.RUnlock()
			if active == nil {
				m.stateMu.Lock()
				m.txMbps = 0
				m.rxMbps = 0
				m.lastSampleAt = now
				m.stateMu.Unlock()
				continue
			}
			st := active.Stats()
			m.stateMu.Lock()
			if m.active != active {
				m.stateMu.Unlock()
				continue
			}
			dt := now.Sub(m.lastSampleAt).Seconds()
			if dt > 0 {
				var dTx, dRx uint64
				if st.TxBytes >= m.lastTxBytes {
					dTx = st.TxBytes - m.lastTxBytes
				}
				if st.RxBytes >= m.lastRxBytes {
					dRx = st.RxBytes - m.lastRxBytes
				}
				m.txMbps = float64(dTx*8) / (dt * 1_000_000)
				m.rxMbps = float64(dRx*8) / (dt * 1_000_000)
			}
			m.lastTxBytes = st.TxBytes
			m.lastRxBytes = st.RxBytes
			m.lastSampleAt = now
			m.stateMu.Unlock()
		}
	}
}

func (m *Manager) failoverLoop() {
	defer m.wg.Done()
	t := time.NewTicker(m.failoverInterval)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.runFailoverTick()
		}
	}
}

func (m *Manager) runFailoverTick() {
	m.stateMu.RLock()
	enabled := m.settings.AutoFailover
	state := m.state
	ephemeral := m.ephemeral
	active := m.active
	m.stateMu.RUnlock()

	if !enabled || ephemeral || state == StateStandby {
		return
	}
	if state == StateReconnecting || active == nil {
		m.rotateProfile()
		return
	}

	ctx, cancel := context.WithTimeout(m.ctx, m.healthTimeout)
	err := active.HealthCheck(ctx)
	cancel()
	if err == nil {
		m.stateMu.Lock()
		if m.state == StateConnected && m.active == active {
			m.consecFails = 0
		}
		m.stateMu.Unlock()
		return
	}

	m.stateMu.Lock()
	if m.state != StateConnected || m.active != active {
		m.stateMu.Unlock()
		return
	}
	m.consecFails++
	fails := m.consecFails
	m.lastError = err.Error()
	m.stateMu.Unlock()

	if fails >= 2 {
		m.rotateProfile()
	}
}

func (m *Manager) rotateProfile() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.RLock()
	if !m.settings.AutoFailover || m.ephemeral || m.state == StateStandby {
		m.stateMu.RUnlock()
		return
	}
	curName := m.activeName
	bypass := m.settings.BypassLAN
	old := m.active
	m.stateMu.RUnlock()

	if old != nil {
		_ = old.Close()
	}
	m.stateMu.Lock()
	m.active = nil
	m.state = StateReconnecting
	m.stateMu.Unlock()

	profiles, err := m.ListProfiles()
	if err != nil || len(profiles) == 0 {
		m.stateMu.Lock()
		m.lastError = "no saved profiles available for failover"
		m.stateMu.Unlock()
		return
	}

	order := make([]string, 0, len(profiles))
	curIdx := -1
	for i, p := range profiles {
		if p.Name == curName {
			curIdx = i
			break
		}
	}
	start := 0
	if curIdx >= 0 {
		start = (curIdx + 1) % len(profiles)
	}
	for i := 0; i < len(profiles); i++ {
		order = append(order, profiles[(start+i)%len(profiles)].Name)
	}

	for _, name := range order {
		select {
		case <-m.stopCh:
			return
		default:
		}
		_, full, err := m.profilePath(name)
		if err != nil {
			continue
		}
		cfg, _, err := wgconf.ParseFile(full)
		if err != nil {
			continue
		}
		cand, err := m.tunnelFactory(cfg, bypass)
		if err != nil {
			m.stateMu.Lock()
			m.lastError = err.Error()
			m.stateMu.Unlock()
			continue
		}
		ctx, cancel := context.WithTimeout(m.ctx, m.healthTimeout)
		herr := cand.HealthCheck(ctx)
		cancel()
		if herr != nil {
			_ = cand.Close()
			m.stateMu.Lock()
			m.lastError = herr.Error()
			m.stateMu.Unlock()
			continue
		}

		m.stateMu.Lock()
		m.active = cand
		m.activeName = name
		m.activeSummary = cfg.Summary(name)
		m.state = StateConnected
		m.connectedAt = time.Now()
		m.lastError = ""
		m.consecFails = 0
		m.failoverCount++
		m.lastTxBytes = 0
		m.lastRxBytes = 0
		m.txMbps = 0
		m.rxMbps = 0
		m.lastSampleAt = time.Now()
		m.settings.LastProfile = name
		_ = m.saveSettingsLocked()
		m.stateMu.Unlock()
		return
	}
}
