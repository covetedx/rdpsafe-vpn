package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/manager"
	"github.com/covetedx/rdpsafe-vpn/internal/verify"
	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
)

//go:embed web/index.html
var indexHTML []byte

type SysProxy interface {
	Supported() bool
	Enabled() bool
	Enable(httpProxyAddr string) error
	Restore() error
}

type Dashboard struct {
	mgr         *manager.Manager
	sysProxy    SysProxy
	httpTarget  string
	socksTarget string
	version     string
	portNotice  string
	verifyFn    func(ctx context.Context) verify.Result
}

func (d *Dashboard) SetPortNotice(msg string) {
	d.portNotice = strings.TrimSpace(msg)
}

func NewDashboard(mgr *manager.Manager, sp SysProxy, httpTarget, socksTarget, version string) *Dashboard {
	checker := verify.NewChecker(httpTarget, socksTarget)
	return &Dashboard{
		mgr:         mgr,
		sysProxy:    sp,
		httpTarget:  httpTarget,
		socksTarget: socksTarget,
		version:     version,
		verifyFn:    checker.Run,
	}
}

func checkLocalHost(r *http.Request) bool {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return isLoopbackHost(h)
	}
	return isLoopbackHost(host)
}

func checkLocalPostOrigin(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		if !strings.EqualFold(u.Host, strings.TrimSpace(r.Host)) {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/profiles", d.handleProfiles)
	mux.HandleFunc("/api/import", d.handleImport)
	mux.HandleFunc("/api/profiles/delete", d.handleDeleteProfile)
	mux.HandleFunc("/api/connect", d.handleConnect)
	mux.HandleFunc("/api/disconnect", d.handleDisconnect)
	mux.HandleFunc("/api/settings", d.handleSettings)
	mux.HandleFunc("/api/sysproxy", d.handleSysProxy)
	mux.HandleFunc("/api/verify", d.handleVerify)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkLocalHost(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host"})
			return
		}
		if r.Method == http.MethodPost && !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = w.Write(indexHTML)
}

type statusResponse struct {
	manager.StatusSnapshot
	SysProxySupported bool   `json:"sysproxy_supported"`
	SysProxyEnabled   bool   `json:"sysproxy_enabled"`
	Version           string `json:"version"`
	PortNotice        string `json:"port_notice,omitempty"`
}

func (d *Dashboard) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	snap := d.mgr.Status()
	resp := statusResponse{
		StatusSnapshot:    snap,
		SysProxySupported: d.sysProxy != nil && d.sysProxy.Supported(),
		SysProxyEnabled:   d.sysProxy != nil && d.sysProxy.Enabled(),
		Version:           d.version,
		PortNotice:        d.portNotice,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (d *Dashboard) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	list, err := d.mgr.ListProfiles()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []wgconf.ProfileSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

func (d *Dashboard) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read upload: " + err.Error()})
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing upload field 'file'"})
			return
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, (32<<20)+1))
		if err != nil || len(raw) > 32<<20 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upload exceeds 32 MB limit"})
			return
		}

		isZip := strings.HasSuffix(strings.ToLower(hdr.Filename), ".zip") ||
			(len(raw) >= 4 && bytes.Equal(raw[:4], []byte{'P', 'K', 0x03, 0x04}))
		if isZip {
			imported, err := d.mgr.ImportZip(raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"imported": imported})
			return
		}

		sum, err := d.mgr.ImportConf(hdr.Filename, raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"imported": []wgconf.ProfileSummary{sum}})
		return
	}

	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "pasted-profile.conf"
	}
	sum, err := d.mgr.ImportConf(req.Name, []byte(req.Content))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"imported": []wgconf.ProfileSummary{sum}})
}

func (d *Dashboard) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile name required"})
		return
	}
	if err := d.mgr.DeleteProfile(req.Name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *Dashboard) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = d.mgr.Settings().LastProfile
	}
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile name required"})
		return
	}
	if err := d.mgr.ConnectProfile(name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": d.mgr.Status()})
}

func (d *Dashboard) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d.mgr.Disconnect()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *Dashboard) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		BypassLAN    *bool `json:"bypass_lan"`
		AutoFailover *bool `json:"auto_failover"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.BypassLAN != nil {
		if err := d.mgr.SetBypassLAN(*req.BypassLAN); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	if req.AutoFailover != nil {
		if err := d.mgr.SetAutoFailover(*req.AutoFailover); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": d.mgr.Settings()})
}

func (d *Dashboard) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.sysProxy == nil || !d.sysProxy.Supported() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Windows System Proxy is not supported on this OS"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Enabled {
		if d.mgr.ActiveDialer() == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connect a VPN profile before enabling Windows System Proxy"})
			return
		}
		if err := d.sysProxy.Enable(d.httpTarget); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = d.mgr.SetSystemProxyFlag(true, false)
	} else {
		if err := d.sysProxy.Restore(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = d.mgr.SetSystemProxyFlag(false, false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": d.sysProxy.Enabled()})
}

func (d *Dashboard) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.mgr.ActiveDialer() == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connect a VPN profile first"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res := d.verifyFn(ctx)
	writeJSON(w, http.StatusOK, res)
}
