//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	proxyBypassList      = `localhost;127.*;10.*;169.254.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>`

	wininetSettingsChanged = 39
	wininetRefresh         = 37
)

var (
	modAdvapi32         = syscall.NewLazyDLL("advapi32.dll")
	procRegSetValueExW  = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW = modAdvapi32.NewProc("RegDeleteValueW")
	modWininet          = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptW = modWininet.NewProc("InternetSetOptionW")
)

type savedProxyState struct {
	hasEnable   bool
	enableVal   uint32
	hasServer   bool
	serverVal   string
	hasOverride bool
	overrideVal string
}

type SystemProxyController struct {
	mu      sync.Mutex
	enabled bool
	saved   *savedProxyState
}

func NewSystemProxyController() *SystemProxyController {
	return &SystemProxyController{}
}

func (c *SystemProxyController) Supported() bool { return true }

func (c *SystemProxyController) Enabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enabled
}

func isSelfProxyServer(regServerVal, ownHTTPAddr string) bool {
	regServerVal = strings.TrimSpace(regServerVal)
	ownHTTPAddr = strings.TrimSpace(ownHTTPAddr)
	if regServerVal == "" || ownHTTPAddr == "" {
		return false
	}
	ownHost, ownPort, err := net.SplitHostPort(ownHTTPAddr)
	if err != nil || ownPort == "" {
		return false
	}
	ownHost = strings.ToLower(strings.Trim(ownHost, "[]"))
	ownIsLoopback := ownHost == "" || ownHost == "0.0.0.0" || ownHost == "::" || ownHost == "127.0.0.1" || ownHost == "localhost" || ownHost == "::1"

	entries := strings.Split(regServerVal, ";")
	matchedAny := false
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if eq := strings.IndexByte(entry, '='); eq != -1 {
			entry = strings.TrimSpace(entry[eq+1:])
		}
		entry = strings.TrimPrefix(strings.ToLower(entry), "http://")
		entry = strings.TrimPrefix(entry, "https://")
		entry = strings.TrimSuffix(entry, "/")
		h, p, err := net.SplitHostPort(entry)
		if err != nil || p != ownPort {
			return false
		}
		h = strings.Trim(h, "[]")
		if ownIsLoopback {
			if h != "127.0.0.1" && h != "localhost" && h != "::1" {
				return false
			}
		} else if h != ownHost {
			return false
		}
		matchedAny = true
	}
	return matchedAny
}

func (c *SystemProxyController) RecoverStale(ownHTTPAddr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.enabled {
		return
	}
	var key syscall.Handle
	subkey, _ := syscall.UTF16PtrFromString(internetSettingsPath)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_QUERY_VALUE|syscall.KEY_SET_VALUE, &key); err != nil {
		return
	}
	defer syscall.RegCloseKey(key)

	en, hasEn := regReadDWORD(key, "ProxyEnable")
	srv, hasSrv := regReadString(key, "ProxyServer")
	if hasEn && en == 1 && hasSrv && isSelfProxyServer(srv, ownHTTPAddr) {
		_ = regWriteDWORD(key, "ProxyEnable", 0)
		_ = regDeleteValue(key, "ProxyServer")
		_ = regDeleteValue(key, "ProxyOverride")
		notifyWinINET()
	}
}

func (c *SystemProxyController) Enable(httpProxyAddr string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var key syscall.Handle
	subkey, _ := syscall.UTF16PtrFromString(internetSettingsPath)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_QUERY_VALUE|syscall.KEY_SET_VALUE, &key); err != nil {
		return fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer syscall.RegCloseKey(key)

	if c.saved == nil {
		st := &savedProxyState{}
		if v, ok := regReadDWORD(key, "ProxyEnable"); ok {
			st.hasEnable = true
			st.enableVal = v
		}
		if v, ok := regReadString(key, "ProxyServer"); ok {
			st.hasServer = true
			st.serverVal = v
		}
		if v, ok := regReadString(key, "ProxyOverride"); ok {
			st.hasOverride = true
			st.overrideVal = v
		}

		if st.hasServer && isSelfProxyServer(st.serverVal, httpProxyAddr) {
			st.hasEnable = true
			st.enableVal = 0
			st.hasServer = false
			st.serverVal = ""
			st.hasOverride = false
			st.overrideVal = ""
		}
		c.saved = st
	}

	if err := regWriteString(key, "ProxyServer", httpProxyAddr); err != nil {
		return err
	}
	if err := regWriteString(key, "ProxyOverride", proxyBypassList); err != nil {
		return err
	}
	if err := regWriteDWORD(key, "ProxyEnable", 1); err != nil {
		return err
	}

	notifyWinINET()
	c.enabled = true
	return nil
}

func (c *SystemProxyController) Restore() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled || c.saved == nil {
		c.enabled = false
		return nil
	}

	var key syscall.Handle
	subkey, _ := syscall.UTF16PtrFromString(internetSettingsPath)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_SET_VALUE, &key); err != nil {
		return err
	}
	defer syscall.RegCloseKey(key)

	if c.saved.hasEnable {
		_ = regWriteDWORD(key, "ProxyEnable", c.saved.enableVal)
	} else {
		_ = regWriteDWORD(key, "ProxyEnable", 0)
	}
	if c.saved.hasServer {
		_ = regWriteString(key, "ProxyServer", c.saved.serverVal)
	} else {
		_ = regDeleteValue(key, "ProxyServer")
	}
	if c.saved.hasOverride {
		_ = regWriteString(key, "ProxyOverride", c.saved.overrideVal)
	} else {
		_ = regDeleteValue(key, "ProxyOverride")
	}

	notifyWinINET()
	c.enabled = false
	c.saved = nil
	return nil
}

func notifyWinINET() {
	_, _, _ = procInternetSetOptW.Call(0, wininetSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptW.Call(0, wininetRefresh, 0, 0)
}

func regReadDWORD(key syscall.Handle, name string) (uint32, bool) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var typ uint32
	var buf [4]byte
	n := uint32(len(buf))
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &typ, &buf[0], &n); err != nil || typ != syscall.REG_DWORD || n != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(buf[:]), true
}

func regReadString(key syscall.Handle, name string) (string, bool) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var typ uint32
	var n uint32
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &typ, nil, &n); err != nil || n == 0 {
		return "", false
	}
	if typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ {
		return "", false
	}
	buf := make([]uint16, n/2+1)
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}

func regWriteDWORD(key syscall.Handle, name string, val uint32) error {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], val)
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(key),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(syscall.REG_DWORD),
		uintptr(unsafe.Pointer(&buf[0])),
		4,
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func regWriteString(key syscall.Handle, name, val string) error {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	u16 := utf16.Encode([]rune(val + "\x00"))
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(key),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(syscall.REG_SZ),
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)*2),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}

func regDeleteValue(key syscall.Handle, name string) error {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	r1, _, _ := procRegDeleteValueW.Call(uintptr(key), uintptr(unsafe.Pointer(namePtr)))
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}
