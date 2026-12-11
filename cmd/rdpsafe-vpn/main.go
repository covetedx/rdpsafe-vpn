package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/manager"
	"github.com/covetedx/rdpsafe-vpn/internal/proxy"
	"github.com/covetedx/rdpsafe-vpn/internal/tunnel"
	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
)

func listenPort(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

var version = "1.0.1"

func isUnderDir(path, parent string) bool {
	pClean := filepath.Clean(path)
	parClean := filepath.Clean(parent)
	if pClean == "" || parClean == "" {
		return false
	}
	rel, err := filepath.Rel(parClean, pClean)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "..")
}

func resolveDataDir(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		if err := os.MkdirAll(explicit, 0700); err != nil {
			return "", err
		}
		return explicit, nil
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		if !isUnderDir(exeDir, os.TempDir()) {
			portable := filepath.Join(exeDir, "data")
			if err := os.MkdirAll(portable, 0700); err == nil {
				probe := filepath.Join(portable, ".write-probe")
				if f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600); err == nil {
					_ = f.Close()
					_ = os.Remove(probe)
					return portable, nil
				}
			}
		}
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	fallback := filepath.Join(cfgDir, "rdpsafe-vpn")
	if err := os.MkdirAll(fallback, 0700); err != nil {
		return "", err
	}
	return fallback, nil
}

func main() {
	confFlag := flag.String("conf", "", "WireGuard .conf path to run ephemerally without saving to profiles/")
	profileFlag := flag.String("profile", "", "Saved profile filename to connect automatically on startup")
	dataDirFlag := flag.String("data-dir", "", "Directory for saved profiles and settings.json")
	socksListen := flag.String("socks5", "127.0.0.1:10808", "Local SOCKS5 proxy listen address")
	httpListen := flag.String("http", "127.0.0.1:10809", "Local HTTP/HTTPS proxy listen address")
	uiListen := flag.String("ui", "127.0.0.1:10810", "Local Web UI listen address (loopback only)")
	allowLAN := flag.Bool("allow-lan", false, "Allow non-loopback bind addresses on -socks5 and -http")
	bypassLAN := flag.Bool("bypass-lan", true, "Route literal loopback/RFC1918/metadata IPs directly")
	autoFailover := flag.Bool("failover", false, "Automatically rotate profiles on repeated health probe failures")
	enableSysProxy := flag.Bool("system-proxy", false, "Enable Windows System Proxy when connected via -conf or -profile")
	noOpen := flag.Bool("no-open", false, "Do not open the Web Control Panel automatically")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("rdpsafe-vpn %s\n", version)
		return
	}

	if !isLoopbackListenAddr(*uiListen) {
		fatalExit("refusing non-loopback -ui address %q (use SSH port forwarding for headless servers)", *uiListen)
	}
	if !*allowLAN {
		if !isLoopbackListenAddr(*socksListen) {
			fatalExit("refusing non-loopback -socks5 address %q without -allow-lan", *socksListen)
		}
		if !isLoopbackListenAddr(*httpListen) {
			fatalExit("refusing non-loopback -http address %q without -allow-lan", *httpListen)
		}
	}

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicitFlags[f.Name] = true })

	dataDir, err := resolveDataDir(*dataDirFlag)
	if err != nil {
		fatalExit("prepare data directory: %v", err)
	}

	socksLn, actualSocks, socksSwitched, err := listenWithFallback(*socksListen, !explicitFlags["socks5"])
	if err != nil {
		fatalExit("Cannot bind SOCKS5 proxy on %s (port is already in use by another app): %v", *socksListen, err)
	}
	httpLn, actualHTTP, httpSwitched, err := listenWithFallback(*httpListen, !explicitFlags["http"])
	if err != nil {
		_ = socksLn.Close()
		fatalExit("Cannot bind HTTP proxy on %s (port is already in use by another app): %v", *httpListen, err)
	}
	uiLn, actualUI, uiSwitched, err := listenWithFallback(*uiListen, !explicitFlags["ui"])
	if err != nil {
		_ = socksLn.Close()
		_ = httpLn.Close()
		fatalExit("Cannot bind Web UI on %s (port is already in use by another app): %v", *uiListen, err)
	}

	var switchedNotes []string
	if socksSwitched {
		switchedNotes = append(switchedNotes, fmt.Sprintf("SOCKS5 %s -> %s", *socksListen, actualSocks))
	}
	if httpSwitched {
		switchedNotes = append(switchedNotes, fmt.Sprintf("HTTP %s -> %s", *httpListen, actualHTTP))
	}
	if uiSwitched {
		switchedNotes = append(switchedNotes, fmt.Sprintf("Web UI %s -> %s", *uiListen, actualUI))
	}
	portNotice := ""
	if len(switchedNotes) > 0 {
		portNotice = "Default port was already in use; automatically switched: " + strings.Join(switchedNotes, ", ")
		log.Printf("warning: %s", portNotice)
	}

	sysProxy := NewSystemProxyController()
	httpTarget := normalizeLocalTarget(actualHTTP)
	socksTarget := normalizeLocalTarget(actualSocks)
	sysProxy.RecoverStale(httpTarget)

	dialGuard := tunnel.DialGuard{
		BlockLoopback: *allowLAN,
		BlockedPorts:  []int{listenPort(actualUI), listenPort(actualHTTP), listenPort(actualSocks)},
	}

	var mgr *manager.Manager
	mgr, err = manager.New(manager.Options{
		DataDir:   dataDir,
		DialGuard: dialGuard,
		OnDisconnect: func() {
			_ = sysProxy.Restore()
			if mgr != nil {
				_ = mgr.SetSystemProxyFlag(false, false)
			}
		},
	})
	if err != nil {
		_ = socksLn.Close()
		_ = httpLn.Close()
		_ = uiLn.Close()
		fatalExit("initialize manager: %v", err)
	}
	mgr.SetListenAddrs(actualSocks, actualHTTP, actualUI)

	if explicitFlags["bypass-lan"] {
		_ = mgr.SetBypassLAN(*bypassLAN)
	}
	if explicitFlags["failover"] {
		_ = mgr.SetAutoFailover(*autoFailover)
	}

	proxy.ServeSocks5Listener(socksLn, mgr.ActiveDialer)
	proxy.ServeHTTPListener(httpLn, mgr.ActiveDialer)

	if strings.TrimSpace(*confFlag) != "" {
		cfg, _, err := wgconf.ParseFile(*confFlag)
		if err != nil {
			_ = socksLn.Close()
			_ = httpLn.Close()
			_ = uiLn.Close()
			mgr.Shutdown()
			fatalExit("parse -conf %q: %v", *confFlag, err)
		}
		if err := mgr.ConnectEphemeral(filepath.Base(*confFlag), cfg); err != nil {
			_ = socksLn.Close()
			_ = httpLn.Close()
			_ = uiLn.Close()
			mgr.Shutdown()
			fatalExit("connect -conf %q: %v", *confFlag, err)
		}
		log.Printf("connected ephemeral profile %s", filepath.Base(*confFlag))
	} else if strings.TrimSpace(*profileFlag) != "" {
		if err := mgr.ConnectProfile(*profileFlag); err != nil {
			_ = socksLn.Close()
			_ = httpLn.Close()
			_ = uiLn.Close()
			mgr.Shutdown()
			fatalExit("connect -profile %q: %v", *profileFlag, err)
		}
		log.Printf("connected profile %s", *profileFlag)
	}

	if *enableSysProxy && sysProxy.Supported() && mgr.ActiveDialer() != nil {
		if err := sysProxy.Enable(httpTarget); err != nil {
			log.Printf("warning: enable Windows System Proxy failed: %v", err)
		} else {
			_ = mgr.SetSystemProxyFlag(true, false)
		}
	}

	dash := NewDashboard(mgr, sysProxy, httpTarget, socksTarget, version)
	dash.SetPortNotice(portNotice)
	uiSrv := &http.Server{
		Handler:           dash.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		if err := uiSrv.Serve(uiLn); err != nil && err != http.ErrServerClosed {
			log.Printf("web UI server error: %v", err)
		}
	}()

	uiURL := dashboardBrowserURL(actualUI)
	log.Printf("rdpsafe-vpn %s listening | Web UI: %s | HTTP: %s | SOCKS5: %s | Data: %s",
		version, uiURL, actualHTTP, actualSocks, dataDir)
	if !*noOpen {
		openBrowserURL(uiURL)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Printf("shutting down rdpsafe-vpn...")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = uiSrv.Shutdown(ctx)
	cancel()
	_ = socksLn.Close()
	_ = httpLn.Close()
	mgr.Shutdown()
	_ = sysProxy.Restore()
}
