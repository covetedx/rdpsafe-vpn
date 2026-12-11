package main

import (
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func openBrowserURL(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err == nil {
		go func() {
			_ = cmd.Wait()
		}()
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func isLoopbackListenAddr(addr string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" || host == "" {
		return false
	}
	return isLoopbackHost(host)
}

func dashboardBrowserURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "http://" + listenAddr
	}
	h := strings.Trim(host, "[]")
	if h == "" || h == "0.0.0.0" {
		h = "127.0.0.1"
	} else if h == "::" {
		h = "::1"
	}
	return "http://" + net.JoinHostPort(h, port)
}

func normalizeLocalTarget(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return listenAddr
	}
	h := strings.Trim(host, "[]")
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, port)
}

func listenWithFallback(addr string, autoFallback bool) (net.Listener, string, bool, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		return ln, ln.Addr().String(), false, nil
	}
	if !autoFallback {
		return nil, "", false, err
	}
	host, portStr, splitErr := net.SplitHostPort(strings.TrimSpace(addr))
	if splitErr != nil {
		return nil, "", false, err
	}
	basePort, convErr := strconv.Atoi(portStr)
	if convErr != nil || basePort <= 0 {
		return nil, "", false, err
	}
	for step := 1; step <= 50; step++ {
		candPort := basePort + step*10
		if candPort > 65535 {
			break
		}
		candAddr := net.JoinHostPort(host, strconv.Itoa(candPort))
		if cln, cerr := net.Listen("tcp", candAddr); cerr == nil {
			return cln, cln.Addr().String(), true, nil
		}
	}
	if cln, cerr := net.Listen("tcp", net.JoinHostPort(host, "0")); cerr == nil {
		return cln, cln.Addr().String(), true, nil
	}
	return nil, "", false, err
}
