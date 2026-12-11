package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEnsureHostPort(t *testing.T) {
	cases := []struct {
		in   string
		def  string
		want string
	}{
		{"example.com", "443", "example.com:443"},
		{"example.com:", "443", "example.com:443"},
		{"[2001:db8::1]:443", "443", "[2001:db8::1]:443"},
		{"[2001:db8::1]", "443", "[2001:db8::1]:443"},
		{"[2001:db8::1]:", "443", "[2001:db8::1]:443"},
	}
	for _, tc := range cases {
		got, err := EnsureHostPort(tc.in, tc.def)
		if err != nil || got != tc.want {
			t.Errorf("EnsureHostPort(%q, %q) = (%q, %v), want %q", tc.in, tc.def, got, err, tc.want)
		}
	}
}

func TestProxiesFailClosedWhenDisconnected(t *testing.T) {
	nilDialer := func() DialFunc { return nil }

	httpLn, err := ServeHTTP("127.0.0.1:0", nilDialer)
	if err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	defer httpLn.Close()

	c, err := net.DialTimeout("tcp", httpLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial http: %v", err)
	}
	_, _ = fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	raw, _ := io.ReadAll(c)
	c.Close()
	if !strings.Contains(string(raw), "503 Service Unavailable") {
		t.Fatalf("expected 503 when disconnected, got %q", string(raw))
	}

	socksLn, err := ServeSocks5("127.0.0.1:0", nilDialer)
	if err != nil {
		t.Fatalf("ServeSocks5: %v", err)
	}
	defer socksLn.Close()

	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var resp [2]byte
	if _, err := io.ReadFull(sc, resp[:]); err == nil && resp[1] == 0x00 {

		_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50})
		var rep [4]byte
		if _, err := io.ReadFull(sc, rep[:]); err == nil && rep[1] == 0x00 {
			t.Fatalf("expected SOCKS5 to fail closed when disconnected")
		}
	}
}

func TestHTTPAndSocks5EndToEndAndErrorCodes(t *testing.T) {
	var gotConnHdr string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotConnHdr = r.Header.Get("Connection")
		_, _ = w.Write([]byte("ok-from-rdpsafe-vpn"))
	}))
	defer origin.Close()

	directDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "fail.invalid:") {
			return nil, errors.New("unreachable")
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	}

	httpLn, err := ServeHTTP("127.0.0.1:0", func() DialFunc { return directDial })
	if err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	defer httpLn.Close()

	socksLn, err := ServeSocks5("127.0.0.1:0", func() DialFunc { return directDial })
	if err != nil {
		t.Fatalf("ServeSocks5: %v", err)
	}
	defer socksLn.Close()

	pu, _ := url.Parse("http://" + httpLn.Addr().String())
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 4 * time.Second}
	resp, err := hc.Get(origin.URL)
	if err != nil {
		t.Fatalf("HTTP proxy GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok-from-rdpsafe-vpn" || !strings.EqualFold(gotConnHdr, "close") {
		t.Fatalf("unexpected HTTP proxy result: body=%q conn=%q", string(body), gotConnHdr)
	}

	c, _ := net.Dial("tcp", httpLn.Addr().String())
	_, _ = fmt.Fprintf(c, "CONNECT fail.invalid:443 HTTP/1.1\r\nHost: fail.invalid:443\r\n\r\n")
	rawErr, _ := io.ReadAll(c)
	c.Close()
	if !strings.Contains(string(rawErr), "502 Bad Gateway") {
		t.Fatalf("expected 502 Bad Gateway, got %q", string(rawErr))
	}

	targetAddr := strings.TrimPrefix(origin.URL, "http://")
	h, pStr, _ := net.SplitHostPort(targetAddr)
	var portNum uint16
	_, _ = fmt.Sscanf(pStr, "%d", &portNum)
	sc, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	_, _ = io.ReadFull(sc, greet[:])
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(h))}, []byte(h)...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], portNum)
	req = append(req, pb[:]...)
	_, _ = sc.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(sc, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 connect reply failed: %x err=%v", rep, err)
	}
	_, _ = fmt.Fprintf(sc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr)
	br := bufio.NewReader(sc)
	all, _ := io.ReadAll(br)
	if !strings.Contains(string(all), "ok-from-rdpsafe-vpn") {
		t.Fatalf("SOCKS5 body mismatch: %q", string(all))
	}
}
