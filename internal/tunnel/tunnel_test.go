package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
	"golang.zx2c4.com/wireguard/conn"
)

type stubBind struct {
	sent [][]byte
	recv []byte
}

func (s *stubBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := copy(packets[0], s.recv)
		sizes[0] = n
		return 1, nil
	}
	return []conn.ReceiveFunc{fn}, 12345, nil
}
func (s *stubBind) Close() error                                { return nil }
func (s *stubBind) SetMark(uint32) error                        { return nil }
func (s *stubBind) ParseEndpoint(string) (conn.Endpoint, error) { return nil, nil }
func (s *stubBind) BatchSize() int                              { return 1 }
func (s *stubBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, b := range bufs {
		cp := make([]byte, len(b))
		copy(cp, b)
		s.sent = append(s.sent, cp)
	}
	return nil
}

func TestWarpReservedBindInjectAndStrip(t *testing.T) {
	inner := &stubBind{
		recv: []byte{4, 12, 34, 56, 0xaa, 0xbb},
	}
	rb := NewReservedBind(inner, [3]byte{12, 34, 56})

	pkt := []byte{1, 0, 0, 0, 0xde, 0xad}
	if err := rb.Send([][]byte{pkt}, nil); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if len(inner.sent) != 1 || !bytes.Equal(inner.sent[0][:4], []byte{1, 12, 34, 56}) {
		t.Fatalf("expected reserved bytes injected on send, got %x", inner.sent)
	}

	fns, _, err := rb.Open(0)
	if err != nil || len(fns) != 1 {
		t.Fatalf("Open failed: %v", err)
	}
	bufs := [][]byte{make([]byte, 64)}
	sizes := make([]int, 1)
	eps := make([]conn.Endpoint, 1)
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 1 {
		t.Fatalf("Receive failed: n=%d err=%v", n, err)
	}
	if !bytes.Equal(bufs[0][:6], []byte{4, 0, 0, 0, 0xaa, 0xbb}) {
		t.Fatalf("expected reserved bytes zeroed on receive, got %x", bufs[0][:6])
	}
}

func TestRoutingPolicyBypassAllowedIPsAndIPv6(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))

	confText := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0\n"
	cfg, err := wgconf.Parse([]byte(confText))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	pol := newRoutingPolicy(cfg, true, DialGuard{})

	if pol.shouldBypassDirect("10.2.0.1") {
		t.Fatalf("tunnel DNS 10.2.0.1 must route through WireGuard, not direct")
	}

	if !pol.shouldBypassDirect("169.254.169.254") || !pol.shouldBypassDirect("127.0.0.1") || !pol.shouldBypassDirect("localhost") || !pol.shouldBypassDirect("db.oraclevcn.com") {
		t.Fatalf("expected literal local/cloud-metadata targets to bypass when bypassLAN=true")
	}

	if pol.shouldBypassDirect("evil-rebind.example.com") {
		t.Fatalf("external domain must not bypass direct")
	}

	if pol.isAllowedAddr(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatalf("IPv4-only profile must reject IPv6 address")
	}
	if !pol.isAllowedAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("IPv4 address should be allowed by 0.0.0.0/0")
	}

	splitText := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.99.0.2/32\nDNS = 10.99.0.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 10.99.0.0/16\n"
	splitCfg, err := wgconf.Parse([]byte(splitText))
	if err != nil {
		t.Fatalf("Parse split: %v", err)
	}
	splitPol := newRoutingPolicy(splitCfg, true, DialGuard{})
	if splitPol.shouldBypassDirect("10.99.5.10") {
		t.Fatalf("explicit non-default AllowedIPs subnet 10.99.5.10 must route via tunnel, not bypass")
	}
	if splitPol.isAllowedAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("destination outside split-tunnel AllowedIPs must fail closed")
	}
}

func TestTunnelStartStopAndHandshakeParse(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{10}, 32))
	confText := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0\n"
	cfg, err := wgconf.Parse([]byte(confText))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	tun, err := Start(cfg, true)
	if err != nil {
		t.Fatalf("Tunnel Start failed: %v", err)
	}
	defer tun.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := tun.DialContext(ctx, "tcp", "[2606:4700:4700::1111]:443"); err == nil {
		c.Close()
		t.Fatalf("expected IPv6 literal dial on IPv4-only tunnel to fail closed")
	}

	ipcSample := "public_key=aaaa\nallowed_ip=0.0.0.0/0\nlast_handshake_time_sec=1700000000\npublic_key=bbbb\nallowed_ip=10.0.0.0/24\nlast_handshake_time_sec=1700000100\n"
	ts, ok := parseDefaultPeerHandshakeSec(ipcSample)
	if !ok || ts != 1700000000 {
		t.Fatalf("expected default-route peer handshake 1700000000, got %d ok=%v", ts, ok)
	}
}

func TestDialGuardBlocksSelfPortsAndLANLoopbackBridge(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{11}, 32))
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{12}, 32))
	confText := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0\n"
	cfg, err := wgconf.Parse([]byte(confText))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	pol := newRoutingPolicy(cfg, true, DialGuard{
		BlockLoopback: true,
		BlockedPorts:  []int{10808, 10809, 10810},
	})
	if !pol.isBlockedTarget("127.0.0.1", 10810) || !pol.isBlockedTarget("localhost", 10810) || !pol.isBlockedTarget("::1", 8080) {
		t.Fatalf("expected loopback targets to be blocked when BlockLoopback=true")
	}
	if pol.shouldBypassDirect("127.0.0.1") || pol.shouldBypassDirect("localhost") {
		t.Fatalf("loopback must not bypass when BlockLoopback=true")
	}
	if !pol.shouldBypassDirect("192.168.1.5") {
		t.Fatalf("RFC1918 LAN target should still bypass when bypassLAN=true")
	}

	polLocal := newRoutingPolicy(cfg, true, DialGuard{
		BlockLoopback: false,
		BlockedPorts:  []int{10808, 10809, 10810},
	})
	if !polLocal.isBlockedTarget("127.0.0.1", 10810) || !polLocal.isBlockedTarget("localhost", 10809) {
		t.Fatalf("own UI/proxy loopback ports must always be blocked")
	}
	if polLocal.isBlockedTarget("127.0.0.1", 8080) {
		t.Fatalf("unrelated local port should be allowed when BlockLoopback=false")
	}

	if _, err := pol.selectDirectAddr([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, 10810); err == nil {
		t.Fatalf("mDNS-resolved loopback IP must be blocked when BlockLoopback=true")
	}
	if _, err := polLocal.selectDirectAddr([]netip.Addr{netip.MustParseAddr("::1")}, 10810); err == nil {
		t.Fatalf("mDNS-resolved loopback IP targeting UI port must always be blocked")
	}
	ip, err := pol.selectDirectAddr([]netip.Addr{netip.MustParseAddr("192.168.1.44")}, 8080)
	if err != nil || ip != netip.MustParseAddr("192.168.1.44") {
		t.Fatalf("expected RFC1918 resolved direct IP to pass, got %v err=%v", ip, err)
	}
}
