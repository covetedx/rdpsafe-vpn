package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/covetedx/rdpsafe-vpn/internal/wgconf"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Stats struct {
	TxBytes       uint64 `json:"tx_bytes"`
	RxBytes       uint64 `json:"rx_bytes"`
	ActiveStreams int64  `json:"active_streams"`
	HandshakeAge  int64  `json:"handshake_age_sec"`
	HasHandshake  bool   `json:"has_handshake"`
}

var localBypassCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
}

type DialGuard struct {
	BlockLoopback bool
	BlockedPorts  []int
}

type routingPolicy struct {
	bypassLAN      bool
	hasIPv6        bool
	blockLoopback  bool
	blockedPorts   map[int]struct{}
	dnsSet         map[netip.Addr]struct{}
	allowed        []netip.Prefix
	explicitTunnel []netip.Prefix
}

func newRoutingPolicy(cfg *wgconf.Config, bypassLAN bool, guard DialGuard) *routingPolicy {
	p := &routingPolicy{
		bypassLAN:     bypassLAN,
		hasIPv6:       cfg.HasIPv6,
		blockLoopback: guard.BlockLoopback,
		blockedPorts:  make(map[int]struct{}, len(guard.BlockedPorts)),
		dnsSet:        make(map[netip.Addr]struct{}, len(cfg.DNS)),
	}
	for _, port := range guard.BlockedPorts {
		if port > 0 && port <= 65535 {
			p.blockedPorts[port] = struct{}{}
		}
	}
	for _, d := range cfg.DNS {
		p.dnsSet[d.Unmap()] = struct{}{}
	}
	for _, peer := range cfg.Peers {
		for _, pfx := range peer.AllowedIPs {
			p.allowed = append(p.allowed, pfx)
			if pfx.Bits() > 1 {
				p.explicitTunnel = append(p.explicitTunnel, pfx)
			}
		}
	}
	return p
}

func isLoopbackTargetHost(host string) bool {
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

func (p *routingPolicy) isBlockedTarget(host string, port int) bool {
	if !isLoopbackTargetHost(host) {
		return false
	}
	if p.blockLoopback {
		return true
	}
	_, blocked := p.blockedPorts[port]
	return blocked
}

func (p *routingPolicy) selectDirectAddr(resolved []netip.Addr, port int) (netip.Addr, error) {
	var chosen netip.Addr
	for _, raw := range resolved {
		ip := raw.Unmap()
		if !ip.IsValid() {
			continue
		}
		if p.isBlockedTarget(ip.String(), port) {
			return netip.Addr{}, fmt.Errorf("resolved address %s blocked by local loopback guard", ip)
		}
		if ip.Is4() && (!chosen.IsValid() || !chosen.Is4()) {
			chosen = ip
		} else if !chosen.IsValid() {
			chosen = ip
		}
	}
	if !chosen.IsValid() {
		return netip.Addr{}, errors.New("no valid direct address resolved")
	}
	return chosen, nil
}

func (p *routingPolicy) shouldBypassDirect(host string) bool {
	if !p.bypassLAN {
		return false
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return false
	}
	if p.blockLoopback && isLoopbackTargetHost(h) {
		return false
	}
	if h == "localhost" ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".oraclevcn.com") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if _, isTunnelDNS := p.dnsSet[ip]; isTunnelDNS {
		return false
	}
	for _, pfx := range p.explicitTunnel {
		if pfx.Contains(ip) {
			return false
		}
	}
	for _, pfx := range localBypassCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *routingPolicy) isAllowedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is6() && !p.hasIPv6 {
		return false
	}
	for _, pfx := range p.allowed {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

type Tunnel struct {
	cfg           *wgconf.Config
	guard         DialGuard
	tunDev        tun.Device
	tnet          *netstack.Net
	dev           *device.Device
	bypassLAN     atomic.Bool
	policyMu      sync.RWMutex
	policy        *routingPolicy
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	activeStreams atomic.Int64
	closeOnce     sync.Once
	closed        atomic.Bool
}

func resolvePeerEndpoints(ctx context.Context, cfg *wgconf.Config) (map[int]string, error) {
	out := make(map[int]string, len(cfg.Peers))
	for i, peer := range cfg.Peers {
		if ip, err := netip.ParseAddr(peer.EndpointHost); err == nil {
			out[i] = net.JoinHostPort(ip.String(), strconv.Itoa(peer.EndpointPort))
			continue
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, peer.EndpointHost)
		if err != nil {
			return nil, fmt.Errorf("resolve peer endpoint %q: %w", peer.EndpointHost, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve peer endpoint %q: no addresses returned", peer.EndpointHost)
		}
		var chosen net.IP
		for _, ip := range ips {
			if v4 := ip.IP.To4(); v4 != nil {
				chosen = v4
				break
			}
			if chosen == nil {
				chosen = ip.IP
			}
		}
		out[i] = net.JoinHostPort(chosen.String(), strconv.Itoa(peer.EndpointPort))
	}
	return out, nil
}

func Start(cfg *wgconf.Config, bypassLAN bool) (*Tunnel, error) {
	return StartWithGuard(cfg, bypassLAN, DialGuard{})
}

func StartWithGuard(cfg *wgconf.Config, bypassLAN bool, guard DialGuard) (*Tunnel, error) {
	if cfg == nil {
		return nil, errors.New("nil WireGuard config")
	}

	resolveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	resolvedEPs, err := resolvePeerEndpoints(resolveCtx, cfg)
	cancel()
	if err != nil {
		return nil, err
	}

	localAddrs := make([]netip.Addr, 0, len(cfg.Addresses))
	for _, pfx := range cfg.Addresses {
		localAddrs = append(localAddrs, pfx.Addr())
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, cfg.DNS, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}

	var bind conn.Bind = conn.NewDefaultBind()
	if cfg.HasReserved {
		bind = NewReservedBind(bind, cfg.Reserved)
	}

	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	uapi, err := cfg.ToUAPI(resolvedEPs)
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure WireGuard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring WireGuard device up: %w", err)
	}

	t := &Tunnel{
		cfg:    cfg,
		guard:  guard,
		tunDev: tunDev,
		tnet:   tnet,
		dev:    dev,
		policy: newRoutingPolicy(cfg, bypassLAN, guard),
	}
	t.bypassLAN.Store(bypassLAN)
	return t, nil
}

func (t *Tunnel) SetBypassLAN(enabled bool) {
	t.bypassLAN.Store(enabled)
	t.policyMu.Lock()
	t.policy = newRoutingPolicy(t.cfg, enabled, t.guard)
	t.policyMu.Unlock()
}

func (t *Tunnel) getPolicy() *routingPolicy {
	t.policyMu.RLock()
	p := t.policy
	t.policyMu.RUnlock()
	return p
}

func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		if t.dev != nil {
			t.dev.Close()
		}
	})
	return nil
}

func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if t.closed.Load() {
		return nil, errors.New("tunnel closed")
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", address, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	cleanHost := strings.Trim(host, "[]")
	pol := t.getPolicy()
	if pol.isBlockedTarget(host, portNum) {
		return nil, fmt.Errorf("destination %s blocked by local loopback guard", address)
	}
	if pol.shouldBypassDirect(host) {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 20 * time.Second}
		dialAddr := address
		if _, err := netip.ParseAddr(cleanHost); err != nil {
			ips, lerr := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
			if lerr != nil || len(ips) == 0 {
				if lerr != nil {
					return nil, fmt.Errorf("direct DNS lookup failed for %s: %w", cleanHost, lerr)
				}
				return nil, fmt.Errorf("direct DNS lookup failed for %s: no addresses returned", cleanHost)
			}
			parsed := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				if addr, ok := netip.AddrFromSlice(ip.IP); ok {
					parsed = append(parsed, addr.Unmap())
				}
			}
			chosen, serr := pol.selectDirectAddr(parsed, portNum)
			if serr != nil {
				return nil, serr
			}
			dialAddr = net.JoinHostPort(chosen.String(), portStr)
		}
		c, err := d.DialContext(ctx, network, dialAddr)
		if err != nil {
			return nil, err
		}
		return t.wrapConn(c), nil
	}

	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		ip = ip.Unmap()
		if !pol.isAllowedAddr(ip) {
			return nil, fmt.Errorf("destination %s blocked by profile AllowedIPs/IPv6 policy", ip)
		}
		c, err := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, uint16(portNum)))
		if err != nil {
			return nil, err
		}
		return t.wrapConn(c), nil
	}

	resolved, err := t.tnet.LookupContextHost(ctx, cleanHost)
	if err != nil || len(resolved) == 0 {
		return nil, fmt.Errorf("in-tunnel DNS lookup failed for %s: %w", cleanHost, err)
	}

	var targetIP netip.Addr
	for _, s := range resolved {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !pol.isAllowedAddr(ip) {
			continue
		}
		if ip.Is4() {
			targetIP = ip
			break
		}
		if !targetIP.IsValid() {
			targetIP = ip
		}
	}
	if !targetIP.IsValid() {
		return nil, fmt.Errorf("no allowed IP resolved in tunnel for %s", cleanHost)
	}

	c, err := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(targetIP, uint16(portNum)))
	if err != nil {
		return nil, err
	}
	return t.wrapConn(c), nil
}

func (t *Tunnel) HealthCheck(ctx context.Context) error {
	if t.closed.Load() {
		return errors.New("tunnel closed")
	}
	pol := t.getPolicy()
	dnsTarget := netip.MustParseAddr("1.1.1.1")
	if len(t.cfg.DNS) > 0 {
		dnsTarget = t.cfg.DNS[0]
	}
	if !pol.isAllowedAddr(dnsTarget) {
		st := t.Stats()
		if st.HasHandshake && st.HandshakeAge < 180 {
			return nil
		}
		return errors.New("no recent WireGuard handshake for split-tunnel profile")
	}

	if err := probeDNSUDP(ctx, t.tnet, netip.AddrPortFrom(dnsTarget, 53)); err == nil {
		return nil
	}
	c, err := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(dnsTarget, 53))
	if err == nil {
		_ = c.Close()
		return nil
	}
	c2, err2 := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 443))
	if err2 == nil {
		_ = c2.Close()
		return nil
	}
	return fmt.Errorf("tunnel health probe failed: %w", err)
}

func probeDNSUDP(ctx context.Context, tnet *netstack.Net, target netip.AddrPort) error {
	uc, err := tnet.DialUDPAddrPort(netip.AddrPort{}, target)
	if err != nil {
		return err
	}
	defer uc.Close()

	dl := time.Now().Add(4 * time.Second)
	if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
		dl = ctxDl
	}
	_ = uc.SetDeadline(dl)

	query := []byte{
		0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x02, 0x00, 0x01,
	}
	if _, err := uc.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := uc.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || buf[0] != 0xab || buf[1] != 0xcd {
		return errors.New("invalid DNS response")
	}
	return nil
}

func parseDefaultPeerHandshakeSec(ipc string) (int64, bool) {
	var bestDefault int64
	var bestAny int64
	var curHandshake int64
	var curIsDefault bool
	inPeer := false

	flush := func() {
		if !inPeer || curHandshake <= 0 {
			return
		}
		if curIsDefault && curHandshake > bestDefault {
			bestDefault = curHandshake
		}
		if curHandshake > bestAny {
			bestAny = curHandshake
		}
	}

	sc := bufio.NewScanner(strings.NewReader(ipc))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			inPeer = true
			curHandshake = 0
			curIsDefault = false
		case "allowed_ip":
			if v == "0.0.0.0/0" || v == "::/0" {
				curIsDefault = true
			}
		case "last_handshake_time_sec":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				curHandshake = n
			}
		}
	}
	flush()

	if bestDefault > 0 {
		return bestDefault, true
	}
	if bestAny > 0 {
		return bestAny, true
	}
	return 0, false
}

func (t *Tunnel) Stats() Stats {
	st := Stats{
		TxBytes:       t.txBytes.Load(),
		RxBytes:       t.rxBytes.Load(),
		ActiveStreams: t.activeStreams.Load(),
	}
	if !t.closed.Load() && t.dev != nil {
		if ipc, err := t.dev.IpcGet(); err == nil {
			if ts, ok := parseDefaultPeerHandshakeSec(ipc); ok {
				age := time.Now().Unix() - ts
				if age < 0 {
					age = 0
				}
				st.HasHandshake = true
				st.HandshakeAge = age
			}
		}
	}
	return st
}

type closeWriter interface {
	CloseWrite() error
}

type countedConn struct {
	net.Conn
	tun       *Tunnel
	closeOnce sync.Once
}

func (t *Tunnel) wrapConn(c net.Conn) net.Conn {
	t.activeStreams.Add(1)
	return &countedConn{Conn: c, tun: t}
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.tun.rxBytes.Add(uint64(n))
	}
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.tun.txBytes.Add(uint64(n))
	}
	return n, err
}

func (c *countedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *countedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.tun.activeStreams.Add(-1)
		err = c.Conn.Close()
	})
	return err
}
