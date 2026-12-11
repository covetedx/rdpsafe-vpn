package wgconf

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
)

const (
	DefaultMTU       = 1380
	DefaultKeepalive = 25
	MaxConfBytes     = 256 * 1024
	MaxZipEntries    = 5000
	MaxZipTotalBytes = 64 * 1024 * 1024
)

type Peer struct {
	PublicKey           string         `json:"public_key"`
	PresharedKey        string         `json:"-"`
	EndpointHost        string         `json:"endpoint_host"`
	EndpointPort        int            `json:"endpoint_port"`
	AllowedIPs          []netip.Prefix `json:"allowed_ips"`
	PersistentKeepalive int            `json:"persistent_keepalive"`
}

func (p Peer) Endpoint() string {
	return net.JoinHostPort(p.EndpointHost, strconv.Itoa(p.EndpointPort))
}

type Config struct {
	PrivateKey  string         `json:"-"`
	Addresses   []netip.Prefix `json:"addresses"`
	DNS         []netip.Addr   `json:"dns"`
	MTU         int            `json:"mtu"`
	HasIPv6     bool           `json:"has_ipv6"`
	HasReserved bool           `json:"has_reserved"`
	Reserved    [3]byte        `json:"-"`
	Peers       []Peer         `json:"peers"`
}

type ExtractedConf struct {
	Name   string
	Data   []byte
	Config *Config
}

type ProfileSummary struct {
	Name        string `json:"name"`
	Endpoint    string `json:"endpoint"`
	DNS         string `json:"dns"`
	MTU         int    `json:"mtu"`
	HasIPv6     bool   `json:"has_ipv6"`
	HasReserved bool   `json:"has_reserved"`
	PeerCount   int    `json:"peer_count"`
}

func (c *Config) Summary(name string) ProfileSummary {
	ep := ""
	if len(c.Peers) > 0 {
		ep = c.Peers[0].Endpoint()
	}
	dnsList := make([]string, 0, len(c.DNS))
	for _, d := range c.DNS {
		dnsList = append(dnsList, d.String())
	}
	return ProfileSummary{
		Name:        name,
		Endpoint:    ep,
		DNS:         strings.Join(dnsList, ", "),
		MTU:         c.MTU,
		HasIPv6:     c.HasIPv6,
		HasReserved: c.HasReserved,
		PeerCount:   len(c.Peers),
	}
}

func decodeWGKeyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("invalid key length %d (expected 32 bytes)", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func ParseReserved(raw string) ([3]byte, error) {
	var out [3]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, errors.New("empty reserved value")
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		if len(parts) != 3 {
			return out, fmt.Errorf("expected 3 comma-separated bytes, got %d", len(parts))
		}
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				return out, fmt.Errorf("invalid reserved byte %q", p)
			}
			out[i] = byte(n)
		}
		return out, nil
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(dec) != 3 {
		return out, errors.New("reserved must be 3 comma-separated ints or 3-byte base64")
	}
	copy(out[:], dec)
	return out, nil
}

func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' || line[i] == ';' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseEndpoint(raw string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, fmt.Errorf("invalid endpoint %q: %w", raw, err)
	}
	if host == "" {
		return "", 0, errors.New("empty endpoint host")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid endpoint port %q", portStr)
	}
	return host, port, nil
}

func Parse(data []byte) (*Config, error) {
	if len(data) == 0 {
		return nil, errors.New("empty WireGuard config")
	}
	if len(data) > MaxConfBytes {
		return nil, fmt.Errorf("config exceeds max size (%d bytes)", MaxConfBytes)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	iface := make(map[string]string)
	var peerMaps []map[string]string
	var curPeer map[string]string
	section := ""

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), MaxConfBytes)
	for sc.Scan() {
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				curPeer = make(map[string]string)
				peerMaps = append(peerMaps, curPeer)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		switch section {
		case "interface":
			if k == "address" || k == "dns" {
				if prev := iface[k]; prev != "" {
					iface[k] = prev + "," + v
				} else {
					iface[k] = v
				}
			} else {
				iface[k] = v
			}
		case "peer":
			if curPeer != nil {
				if k == "allowedips" {
					if prev := curPeer[k]; prev != "" {
						curPeer[k] = prev + "," + v
					} else {
						curPeer[k] = v
					}
				} else {
					curPeer[k] = v
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	priv := strings.TrimSpace(iface["privatekey"])
	if priv == "" {
		return nil, errors.New("missing [Interface] PrivateKey")
	}
	if _, err := decodeWGKeyHex(priv); err != nil {
		return nil, fmt.Errorf("invalid [Interface] PrivateKey: %w", err)
	}

	addrRaw := strings.TrimSpace(iface["address"])
	if addrRaw == "" {
		return nil, errors.New("missing [Interface] Address")
	}
	var addrs []netip.Prefix
	hasIPv6 := false
	for _, item := range strings.Split(addrRaw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		pfx, err := parsePrefixOrAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid [Interface] Address %q: %w", item, err)
		}
		if pfx.Addr().Is6() {
			hasIPv6 = true
		}
		addrs = append(addrs, pfx)
	}
	if len(addrs) == 0 {
		return nil, errors.New("no valid [Interface] Address entries")
	}

	var dnsAddrs []netip.Addr
	if dnsRaw := strings.TrimSpace(iface["dns"]); dnsRaw != "" {
		for _, item := range strings.Split(dnsRaw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			ip, err := netip.ParseAddr(item)
			if err != nil {
				continue
			}
			if ip.Is6() && !hasIPv6 {
				continue
			}
			dnsAddrs = append(dnsAddrs, ip)
		}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")}
	}

	mtu := DefaultMTU
	if mtuRaw := strings.TrimSpace(iface["mtu"]); mtuRaw != "" {
		n, err := strconv.Atoi(mtuRaw)
		if err != nil || n < 576 || n > 65535 {
			return nil, fmt.Errorf("invalid [Interface] MTU %q", mtuRaw)
		}
		mtu = n
	}

	cfg := &Config{
		PrivateKey: priv,
		Addresses:  addrs,
		DNS:        dnsAddrs,
		MTU:        mtu,
		HasIPv6:    hasIPv6,
	}
	if resRaw := strings.TrimSpace(iface["reserved"]); resRaw != "" {
		res, err := ParseReserved(resRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid [Interface] Reserved: %w", err)
		}
		cfg.HasReserved = true
		cfg.Reserved = res
	}

	if len(peerMaps) == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	for i, pm := range peerMaps {
		pub := strings.TrimSpace(pm["publickey"])
		if pub == "" {
			return nil, fmt.Errorf("peer %d missing PublicKey", i+1)
		}
		if _, err := decodeWGKeyHex(pub); err != nil {
			return nil, fmt.Errorf("peer %d invalid PublicKey: %w", i+1, err)
		}
		psk := strings.TrimSpace(pm["presharedkey"])
		if psk != "" {
			if _, err := decodeWGKeyHex(psk); err != nil {
				return nil, fmt.Errorf("peer %d invalid PresharedKey: %w", i+1, err)
			}
		}
		epRaw := strings.TrimSpace(pm["endpoint"])
		if epRaw == "" {
			return nil, fmt.Errorf("peer %d missing Endpoint", i+1)
		}
		epHost, epPort, err := parseEndpoint(epRaw)
		if err != nil {
			return nil, fmt.Errorf("peer %d %w", i+1, err)
		}

		var allowed []netip.Prefix
		aRaw := strings.TrimSpace(pm["allowedips"])
		if aRaw != "" {
			for _, item := range strings.Split(aRaw, ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				pfx, err := parsePrefixOrAddr(item)
				if err != nil {
					return nil, fmt.Errorf("peer %d invalid AllowedIPs %q: %w", i+1, item, err)
				}
				if pfx.Addr().Is6() && !hasIPv6 {
					continue
				}
				allowed = append(allowed, pfx)
			}
			if len(allowed) == 0 {
				return nil, fmt.Errorf("peer %d AllowedIPs contains no usable prefixes for interface address family", i+1)
			}
		} else {
			allowed = append(allowed, netip.MustParsePrefix("0.0.0.0/0"))
			if hasIPv6 {
				allowed = append(allowed, netip.MustParsePrefix("::/0"))
			}
		}

		keepalive := DefaultKeepalive
		if kaRaw := strings.TrimSpace(pm["persistentkeepalive"]); kaRaw != "" {
			if strings.EqualFold(kaRaw, "off") {
				keepalive = 0
			} else {
				n, err := strconv.Atoi(kaRaw)
				if err != nil || n < 0 || n > 65535 {
					return nil, fmt.Errorf("peer %d invalid PersistentKeepalive %q", i+1, kaRaw)
				}
				keepalive = n
			}
		}

		cfg.Peers = append(cfg.Peers, Peer{
			PublicKey:           pub,
			PresharedKey:        psk,
			EndpointHost:        epHost,
			EndpointPort:        epPort,
			AllowedIPs:          allowed,
			PersistentKeepalive: keepalive,
		})
	}

	return cfg, nil
}

func ParseFile(filePath string) (*Config, []byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfBytes+1))
	if err != nil {
		return nil, nil, err
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	return cfg, raw, nil
}

func (c *Config) ToUAPI(resolvedEndpoints map[int]string) (string, error) {
	privHex, err := decodeWGKeyHex(c.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	for i, p := range c.Peers {
		pubHex, err := decodeWGKeyHex(p.PublicKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)
		if p.PresharedKey != "" {
			pskHex, err := decodeWGKeyHex(p.PresharedKey)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}
		ep := p.Endpoint()
		if r, ok := resolvedEndpoints[i]; ok && r != "" {
			ep = r
		}
		fmt.Fprintf(&b, "endpoint=%s\n", ep)
		for _, pfx := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
	}
	return b.String(), nil
}

func SanitizeProfileName(raw string) (string, error) {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	if base == "" || base == "." || base == "/" || strings.Contains(base, "..") {
		return "", fmt.Errorf("invalid profile name %q", raw)
	}
	var out strings.Builder
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			out.WriteRune(r)
		case r == '-' || r == '_' || r == '.' || r == ' ':
			out.WriteRune(r)
		default:
			out.WriteByte('_')
		}
	}
	name := strings.TrimSpace(out.String())
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid profile name %q", raw)
	}
	if !strings.HasSuffix(strings.ToLower(name), ".conf") {
		name += ".conf"
	}
	stem := strings.ToUpper(strings.TrimSuffix(name, name[len(name)-5:]))
	if idx := strings.IndexByte(stem, '.'); idx >= 0 {
		stem = stem[:idx]
	}
	switch stem {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		name = "_" + name
	}
	return name, nil
}

func ExtractZip(data []byte) ([]ExtractedConf, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid zip archive: %w", err)
	}
	if len(zr.File) > MaxZipEntries {
		return nil, fmt.Errorf("zip archive contains too many entries (%d > %d)", len(zr.File), MaxZipEntries)
	}

	var out []ExtractedConf
	var totalBytes int64
	seen := make(map[string]bool)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(clean), ".conf") {
			continue
		}
		if f.UncompressedSize64 > MaxConfBytes {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, MaxConfBytes+1))
		_ = rc.Close()
		if err != nil || len(raw) > MaxConfBytes {
			continue
		}
		totalBytes += int64(len(raw))
		if totalBytes > MaxZipTotalBytes {
			return nil, fmt.Errorf("zip extracted size exceeds %d MB limit", MaxZipTotalBytes/(1024*1024))
		}
		cfg, err := Parse(raw)
		if err != nil {
			continue
		}
		name, err := SanitizeProfileName(clean)
		if err != nil || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, ExtractedConf{
			Name:   name,
			Data:   raw,
			Config: cfg,
		})
	}
	return out, nil
}
