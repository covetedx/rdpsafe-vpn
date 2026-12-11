package wgconf

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func genDummyKey(b byte) string {
	raw := bytes.Repeat([]byte{b}, 32)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestParseMullvadProtonWarpAndSelfHosted(t *testing.T) {
	priv := genDummyKey(1)
	pub := genDummyKey(2)
	psk := genDummyKey(3)

	mullvadConf := `
[Interface]
PrivateKey = ` + priv + `
Address = 10.66.1.2/32, fc00:bbbb:bbbb:bb01::1/128
DNS = 10.64.0.1

[Peer]
PublicKey = ` + pub + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 193.138.218.74:51820
`
	cfg, err := Parse([]byte(mullvadConf))
	if err != nil {
		t.Fatalf("Parse Mullvad failed: %v", err)
	}
	if !cfg.HasIPv6 || len(cfg.Addresses) != 2 || len(cfg.DNS) != 1 || cfg.DNS[0].String() != "10.64.0.1" {
		t.Fatalf("unexpected Mullvad parsed fields: %+v", cfg)
	}
	if cfg.MTU != DefaultMTU || len(cfg.Peers) != 1 || cfg.Peers[0].PersistentKeepalive != DefaultKeepalive {
		t.Fatalf("unexpected Mullvad peer defaults: %+v", cfg.Peers)
	}

	warpConf := `
[Interface]
PrivateKey = ` + priv + `
Address = 172.16.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Reserved = 12, 34, 56

[Peer]
PublicKey = ` + pub + `
PresharedKey = ` + psk + `
Endpoint = engage.cloudflareclient.com:2408
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 15
`
	wcfg, err := Parse([]byte(warpConf))
	if err != nil {
		t.Fatalf("Parse WARP failed: %v", err)
	}
	if !wcfg.HasReserved || wcfg.Reserved != [3]byte{12, 34, 56} || wcfg.MTU != 1280 || wcfg.HasIPv6 {
		t.Fatalf("unexpected WARP parsed config: %+v", wcfg)
	}
	if wcfg.Peers[0].PersistentKeepalive != 15 || wcfg.Peers[0].PresharedKey == "" {
		t.Fatalf("unexpected WARP peer: %+v", wcfg.Peers[0])
	}

	selfConf := `
[Interface]
PrivateKey = ` + priv + `
Address = 10.8.0.2

[Peer]
PublicKey = ` + pub + `
Endpoint = [2001:db8::1]:51820
AllowedIPs = 0.0.0.0/0
`
	scfg, err := Parse([]byte(selfConf))
	if err != nil {
		t.Fatalf("Parse self-hosted failed: %v", err)
	}
	if len(scfg.DNS) == 0 || scfg.DNS[0].String() == "10.64.0.1" {
		t.Fatalf("expected neutral fallback DNS, got %+v", scfg.DNS)
	}
	if scfg.Peers[0].EndpointHost != "2001:db8::1" || scfg.Peers[0].EndpointPort != 51820 {
		t.Fatalf("IPv6 endpoint mismatch: %+v", scfg.Peers[0])
	}

	rawJSON, err := json.Marshal(wcfg)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), priv) || strings.Contains(string(rawJSON), psk) {
		t.Fatalf("secrets leaked in JSON marshal: %s", string(rawJSON))
	}

	uapi, err := wcfg.ToUAPI(map[int]string{0: "162.159.192.1:2408"})
	if err != nil {
		t.Fatalf("ToUAPI failed: %v", err)
	}
	if !strings.Contains(uapi, "private_key=") || !strings.Contains(uapi, "preshared_key=") || !strings.Contains(uapi, "endpoint=162.159.192.1:2408") {
		t.Fatalf("unexpected UAPI output:\n%s", uapi)
	}
}

func TestParseReservedBase64AndInvalidKeys(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte{9, 8, 7})
	res, err := ParseReserved(b64)
	if err != nil || res != [3]byte{9, 8, 7} {
		t.Fatalf("ParseReserved base64 failed: %v %v", res, err)
	}

	badConf := "[Interface]\nPrivateKey = not-a-32-byte-key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + genDummyKey(2) + "\nEndpoint = 1.2.3.4:51820\n"
	if _, err := Parse([]byte(badConf)); err == nil {
		t.Fatalf("expected invalid base64 private key to fail")
	}
}

func TestExtractZipAndZipSlipRejection(t *testing.T) {
	priv := genDummyKey(5)
	pub := genDummyKey(6)
	validConf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.2:51820\nAllowedIPs = 0.0.0.0/0\n"

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string) {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(content))
	}
	add("proton/ch-zurich-01.conf", validConf)
	add("../../evil-traversal.conf", validConf)
	add("README.txt", "ignore me")
	add("broken.conf", "[Interface]\nAddress = 10.0.0.1\n")
	zw.Close()

	items, err := ExtractZip(buf.Bytes())
	if err != nil {
		t.Fatalf("ExtractZip failed: %v", err)
	}
	if len(items) != 1 || items[0].Name != "ch-zurich-01.conf" {
		t.Fatalf("expected only safe valid conf extracted, got %+v", items)
	}
}

func TestExtractLargeZipAbove500Entries(t *testing.T) {
	priv := genDummyKey(7)
	pub := genDummyKey(8)
	validConf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.2:51820\nAllowedIPs = 0.0.0.0/0\n"

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 650; i++ {
		w, _ := zw.Create(fmt.Sprintf("fleet/srv-%04d.conf", i))
		_, _ = w.Write([]byte(validConf))
	}
	_ = zw.Close()

	items, err := ExtractZip(buf.Bytes())
	if err != nil {
		t.Fatalf("expected 650-entry zip to succeed, got error: %v", err)
	}
	if len(items) != 650 {
		t.Fatalf("expected 650 profiles extracted, got %d", len(items))
	}
}
