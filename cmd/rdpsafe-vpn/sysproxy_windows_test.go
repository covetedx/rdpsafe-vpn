//go:build windows

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestProxyBypassCoversFullRFC1918(t *testing.T) {
	for second := 16; second <= 31; second++ {
		want := fmt.Sprintf("172.%d.*", second)
		if !strings.Contains(proxyBypassList, want) {
			t.Errorf("proxyBypassList missing %q", want)
		}
	}
}

func TestIsSelfProxyServerCrashRecovery(t *testing.T) {
	own := "127.0.0.1:10809"
	positives := []string{
		"127.0.0.1:10809",
		"http://127.0.0.1:10809",
		"http=127.0.0.1:10809;https=127.0.0.1:10809",
		"localhost:10809",
	}
	for _, s := range positives {
		if !isSelfProxyServer(s, own) {
			t.Errorf("expected %q to be detected as own leftover proxy (%q)", s, own)
		}
	}
	negatives := []string{
		"",
		"127.0.0.1:7890",
		"corp-proxy.internal:8080",
	}
	for _, s := range negatives {
		if isSelfProxyServer(s, own) {
			t.Errorf("expected third-party proxy %q NOT to match own proxy (%q)", s, own)
		}
	}
}
