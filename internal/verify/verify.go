package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

type Result struct {
	DirectIP  string `json:"direct_ip"`
	ProxyIP   string `json:"proxy_ip"`
	Socks5IP  string `json:"socks5_ip,omitempty"`
	Protected bool   `json:"protected"`
	Country   string `json:"country,omitempty"`
	City      string `json:"city,omitempty"`
	ISP       string `json:"isp,omitempty"`
	Error     string `json:"error,omitempty"`
}

type Checker struct {
	DirectIPURL string
	GeoURL      string
	FallbackURL string
	DirectHTTP  *http.Client
	ProxyHTTP   *http.Client
	SocksHTTP   *http.Client
}

type ipWhoResponse struct {
	Success    bool   `json:"success"`
	IP         string `json:"ip"`
	Country    string `json:"country"`
	City       string `json:"city"`
	Connection struct {
		ISP string `json:"isp"`
		Org string `json:"org"`
	} `json:"connection"`
}

func NewChecker(httpProxyAddr, socksProxyAddr string) *Checker {
	directClient := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:   8 * time.Second,
	}

	var proxyClient *http.Client
	if strings.TrimSpace(httpProxyAddr) != "" {
		if pu, err := url.Parse("http://" + strings.TrimSpace(httpProxyAddr)); err == nil {
			proxyClient = &http.Client{
				Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
				Timeout:   12 * time.Second,
			}
		}
	}

	var socksClient *http.Client
	if strings.TrimSpace(socksProxyAddr) != "" {
		if dialer, err := proxy.SOCKS5("tcp", strings.TrimSpace(socksProxyAddr), nil, proxy.Direct); err == nil {
			if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
				socksClient = &http.Client{
					Transport: &http.Transport{DialContext: ctxDialer.DialContext, DisableKeepAlives: true},
					Timeout:   10 * time.Second,
				}
			}
		}
	}

	return &Checker{
		DirectIPURL: "https://api.ipify.org",
		GeoURL:      "https://ipwho.is/",
		FallbackURL: "https://api.ipify.org",
		DirectHTTP:  directClient,
		ProxyHTTP:   proxyClient,
		SocksHTTP:   socksClient,
	}
}

func fetchPlain(ctx context.Context, client *http.Client, targetURL string) (string, error) {
	if client == nil || targetURL == "" {
		return "", fmt.Errorf("client unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "rdpsafe-vpn/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

func (c *Checker) Run(ctx context.Context) Result {
	var res Result

	if ip, err := fetchPlain(ctx, c.DirectHTTP, c.DirectIPURL); err == nil {
		res.DirectIP = ip
	}

	if c.ProxyHTTP == nil {
		res.Error = "HTTP proxy client not configured"
		return res
	}

	rawGeo, err := fetchPlain(ctx, c.ProxyHTTP, c.GeoURL)
	if err == nil {
		var geo ipWhoResponse
		if jerr := json.Unmarshal([]byte(rawGeo), &geo); jerr == nil && geo.IP != "" {
			res.ProxyIP = strings.TrimSpace(geo.IP)
			res.Country = strings.TrimSpace(geo.Country)
			res.City = strings.TrimSpace(geo.City)
			res.ISP = strings.TrimSpace(geo.Connection.ISP)
			if res.ISP == "" {
				res.ISP = strings.TrimSpace(geo.Connection.Org)
			}
		}
	}
	if res.ProxyIP == "" {
		ip, ferr := fetchPlain(ctx, c.ProxyHTTP, c.FallbackURL)
		if ferr != nil {
			if err != nil {
				res.Error = err.Error()
			} else {
				res.Error = ferr.Error()
			}
			return res
		}
		res.ProxyIP = ip
	}

	if c.SocksHTTP != nil {
		if sip, serr := fetchPlain(ctx, c.SocksHTTP, c.FallbackURL); serr == nil {
			res.Socks5IP = sip
		}
	}

	if res.ProxyIP != "" && (res.DirectIP == "" || res.ProxyIP != res.DirectIP) {
		res.Protected = true
	}
	return res
}
