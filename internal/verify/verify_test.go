package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheckProtectedVsSameIP(t *testing.T) {
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.50"))
	}))
	defer directSrv.Close()

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"ip":"198.51.100.77","country":"Switzerland","city":"Zurich","connection":{"isp":"Example VPN AG"}}`))
	}))
	defer geoSrv.Close()

	c := &Checker{
		DirectIPURL: directSrv.URL,
		GeoURL:      geoSrv.URL,
		FallbackURL: directSrv.URL,
		DirectHTTP:  directSrv.Client(),
		ProxyHTTP:   geoSrv.Client(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := c.Run(ctx)
	if !res.Protected || res.DirectIP != "203.0.113.50" || res.ProxyIP != "198.51.100.77" || res.Country != "Switzerland" || res.ISP != "Example VPN AG" {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	sameGeo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"ip":"203.0.113.50","country":"US","city":"Ashburn","connection":{"isp":"Cloud Host"}}`))
	}))
	defer sameGeo.Close()
	c.GeoURL = sameGeo.URL
	c.ProxyHTTP = sameGeo.Client()
	resSame := c.Run(ctx)
	if resSame.Protected {
		t.Fatalf("expected Protected=false when proxy IP matches direct VM IP: %+v", resSame)
	}
}
