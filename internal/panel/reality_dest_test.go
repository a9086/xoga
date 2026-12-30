package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/xmg665/xoga/internal/config"
)

func TestFormatRealityDestMultiDomainCSV(t *testing.T) {
	cases := []struct {
		raw         string
		defaultPort int
		want        string
	}{
		{"www.apple.com", 0, "www.apple.com:443"},
		{"www.apple.com:8443", 0, "www.apple.com:8443"},
		{"a.com,b.com", 0, "a.com:443"},
		{"a.com, b.com", 8443, "a.com:8443"},
		{"a.com,b.com:8443", 0, "a.com:8443"},
		{"a.com:9443,b.com:8443", 0, "a.com:9443"},
		{"[2001:db8::1],b.com", 443, "[2001:db8::1]:443"},
		{"[2001:db8::1]:8443,b.com", 443, "[2001:db8::1]:8443"},
	}
	for _, tc := range cases {
		if got := formatRealityDest(tc.raw, tc.defaultPort); got != tc.want {
			t.Errorf("formatRealityDest(%q, %d) = %q, want %q", tc.raw, tc.defaultPort, got, tc.want)
		}
	}
}

func TestUniProxyRealityEmptyDestMultiDomainServerName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Panel returns top-level comma-separated server_name with empty dest in tls_settings.
		_, _ = w.Write([]byte(`{
			"protocol": "vless",
			"server_port": 443,
			"network": "xhttp",
			"tls": 2,
			"server_name": "a.com,b.com",
			"tls_settings": {
				"dest": "",
				"short_id": "0123abcd",
				"private_key": "IK60eFbVnGncc1ciV2BhIUPpmeD1IFkipAMIgo1xNXo"
			}
		}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "vless"
	cfg.NodeID = 1
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "test-key"

	cli := NewUniProxyClient(cfg, srv.Client())
	spec, err := cli.FetchNodeConfig(context.Background())
	if err != nil {
		t.Fatalf("FetchNodeConfig failed: %v", err)
	}
	if spec.RealityDest != "a.com:443" {
		t.Fatalf("RealityDest = %q, want %q", spec.RealityDest, "a.com:443")
	}
	wantSNIs := []string{"a.com", "b.com"}
	if !reflect.DeepEqual(spec.RealityServerNames, wantSNIs) {
		t.Fatalf("RealityServerNames = %v, want %v", spec.RealityServerNames, wantSNIs)
	}
}
