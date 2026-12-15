package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCheckIP(t *testing.T) {
	bad := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "100.100.100.200", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1",
		"fd00:ec2::254", "fc00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "198.18.0.1"}
	for _, s := range bad {
		if err := CheckIP(netip.MustParseAddr(s)); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s must be refused", s)
		}
	}
	good := []string{"8.8.8.8", "1.1.1.1", "52.95.110.1", "2606:4700:4700::1111", "172.32.0.1", "100.128.0.1", "::ffff:8.8.8.8"}
	for _, s := range good {
		if err := CheckIP(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s must be allowed: %v", s, err)
		}
	}
}

func TestValidateEndpoint(t *testing.T) {
	ctx := context.Background()
	strict := Policy{}
	for _, raw := range []string{
		"http://s3.example.com", "ftp://x", "https://user:pw@s3.example.com", "https://s3.example.com/bucket",
		"https://s3.example.com?x=1", "s3.example.com", "https://127.0.0.1:9000", "https://localhost:9000",
		"https://[::1]", "https://169.254.169.254", "https://10.0.0.5",
	} {
		if _, err := strict.ValidateEndpoint(ctx, raw); err == nil {
			t.Errorf("%q must be refused in prod", raw)
		}
	}
	got, err := strict.ValidateEndpoint(ctx, "https://8.8.8.8:443/")
	if err != nil || got != "https://8.8.8.8:443" {
		t.Errorf("public IP endpoint: %q %v", got, err)
	}
	dev := Policy{AllowPrivate: true}
	if got, err := dev.ValidateEndpoint(ctx, "http://localhost:9000"); err != nil || got != "http://localhost:9000" {
		t.Errorf("dev localhost: %q %v", got, err)
	}
}

// The dial-time check refuses an internal address even when validation was bypassed (DNS
// rebinding: the name resolved to a public address at validation time).
func TestDialTimeCheck(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	c := Policy{}.HTTPClient(0)
	_, err := c.Get(ts.URL)
	if err == nil || !errors.Is(err, ErrForbiddenAddress) && !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback dial must be refused at connect time, got %v", err)
	}
	if res, err := (Policy{AllowPrivate: true}).HTTPClient(0).Get(ts.URL); err != nil {
		t.Fatalf("dev client: %v", err)
	} else {
		res.Body.Close()
	}
	// Redirects are never followed.
	red := httptest.NewServer(http.RedirectHandler("http://169.254.169.254/", http.StatusFound))
	defer red.Close()
	if _, err := (Policy{AllowPrivate: true}).HTTPClient(0).Get(red.URL); err == nil {
		t.Fatal("redirect followed")
	}
	_ = net.IPv4len
}
