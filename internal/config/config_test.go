package config

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"

	"request-bomber/internal/dns"
)

func TestDestinationAuthorizationAndAddressValidation(t *testing.T) {
	l := DefaultLimits()
	cache := dns.NewCache(time.Minute, nil)
	u, _ := url.Parse("http://127.0.0.1:8080/")
	if _, _, err := l.ValidateURL(context.Background(), u, cache); err != nil {
		t.Fatalf("loopback test target rejected: %v", err)
	}
	u, _ = url.Parse("http://example.com/")
	if _, _, err := l.ValidateURL(context.Background(), u, cache); err == nil {
		t.Fatal("unauthorized host accepted")
	}
}

func TestPublicAddressFilterBlocksSharedAndDocumentationRanges(t *testing.T) {
	l := DefaultLimits()
	if !l.AllowsIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public unicast address rejected")
	}
	for _, ip := range []string{"100.64.0.1", "192.0.2.1", "198.18.0.1", "203.0.113.1", "2001:db8::1"} {
		if l.AllowsIP(net.ParseIP(ip)) {
			t.Errorf("special address %s accepted without an explicit CIDR", ip)
		}
	}
	cidrs, err := LoadAllowedCIDRs("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	l.AllowedCIDRs = append(l.AllowedCIDRs, cidrs...)
	if !l.AllowsIP(net.ParseIP("192.0.2.1")) {
		t.Fatal("explicit test CIDR was not honored")
	}
}
