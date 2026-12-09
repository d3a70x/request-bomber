package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"request-bomber/internal/dns"
)

type Limits struct {
	MaxConcurrency       int
	MaxRequests          int
	MaxRequestsPerSecond float64
	MinInterval          time.Duration
	MaxDuration          time.Duration
	MaxBodyBytes         int64
	MaxExecutionRequests int
	CompletionGrace      time.Duration
	DNSCacheTTL          time.Duration
	AllowedHosts         map[string]struct{}
	AllowedCIDRs         []*net.IPNet
}

func DefaultLimits() Limits {
	hosts := map[string]struct{}{"localhost": {}, "127.0.0.1": {}, "::1": {}}
	return Limits{MaxConcurrency: 64, MaxRequests: 10000, MaxRequestsPerSecond: 1000, MinInterval: 10 * time.Millisecond, MaxDuration: 60 * time.Second, MaxBodyBytes: 1 << 20, MaxExecutionRequests: 20000, CompletionGrace: 30 * time.Second, DNSCacheTTL: 60 * time.Second, AllowedHosts: hosts, AllowedCIDRs: []*net.IPNet{mustCIDR("127.0.0.0/8"), mustCIDR("::1/128")}}
}
func LoadAllowedHosts(raw string) (map[string]struct{}, error) {
	limits := DefaultLimits()
	if strings.TrimSpace(raw) == "" {
		return limits.AllowedHosts, nil
	}
	hosts := make(map[string]struct{})
	for _, h := range strings.Split(raw, ",") {
		h = normalizeHost(h)
		if h == "" {
			return nil, errors.New("allowed host cannot be empty")
		}
		hosts[h] = struct{}{}
	}
	return hosts, nil
}
func LoadAllowedCIDRs(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		_, n, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", item, err)
		}
		out = append(out, n)
	}
	return out, nil
}
func (l Limits) ValidateURL(ctx context.Context, u *url.URL, cache *dns.Cache) ([]net.IPAddr, time.Duration, error) {
	if u == nil {
		return nil, 0, errors.New("destination URL is required")
	}
	host := normalizeHost(u.Hostname())
	if _, ok := l.AllowedHosts[host]; !ok {
		return nil, 0, fmt.Errorf("destination host %q is not authorized", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !l.allowedIP(ip) {
			return nil, 0, fmt.Errorf("destination IP %q is outside the authorized address ranges", host)
		}
		return []net.IPAddr{{IP: ip}}, 0, nil
	}
	ips, d, err := cache.Lookup(ctx, host)
	if err != nil {
		return nil, d, fmt.Errorf("resolve destination %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, d, fmt.Errorf("destination %q resolved to no addresses", host)
	}
	for _, addr := range ips {
		if !l.allowedIP(addr.IP) {
			return nil, d, fmt.Errorf("destination %q resolved to unauthorized address %s", host, addr.IP)
		}
	}
	return ips, d, nil
}
func AllowedHostsFromEnv() (map[string]struct{}, error) {
	return LoadAllowedHosts(os.Getenv("REQUEST_ENGINE_ALLOWED_HOSTS"))
}
func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}
func (l Limits) allowedIP(ip net.IP) bool {
	for _, n := range l.AllowedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	checkIP := ip
	if v4 := ip.To4(); v4 != nil {
		checkIP = v4
	}
	for _, n := range deniedSpecialIPs {
		if n.Contains(checkIP) {
			return false
		}
	}
	return true
}
func (l Limits) AllowsIP(ip net.IP) bool { return l.allowedIP(ip) }
func mustCIDR(s string) *net.IPNet       { _, n, _ := net.ParseCIDR(s); return n }

var deniedSpecialIPs = []*net.IPNet{
	mustCIDR("100.64.0.0/10"), // shared address space
	mustCIDR("192.0.0.0/24"),  // protocol assignments
	mustCIDR("192.0.2.0/24"),  // documentation
	mustCIDR("192.88.99.0/24"),
	mustCIDR("198.18.0.0/15"), // benchmarking
	mustCIDR("198.51.100.0/24"),
	mustCIDR("203.0.113.0/24"),
	mustCIDR("64:ff9b:1::/48"),
	mustCIDR("2001::/23"),
	mustCIDR("2001:20::/28"),
	mustCIDR("2002::/16"),
	mustCIDR("2001:db8::/32"),
	mustCIDR("3fff::/20"),
}
