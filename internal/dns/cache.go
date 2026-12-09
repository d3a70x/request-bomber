// Package dns provides a small TTL cache for resolved destination addresses.
package dns

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type Resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type entry struct {
	ips     []net.IPAddr
	expires time.Time
}
type flight struct {
	done     chan struct{}
	ips      []net.IPAddr
	err      error
	duration time.Duration
}
type Cache struct {
	mu       sync.RWMutex
	items    map[string]entry
	flights  map[string]*flight
	ttl      time.Duration
	resolver Resolver
}

func NewCache(ttl time.Duration, resolver Resolver) *Cache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Cache{items: make(map[string]entry), flights: make(map[string]*flight), ttl: ttl, resolver: resolver}
}
func (c *Cache) Lookup(ctx context.Context, host string) ([]net.IPAddr, time.Duration, error) {
	key := strings.TrimSuffix(strings.ToLower(host), ".")
	start := time.Now()
	c.mu.Lock()
	e, ok := c.items[key]
	if ok && time.Now().Before(e.expires) {
		c.mu.Unlock()
		return clone(e.ips), time.Since(start), nil
	}
	if f := c.flights[key]; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return clone(f.ips), time.Since(start), f.err
		case <-ctx.Done():
			return nil, time.Since(start), ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	c.flights[key] = f
	c.mu.Unlock()
	ips, err := c.resolver.LookupIPAddr(ctx, key)
	d := time.Since(start)
	if err != nil {
		c.mu.Lock()
		f.err = err
		f.duration = d
		delete(c.flights, key)
		close(f.done)
		c.mu.Unlock()
		return nil, d, err
	}
	ips = dedupe(ips)
	c.mu.Lock()
	c.items[key] = entry{ips: clone(ips), expires: time.Now().Add(c.ttl)}
	f.ips = clone(ips)
	f.duration = d
	delete(c.flights, key)
	close(f.done)
	c.mu.Unlock()
	return clone(ips), d, nil
}
func (c *Cache) Invalidate(host string) {
	c.mu.Lock()
	delete(c.items, strings.TrimSuffix(strings.ToLower(host), "."))
	c.mu.Unlock()
}
func clone(in []net.IPAddr) []net.IPAddr {
	out := make([]net.IPAddr, len(in))
	for i, ip := range in {
		out[i] = net.IPAddr{IP: append(net.IP(nil), ip.IP...), Zone: ip.Zone}
	}
	return out
}
func dedupe(in []net.IPAddr) []net.IPAddr {
	seen := make(map[string]bool, len(in))
	out := make([]net.IPAddr, 0, len(in))
	for _, ip := range in {
		k := ip.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, ip)
		}
	}
	return out
}
