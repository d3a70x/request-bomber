// Package connectionpool supplies pre-established sockets to net/http through
// its supported custom dial hooks. Those sockets become ordinary Transport
// connections and are then pooled/reused by net/http.
package connectionpool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/curlparser"
	"request-bomber/internal/dns"
)

type Stats struct {
	Prepared             int           `json:"prepared_connections"`
	PreparationFailures  int           `json:"preparation_failures"`
	PreparedHandedOff    int64         `json:"prepared_connections_used"`
	NewConnections       int64         `json:"new_connections"`
	DialFailures         int64         `json:"dial_failures"`
	DNSDuration          time.Duration `json:"dns_duration"`
	TCPConnectDuration   time.Duration `json:"tcp_connect_duration"`
	TLSHandshakeDuration time.Duration `json:"tls_handshake_duration"`
	PreparationDuration  time.Duration `json:"preparation_duration"`
	NegotiatedProtocol   string        `json:"negotiated_protocol,omitempty"`
	SessionResumptions   int64         `json:"tls_session_resumptions"`
	TotalTCPDuration     time.Duration `json:"-"`
	TotalTLSDuration     time.Duration `json:"-"`
	TotalDNSDuration     time.Duration `json:"-"`
}
type Provider struct {
	cache              *dns.Cache
	limits             config.Limits
	RootCAs            *x509.CertPool
	sessionCache       tls.ClientSessionCache
	connectTimeout     time.Duration
	dialer             net.Dialer
	mu                 sync.Mutex
	prepared           map[string][]net.Conn
	preparedSet        map[net.Conn]struct{}
	roundRobin         map[string]uint64
	stats              Stats
	ctx                context.Context
	cancel             context.CancelFunc
	closed             bool
	dialWG             sync.WaitGroup
	newDials           atomic.Int64
	dialFailures       atomic.Int64
	preparedUsed       atomic.Int64
	tcpDuration        atomic.Int64
	tlsDuration        atomic.Int64
	dnsDuration        atomic.Int64
	sessionResumptions atomic.Int64
}

func New(cache *dns.Cache, limits config.Limits, connectTimeout time.Duration) *Provider {
	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Provider{cache: cache, sessionCache: tls.NewLRUClientSessionCache(128), connectTimeout: connectTimeout, limits: limits, dialer: net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}, prepared: make(map[string][]net.Conn), preparedSet: make(map[net.Conn]struct{}), roundRobin: make(map[string]uint64), ctx: ctx, cancel: cancel}
}

// Prepare performs DNS, TCP, and (for HTTPS) TLS handshakes without sending an
// HTTP request. Prepared sockets are held until net/http requests one.
func (p *Provider) Prepare(ctx context.Context, u *url.URL, count int, protocol curlparser.Protocol) (Stats, error) {
	return p.PrepareWithProgress(ctx, u, count, protocol, nil)
}

// PrepareWithProgress reports only coarse preparation phases. The callback is
// called from the preparation goroutines and must return quickly.
func (p *Provider) PrepareWithProgress(ctx context.Context, u *url.URL, count int, protocol curlparser.Protocol, onPhase func(string)) (Stats, error) {
	start := time.Now()
	if u != nil && net.ParseIP(u.Hostname()) == nil && onPhase != nil {
		onPhase("resolving_dns")
	}
	ips, dnsDuration, err := p.limits.ValidateURL(ctx, u, p.cache)
	base := Stats{DNSDuration: dnsDuration}
	if err != nil {
		return base, err
	}
	if onPhase != nil {
		onPhase("establishing_tcp")
	}
	if count < 1 {
		count = 1
	}
	if count > p.limits.MaxConcurrency {
		count = p.limits.MaxConcurrency
	}
	addr := destinationAddr(u)
	type outcome struct {
		conn  net.Conn
		stats Stats
	}
	results := make(chan outcome, count)
	var tlsPhase sync.Once
	for i := 0; i < count; i++ {
		go func(index int) {
			conn, stats := p.prepareOne(ctx, u, ips, index, protocol, func() {
				tlsPhase.Do(func() {
					if onPhase != nil {
						onPhase("completing_tls")
					}
				})
			})
			results <- outcome{conn: conn, stats: stats}
		}(i)
	}
	for i := 0; i < count; i++ {
		result := <-results
		base.TCPConnectDuration += result.stats.TCPConnectDuration
		base.TLSHandshakeDuration += result.stats.TLSHandshakeDuration
		base.PreparationFailures += result.stats.PreparationFailures
		base.SessionResumptions += result.stats.SessionResumptions
		if base.NegotiatedProtocol == "" {
			base.NegotiatedProtocol = result.stats.NegotiatedProtocol
		}
		if result.conn == nil {
			continue
		}
		p.mu.Lock()
		p.prepared[poolKey("tcp", addr)] = append(p.prepared[poolKey("tcp", addr)], result.conn)
		p.preparedSet[result.conn] = struct{}{}
		p.mu.Unlock()
		base.Prepared++
	}
	base.PreparationDuration = time.Since(start)
	if base.Prepared == 0 {
		return base, errors.New("could not prepare any destination connections")
	}
	p.mu.Lock()
	p.stats.Prepared += base.Prepared
	p.stats.PreparationFailures += base.PreparationFailures
	p.stats.DNSDuration += base.DNSDuration
	p.stats.TCPConnectDuration += base.TCPConnectDuration
	p.stats.TLSHandshakeDuration += base.TLSHandshakeDuration
	p.stats.PreparationDuration += base.PreparationDuration
	p.mu.Unlock()
	return base, nil
}

func (p *Provider) prepareOne(ctx context.Context, u *url.URL, ips []net.IPAddr, index int, protocol curlparser.Protocol, onTLS func()) (net.Conn, Stats) {
	stats := Stats{}
	for n := 0; n < len(ips); n++ {
		ip := ips[(index+n)%len(ips)]
		started := time.Now()
		raw, err := p.dialIP(ctx, ip.IP, portOf(u), "tcp")
		stats.TCPConnectDuration += time.Since(started)
		if err != nil {
			stats.PreparationFailures++
			continue
		}
		var conn net.Conn = raw
		if u.Scheme == "https" {
			if onTLS != nil {
				onTLS()
			}
			tc := tls.Client(raw, p.tlsConfigFor(u.Hostname(), protocol))
			started = time.Now()
			tlsCtx, cancel := context.WithTimeout(ctx, p.connectTimeout)
			err = tc.HandshakeContext(tlsCtx)
			cancel()
			elapsed := time.Since(started)
			stats.TLSHandshakeDuration += elapsed
			p.tlsDuration.Add(int64(elapsed))
			if err != nil {
				_ = raw.Close()
				stats.PreparationFailures++
				continue
			}
			state := tc.ConnectionState()
			if state.DidResume {
				p.sessionResumptions.Add(1)
				stats.SessionResumptions++
			}
			stats.NegotiatedProtocol = state.NegotiatedProtocol
			conn = tc
		}
		return conn, stats
	}
	return nil, stats
}

func (p *Provider) Transport(protocol curlparser.Protocol, maxIdle, maxConns int, responseHeaderTimeout time.Duration) *http.Transport {
	if maxIdle < 1 {
		maxIdle = 1
	}
	if maxConns < 1 {
		maxConns = 1
	}
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           p.DialContext,
		DialTLSContext:        p.DialTLSContext(protocol),
		ForceAttemptHTTP2:     protocol != curlparser.ProtocolHTTP1,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxIdle,
		MaxConnsPerHost:       maxConns,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   p.connectTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       p.tlsConfigFor("", protocol),
	}
	return tr
}

func (p *Provider) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialCtx, done, ok := p.startDial(ctx)
	if !ok {
		return nil, net.ErrClosed
	}
	defer done()
	if c := p.take(network, addr); c != nil {
		p.preparedUsed.Add(1)
		return c, nil
	}
	conn, err := p.dialResolved(dialCtx, network, addr)
	if err != nil {
		p.dialFailures.Add(1)
		return nil, err
	}
	return conn, nil
}

func (p *Provider) DialTLSContext(protocol curlparser.Protocol) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCtx, done, ok := p.startDial(ctx)
		if !ok {
			return nil, net.ErrClosed
		}
		defer done()
		if c := p.take(network, addr); c != nil {
			p.preparedUsed.Add(1)
			return c, nil
		}
		raw, err := p.dialResolved(dialCtx, network, addr)
		if err != nil {
			p.dialFailures.Add(1)
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		tc := tls.Client(raw, p.tlsConfigFor(host, protocol))
		tlsStart := time.Now()
		tlsCtx, cancel := context.WithTimeout(dialCtx, p.connectTimeout)
		err = tc.HandshakeContext(tlsCtx)
		cancel()
		if err != nil {
			_ = raw.Close()
			p.dialFailures.Add(1)
			p.tlsDuration.Add(int64(time.Since(tlsStart)))
			return nil, err
		}
		p.tlsDuration.Add(int64(time.Since(tlsStart)))
		if tc.ConnectionState().DidResume {
			p.sessionResumptions.Add(1)
		}
		return tc, nil
	}
}

func (p *Provider) take(network, addr string) net.Conn {
	key := poolKey(network, addr)
	p.mu.Lock()
	defer p.mu.Unlock()
	cs := p.prepared[key]
	if len(cs) == 0 {
		return nil
	}
	c := cs[0]
	if len(cs) == 1 {
		delete(p.prepared, key)
	} else {
		p.prepared[key] = cs[1:]
	}
	return c
}

func (p *Provider) dialResolved(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, dnsTime, err := p.cache.Lookup(ctx, host)
	p.dnsDuration.Add(int64(dnsTime))
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no resolved addresses for %q", host)
	}
	key := host + ":" + port
	p.mu.Lock()
	idx := p.roundRobin[key]
	p.roundRobin[key] = idx + 1
	p.mu.Unlock()
	var last error
	for n := 0; n < len(ips); n++ {
		ip := ips[(int(idx)+n)%len(ips)].IP
		if !p.limits.AllowsIP(ip) {
			return nil, fmt.Errorf("resolved address %s is outside authorized ranges", ip)
		}
		c, e := p.dialIP(ctx, ip, port, network)
		if e == nil {
			return c, nil
		}
		last = e
	}
	return nil, last
}

func (p *Provider) dialIP(ctx context.Context, ip net.IP, port, network string) (net.Conn, error) {
	addr := net.JoinHostPort(ip.String(), port)
	start := time.Now()
	c, err := p.dialer.DialContext(ctx, network, addr)
	p.tcpDuration.Add(int64(time.Since(start)))
	if err == nil {
		p.newDials.Add(1)
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		}
	}
	return c, err
}
func (p *Provider) Snapshot() Stats {
	p.mu.Lock()
	s := p.stats
	p.mu.Unlock()
	s.PreparedHandedOff = p.preparedUsed.Load()
	s.NewConnections = p.newDials.Load()
	s.DialFailures = p.dialFailures.Load()
	s.TotalTCPDuration = time.Duration(p.tcpDuration.Load())
	s.TotalTLSDuration = time.Duration(p.tlsDuration.Load())
	s.TotalDNSDuration = time.Duration(p.dnsDuration.Load())
	s.SessionResumptions = p.sessionResumptions.Load()
	return s
}
func (p *Provider) IsPrepared(conn net.Conn) bool {
	p.mu.Lock()
	_, ok := p.preparedSet[conn]
	p.mu.Unlock()
	return ok
}
func (p *Provider) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.cancel()
	}
	for k, cs := range p.prepared {
		for _, c := range cs {
			_ = c.Close()
		}
		delete(p.prepared, k)
	}
	p.mu.Unlock()
	p.dialWG.Wait()
}

// DisableTLSResumption turns off the session cache for cold connection
// measurements. Call before creating the Transport or dialing.
func (p *Provider) DisableTLSResumption() { p.sessionCache = nil }
func (p *Provider) startDial(parent context.Context) (context.Context, func(), bool) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, false
	}
	p.dialWG.Add(1)
	dialCtx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(p.ctx, cancel)
	p.mu.Unlock()
	return dialCtx, func() { stop(); cancel(); p.dialWG.Done() }, true
}
func destinationAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
func tlsConfigFor(host string, protocol curlparser.Protocol) *tls.Config {
	protos := []string{"h2", "http/1.1"}
	if protocol == curlparser.ProtocolHTTP1 {
		protos = []string{"http/1.1"}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.Trim(host, "[]"), NextProtos: protos}
}
func (p *Provider) tlsConfigFor(host string, protocol curlparser.Protocol) *tls.Config {
	c := tlsConfigFor(host, protocol)
	c.RootCAs = p.RootCAs
	c.ClientSessionCache = p.sessionCache
	return c
}
func poolKey(network, addr string) string { return network + "\x00" + addr }
