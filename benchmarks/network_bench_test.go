package benchmarks

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/connectionpool"
	"request-bomber/internal/curlparser"
	"request-bomber/internal/dns"
)

func BenchmarkColdHTTP1(b *testing.B)      { benchmark(b, false, false, curlparser.ProtocolHTTP1) }
func BenchmarkWarmHTTP1(b *testing.B)      { benchmark(b, true, false, curlparser.ProtocolHTTP1) }
func BenchmarkColdHTTPSHTTP1(b *testing.B) { benchmark(b, false, true, curlparser.ProtocolHTTP1) }
func BenchmarkWarmHTTPSHTTP1(b *testing.B) { benchmark(b, true, true, curlparser.ProtocolHTTP1) }
func BenchmarkColdHTTPSHTTP2(b *testing.B) { benchmark(b, false, true, curlparser.ProtocolHTTP2) }
func BenchmarkWarmHTTPSHTTP2(b *testing.B) { benchmark(b, true, true, curlparser.ProtocolHTTP2) }

func benchmark(b *testing.B, warm, secure bool, protocol curlparser.Protocol) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	if secure {
		server.Close()
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
		ts.EnableHTTP2 = true
		ts.StartTLS()
		server = ts
	}
	defer server.Close()
	roots := x509.NewCertPool()
	if secure {
		roots.AddCert(server.Certificate())
	}
	limits := config.DefaultLimits()
	cache := dns.NewCache(limits.DNSCacheTTL, nil)
	provider := connectionpool.New(cache, limits, 5*time.Second)
	provider.RootCAs = roots
	if !warm {
		provider.DisableTLSResumption()
	}
	if warm {
		tmpl, err := curlparser.Parse("curl " + server.URL)
		if err != nil {
			b.Fatal(err)
		}
		if _, err = provider.Prepare(b.Context(), tmpl.URL, 1, protocol); err != nil {
			b.Fatal(err)
		}
	}
	transport := provider.Transport(protocol, 8, 8, 30*time.Second)
	client := http.Client{Transport: transport}
	defer transport.CloseIdleConnections()
	defer provider.Close()
	var reused atomic.Int64
	before := provider.Snapshot()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				reused.Add(1)
			}
		}}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(b.Context(), trace), http.MethodGet, server.URL, nil)
		if err != nil {
			b.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if !warm {
			transport.CloseIdleConnections()
		}
	}
	after := provider.Snapshot()
	b.ReportMetric(100*float64(reused.Load())/float64(b.N), "reuse-%")
	b.ReportMetric(float64(after.NewConnections-before.NewConnections)/float64(b.N), "new-connections/op")
}
