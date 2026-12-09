package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/connectionpool"
	"request-bomber/internal/curlparser"
	"request-bomber/internal/dns"
)

func testExecutor(t *testing.T, maxConcurrency int) *Executor {
	t.Helper()
	limits := config.DefaultLimits()
	limits.MaxConcurrency = maxConcurrency
	limits.MaxRequests = 1000
	limits.MaxExecutionRequests = 1000
	limits.MinInterval = time.Millisecond
	limits.MaxDuration = 60 * time.Second
	return &Executor{Limits: limits, Cache: dns.NewCache(time.Minute, nil)}
}
func intp(v int) *int { return &v }

func TestPlanSnapshotsDynamicConfigurationAndEnforcesLimits(t *testing.T) {
	e := testExecutor(t, 64)
	interval, parallel := 500, 5
	plan, err := e.Plan(Options{Curl: "curl http://127.0.0.1:8090/echo", IntervalMS: &interval, ParallelRequests: &parallel})
	if err != nil {
		t.Fatal(err)
	}
	interval, parallel = 10, 64
	want := ExecutionConfig{WarmupDelayMS: 5000, IntervalMS: 500, DurationMS: 7000, ParallelRequests: 5, BatchCount: 14, PlannedRequests: 70}
	if got := plan.Snapshot(); got != want {
		t.Fatalf("plan snapshot=%#v, want %#v", got, want)
	}

	for _, tc := range []struct {
		name    string
		options Options
	}{
		{name: "zero interval", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(0), ParallelRequests: intp(1)}},
		{name: "negative interval", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(-1), ParallelRequests: intp(1)}},
		{name: "interval above range", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(60001), ParallelRequests: intp(1)}},
		{name: "zero parallel requests", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(300), ParallelRequests: intp(0)}},
		{name: "negative parallel requests", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(300), ParallelRequests: intp(-1)}},
		{name: "parallel above server cap", options: Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(300), ParallelRequests: intp(65)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.Plan(tc.options); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}

	rateLimited := testExecutor(t, 64)
	rateLimited.Limits.MaxRequestsPerSecond = 2
	if _, err := rateLimited.Plan(Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(500), ParallelRequests: intp(5)}); err == nil {
		t.Fatal("rate-limited configuration was accepted")
	}

	countLimited := testExecutor(t, 64)
	countLimited.Limits.MaxRequests = 69
	if _, err := countLimited.Plan(Options{Curl: "curl http://127.0.0.1", IntervalMS: intp(500), ParallelRequests: intp(5)}); err == nil {
		t.Fatal("request-count-limited configuration was accepted")
	}
}

func TestExecutePreparesBeforeWarmupAndReusesConnections(t *testing.T) {
	var seen atomic.Int64
	var bad atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("X-Test") != "yes" {
			bad.Add(1)
		}
		body := make([]byte, 32)
		n, _ := r.Body.Read(body)
		if string(body[:n]) != "hello=world" {
			bad.Add(1)
		}
		seen.Add(1)
		time.Sleep(70 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := testExecutor(t, 4)
	report, err := e.Execute(context.Background(), Options{Curl: fmt.Sprintf(`curl %q -H 'X-Test: yes' -X POST -d 'hello=world'`, srv.URL+"/echo"), WarmupDelayMS: intp(80), IntervalMS: intp(25), DurationMS: intp(51), ParallelRequests: intp(2), CompletionTimeoutMS: intp(2000)})
	if err != nil {
		t.Fatal(err)
	}
	if report.Preparation.ConnectionsPrepared != 2 {
		t.Fatalf("prepared=%d, want 2", report.Preparation.ConnectionsPrepared)
	}
	if report.Preparation.WaitDuration < 80*time.Millisecond || report.Preparation.WaitStartedAt.Before(report.Preparation.ReadyAt) {
		t.Fatalf("wait began before preparation: %#v", report.Preparation)
	}
	if report.Summary.TotalBatches != 3 || report.Summary.TotalRequests != 6 || report.Summary.SuccessfulRequests != 6 {
		t.Fatalf("unexpected report summary: %#v", report.Summary)
	}
	if seen.Load() != 6 || bad.Load() != 0 {
		t.Fatalf("server saw=%d invalid=%d", seen.Load(), bad.Load())
	}
	if report.Summary.PreparedConnectionsUsed < 2 {
		t.Fatalf("prepared connections were not consumed: %#v", report.Summary)
	}
	if report.Summary.ConnectionReuseCount == 0 {
		t.Fatalf("keep-alive was not observed: %#v", report.Summary)
	}
	for i, b := range report.Batches {
		if b.Missed {
			t.Fatalf("batch %d missed", i+1)
		}
		if i > 0 && b.ScheduledAt.Sub(report.Batches[i-1].ScheduledAt) != 25*time.Millisecond {
			t.Fatal("absolute schedule deadlines drifted")
		}
	}
}

func TestDefaultExecutionProduces240LocalRequestsAfterFiveSecondWarmup(t *testing.T) {
	var count atomic.Int64
	var timesMu sync.Mutex
	var received []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		timesMu.Lock()
		received = append(received, time.Now())
		timesMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	e := testExecutor(t, 10)
	report, err := e.Execute(context.Background(), Options{Curl: "curl " + srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if report.Preparation.WaitDuration < 5*time.Second {
		t.Fatalf("warmup wait=%s, want at least 5s", report.Preparation.WaitDuration)
	}
	if report.Preparation.ExecutionStart.Sub(report.Preparation.ReadyAt) < 5*time.Second {
		t.Fatalf("execution began before readiness delay completed: %#v", report.Preparation)
	}
	if report.Summary.TotalBatches != 24 || report.Summary.TotalRequests != 240 || report.Summary.SuccessfulRequests != 240 {
		t.Fatalf("default schedule summary: %#v", report.Summary)
	}
	if count.Load() != 240 {
		t.Fatalf("local server received %d requests, want 240", count.Load())
	}
	batchCounts := make([]int, 24)
	for _, req := range report.Requests {
		if req.Batch < 1 || req.Batch > 24 {
			t.Fatalf("invalid batch index %d", req.Batch)
		}
		batchCounts[req.Batch-1]++
	}
	for i, n := range batchCounts {
		if n != 10 {
			t.Fatalf("batch %d has %d requests, want 10", i+1, n)
		}
	}
	for i, b := range report.Batches {
		if b.Missed {
			t.Fatalf("default batch %d missed", i+1)
		}
		if i > 0 && b.ScheduledAt.Sub(report.Batches[i-1].ScheduledAt) != 300*time.Millisecond {
			t.Fatalf("batch %d deadline spacing=%s", i+1, b.ScheduledAt.Sub(report.Batches[i-1].ScheduledAt))
		}
	}
	timesMu.Lock()
	defer timesMu.Unlock()
	for _, at := range received {
		if at.Before(report.Preparation.ExecutionStart) {
			t.Fatalf("request reached local server before phase 4: %s", at)
		}
	}
}

func TestExecuteNegotiatesHTTP2AndPreparesTLSBeforeRequests(t *testing.T) {
	var protocols atomic.Int64
	var badProto atomic.Bool
	var handshakes atomic.Int64
	var timesMu sync.Mutex
	var receivedTimes []time.Time
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timesMu.Lock()
		receivedTimes = append(receivedTimes, time.Now())
		timesMu.Unlock()
		if r.ProtoMajor != 2 {
			badProto.Store(true)
		}
		protocols.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{VerifyConnection: func(tls.ConnectionState) error { handshakes.Add(1); return nil }}
	srv.StartTLS()
	defer srv.Close()
	e := testExecutor(t, 4)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	e.TLSRootCAs = roots
	report, err := e.Execute(context.Background(), Options{Curl: "curl --http2 " + srv.URL + "/h2", WarmupDelayMS: intp(40), IntervalMS: intp(10), DurationMS: intp(1), ParallelRequests: intp(3), CompletionTimeoutMS: intp(1000)})
	if err != nil {
		t.Fatal(err)
	}
	if badProto.Load() || protocols.Load() != 3 {
		t.Fatalf("server protocols=%d bad=%t", protocols.Load(), badProto.Load())
	}
	if handshakes.Load() == 0 {
		t.Fatal("TLS handshake was not completed during connection preparation")
	}
	timesMu.Lock()
	for _, received := range receivedTimes {
		if received.Before(report.Preparation.ExecutionStart) {
			t.Errorf("application request arrived before execution start: %s < %s", received, report.Preparation.ExecutionStart)
		}
	}
	timesMu.Unlock()
	if report.Preparation.TLSHandshake <= 0 || report.Preparation.ConnectionsPrepared != 1 {
		t.Fatalf("TLS preparation stats missing: %#v", report.Preparation)
	}
	if report.Summary.SuccessfulRequests != 3 {
		t.Fatalf("HTTP/2 results: %#v", report.Summary)
	}
	if report.Summary.NewConnectionsDuringExecution != 0 {
		t.Fatalf("HTTP/2 multiplexing opened %d additional connections", report.Summary.NewConnectionsDuringExecution)
	}
}

func TestTLSClientSessionResumption(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ticket")) }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	limits := config.DefaultLimits()
	limits.MaxConcurrency = 1
	provider := connectionpool.New(dns.NewCache(time.Minute, nil), limits, 5*time.Second)
	provider.RootCAs = roots
	transport := provider.Transport(curlparser.ProtocolHTTP1, 2, 1, 5*time.Second)
	client := http.Client{Transport: transport}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if i == 0 {
			transport.CloseIdleConnections()
		}
	}
	stats := provider.Snapshot()
	provider.Close()
	transport.CloseIdleConnections()
	if stats.NewConnections < 2 {
		t.Fatalf("new TLS connection count=%d", stats.NewConnections)
	}
	if stats.SessionResumptions < 1 {
		t.Fatalf("TLS session was not resumed: %#v", stats)
	}
}

func TestSlowAndTimedOutResponsesDoNotBlockScheduling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(120 * time.Millisecond):
			_, _ = w.Write([]byte("late"))
		case <-r.Context().Done():
			return
		}
	}))
	defer srv.Close()
	e := testExecutor(t, 2)
	report, err := e.Execute(context.Background(), Options{Curl: "curl --max-time 0.025 " + srv.URL, WarmupDelayMS: intp(0), IntervalMS: intp(10), DurationMS: intp(51), ParallelRequests: intp(1), CompletionTimeoutMS: intp(1000)})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.TotalBatches != 6 || report.Summary.TotalRequests != 6 {
		t.Fatalf("slow response blocked future batches: %#v", report.Summary)
	}
	if report.Summary.Timeouts == 0 {
		t.Fatalf("expected request timeouts: %#v", report.Summary)
	}
}

func TestPreparationConnectionFailureReturnsError(t *testing.T) {
	ln, err := netListenLoopback()
	if err != nil {
		t.Fatal(err)
	}
	target := ln.Addr().String()
	_ = ln.Close()
	e := testExecutor(t, 1)
	_, err = e.Execute(context.Background(), Options{Curl: "curl http://" + target, WarmupDelayMS: intp(0), IntervalMS: intp(10), DurationMS: intp(1), ParallelRequests: intp(1)})
	if err == nil {
		t.Fatal("expected connection preparation to fail")
	}
}

func TestSanitizeErrorRedactsURLCredentialsAndQuery(t *testing.T) {
	got := sanitizeError(errors.New(`Post "https://user:pass@example.test/private?access_token=secret": connection reset`))
	for _, sensitive := range []string{"user", "pass", "access_token", "secret"} {
		if strings.Contains(got, sensitive) {
			t.Fatalf("sanitized error leaked %q: %s", sensitive, got)
		}
	}
	if !strings.Contains(got, "https://example.test/private") {
		t.Fatalf("sanitized error lost useful destination: %s", got)
	}
}
func TestConfiguredRequestRateLimitIsEnforcedBeforeNetworking(t *testing.T) {
	e := testExecutor(t, 4)
	e.Limits.MaxRequestsPerSecond = 10
	_, err := e.Execute(context.Background(), Options{Curl: "curl http://127.0.0.1:1/", WarmupDelayMS: intp(0), IntervalMS: intp(10), DurationMS: intp(1), ParallelRequests: intp(1)})
	var inputErr *ClientError
	if !errors.As(err, &inputErr) {
		t.Fatalf("rate limit error=%v, want ClientError", err)
	}
}

type orderedResolver struct{}

func (orderedResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("::1")}, {IP: net.ParseIP("127.0.0.1")}}, nil
}
func TestPreparationFallsBackAcrossIPv6AndIPv4Addresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	e := testExecutor(t, 1)
	e.Cache = dns.NewCache(time.Minute, orderedResolver{})
	report, err := e.Execute(context.Background(), Options{Curl: "curl http://localhost:" + port + "/", WarmupDelayMS: intp(0), IntervalMS: intp(10), DurationMS: intp(1), ParallelRequests: intp(1)})
	if err != nil {
		t.Fatal(err)
	}
	if report.Preparation.ConnectionsPrepared != 1 || report.Preparation.ConnectionFailures != 1 || report.Summary.SuccessfulRequests != 1 {
		t.Fatalf("address fallback failed: prep=%#v summary=%#v", report.Preparation, report.Summary)
	}
}
func netListenLoopback() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
