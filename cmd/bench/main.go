// bench compares cold and prepared connections against local HTTP/HTTPS test
// servers. It prints observed client timings, local resource use, and reuse.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/connectionpool"
	"request-bomber/internal/curlparser"
	"request-bomber/internal/dns"
	"request-bomber/internal/metrics"
	"request-bomber/internal/scheduler"
)

type result struct {
	Mode                     string  `json:"mode"`
	Protocol                 string  `json:"protocol"`
	NegotiatedProtocol       string  `json:"negotiated_protocol,omitempty"`
	RequestedRequests        int     `json:"requested_requests"`
	SuccessfulRequests       int     `json:"successful_requests"`
	FailedRequests           int     `json:"failed_requests"`
	MissedBatches            int     `json:"missed_batches"`
	PreparedConnections      int     `json:"prepared_connections"`
	PreparationDNSNS         int64   `json:"preparation_dns_ns"`
	PreparationTCPNS         int64   `json:"preparation_tcp_ns"`
	PreparationTLSNS         int64   `json:"preparation_tls_ns"`
	PreparationWallNS        int64   `json:"preparation_wall_ns"`
	NewConnections           int64   `json:"new_connections_during_window"`
	ReusedRequests           int     `json:"reused_requests"`
	ReusePercent             float64 `json:"reuse_percent"`
	FirstLatencyNS           int64   `json:"first_request_latency_ns"`
	P50LatencyNS             int64   `json:"p50_latency_ns"`
	P95LatencyNS             int64   `json:"p95_latency_ns"`
	P99LatencyNS             int64   `json:"p99_latency_ns"`
	AverageLatencyNS         int64   `json:"average_latency_ns"`
	MinDispatchJitterNS      int64   `json:"min_dispatch_jitter_ns"`
	MaxDispatchJitterNS      int64   `json:"max_dispatch_jitter_ns"`
	AverageDispatchJitterNS  int64   `json:"average_dispatch_jitter_ns"`
	RequestsPerSecond        float64 `json:"requests_per_second"`
	WallTimeNS               int64   `json:"wall_time_ns"`
	UserCPUNS                int64   `json:"user_cpu_ns_process_wide"`
	UserCPUPercent           float64 `json:"user_cpu_percent_process_wide"`
	AllocatedBytes           uint64  `json:"allocated_bytes_process_wide"`
	AllocationCount          uint64  `json:"allocation_count_process_wide"`
	AllocatedBytesPerRequest uint64  `json:"allocated_bytes_per_request"`
	TLSResumptions           int64   `json:"tls_session_resumptions"`
}

func main() {
	requests := flag.Int("requests", 100, "requests per benchmark mode")
	concurrency := flag.Int("concurrency", 10, "requests in each scheduler batch and worker count")
	interval := flag.Duration("interval", 10*time.Millisecond, "absolute batch interval")
	delay := flag.Duration("response-delay", 0, "optional delay in the local test server")
	flag.Parse()
	if *requests < 1 || *requests > 5000 || *concurrency < 1 || *concurrency > 64 || *interval < time.Millisecond || *delay < 0 {
		fmt.Fprintln(os.Stderr, "invalid requests, concurrency, interval, or response-delay")
		os.Exit(2)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *delay > 0 {
			timer := time.NewTimer(*delay)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	tlsServer := httptest.NewUnstartedServer(handler)
	tlsServer.EnableHTTP2 = true
	tlsServer.StartTLS()
	defer tlsServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	results := make([]result, 0, 6)
	for _, target := range []struct {
		name, url string
		secure    bool
	}{{"HTTP/1.1", httpServer.URL, false}, {"HTTPS/HTTP1.1", tlsServer.URL, true}, {"HTTPS/HTTP2", tlsServer.URL, true}} {
		protocol := curlparser.ProtocolHTTP1
		if target.name == "HTTPS/HTTP2" {
			protocol = curlparser.ProtocolHTTP2
		}
		for _, warm := range []bool{false, true} {
			mode := "cold"
			if warm {
				mode = "warm"
			}
			r, err := run(context.Background(), target.url, target.name, protocol, target.secure, roots, warm, *requests, *concurrency, *interval)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s %s: %v\n", mode, target.name, err)
				os.Exit(1)
			}
			r.Mode = mode
			results = append(results, r)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, target, protocolName string, protocol curlparser.Protocol, secure bool, roots *x509.CertPool, warm bool, requests, concurrency int, interval time.Duration) (result, error) {
	limits := config.DefaultLimits()
	limits.MaxConcurrency = concurrency
	cache := dns.NewCache(limits.DNSCacheTTL, nil)
	provider := connectionpool.New(cache, limits, 5*time.Second)
	provider.RootCAs = roots
	if !warm {
		provider.DisableTLSResumption()
	}
	tmpl, err := curlparser.Parse("curl " + target)
	if err != nil {
		return result{}, err
	}
	prep := connectionpool.Stats{}
	if warm {
		count := concurrency
		if secure && protocol != curlparser.ProtocolHTTP1 {
			count = 1
		}
		prep, err = provider.Prepare(ctx, tmpl.URL, count, protocol)
		if err != nil {
			provider.Close()
			return result{}, err
		}
	}
	transport := provider.Transport(protocol, max(concurrency*2, 16), concurrency, 30*time.Second)
	client := &http.Client{Transport: transport}
	var gate *dispatchGate
	if secure && warm && prep.NegotiatedProtocol == "h2" {
		gate = &dispatchGate{ready: make(chan struct{})}
	}
	intervalCount := int((requests + concurrency - 1) / concurrency)
	window := time.Duration(intervalCount-1)*interval + time.Nanosecond
	jobs := make(chan scheduler.Job, max(1, concurrency*4))
	out := make(chan metrics.Request, requests)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				out <- do(ctx, client, tmpl, provider, job, gate)
			}
		}()
	}
	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	cpuBefore := processUserCPUSeconds()
	start := time.Now()
	before := provider.Snapshot()
	batches := scheduler.Run(ctx, scheduler.Config{Interval: interval, Duration: window, RequestsPerBatch: concurrency}, start, func(job scheduler.Job) bool {
		if job.Index > requests {
			return true
		}
		select {
		case jobs <- job:
			return true
		default:
			out <- metrics.Request{Index: job.Index, Batch: job.Batch, ScheduledAt: job.ScheduledAt, Error: "bounded benchmark queue full"}
			return false
		}
	})
	close(jobs)
	wg.Wait()
	wall := time.Since(start)
	cpuAfter := processUserCPUSeconds()
	runtime.ReadMemStats(&memAfter)
	close(out)
	items := make([]metrics.Request, 0, requests)
	for v := range out {
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Index < items[j].Index })
	provider.Close()
	transport.CloseIdleConnections()
	after := provider.Snapshot()
	report := metrics.Report{Requests: items, ExecutionWindow: wall}
	for _, b := range batches {
		report.Batches = append(report.Batches, metrics.Batch{Number: b.Number, ScheduledAt: b.ScheduledAt, DispatchedAt: b.DispatchedAt, Jitter: b.Jitter, Missed: b.Missed})
	}
	report.Calculate()
	if len(items) > requests {
		items = items[:requests]
	}
	negotiated := prep.NegotiatedProtocol
	if negotiated == "" && len(items) > 0 {
		if items[0].HTTPProtocol == "HTTP/2.0" {
			negotiated = "h2"
		} else if secure {
			negotiated = "http/1.1"
		}
	}
	allocations := memAfter.Mallocs - memBefore.Mallocs
	r := result{Protocol: protocolName, NegotiatedProtocol: negotiated, RequestedRequests: requests, SuccessfulRequests: report.Summary.SuccessfulRequests, FailedRequests: report.Summary.FailedRequests, MissedBatches: report.Summary.MissedBatches, PreparedConnections: prep.Prepared, PreparationDNSNS: int64(prep.DNSDuration), PreparationTCPNS: int64(prep.TCPConnectDuration), PreparationTLSNS: int64(prep.TLSHandshakeDuration), PreparationWallNS: int64(prep.PreparationDuration), NewConnections: after.NewConnections - before.NewConnections, TLSResumptions: after.SessionResumptions - before.SessionResumptions, ReusedRequests: report.Summary.ConnectionReuseCount, ReusePercent: report.Summary.ConnectionReusePercent, P50LatencyNS: int64(report.Summary.P50Latency), P95LatencyNS: int64(report.Summary.P95Latency), P99LatencyNS: int64(report.Summary.P99Latency), AverageLatencyNS: int64(report.Summary.AverageLatency), MinDispatchJitterNS: int64(report.Summary.MinDispatchJitter), MaxDispatchJitterNS: int64(report.Summary.MaxDispatchJitter), AverageDispatchJitterNS: int64(report.Summary.AverageDispatchJitter), RequestsPerSecond: report.Summary.RequestsPerSecond, WallTimeNS: int64(wall), UserCPUNS: int64((cpuAfter - cpuBefore) * 1e9), AllocatedBytes: memAfter.TotalAlloc - memBefore.TotalAlloc, AllocationCount: allocations}
	if report.Summary.TotalRequests > 0 {
		r.AllocatedBytesPerRequest = r.AllocatedBytes / uint64(report.Summary.TotalRequests)
	}
	if len(items) > 0 {
		r.FirstLatencyNS = int64(items[0].Latency)
	}
	if wall > 0 {
		r.UserCPUPercent = 100 * (float64(r.UserCPUNS) / 1e9) / wall.Seconds()
	}
	return r, nil
}

func do(ctx context.Context, client *http.Client, tmpl *curlparser.Template, provider *connectionpool.Provider, job scheduler.Job, gate *dispatchGate) metrics.Request {
	out := metrics.Request{Index: job.Index, Batch: job.Batch, ScheduledAt: job.ScheduledAt}
	var release func()
	if gate != nil {
		var ok bool
		release, ok = gate.Enter(ctx)
		if !ok {
			out.Error = "canceled while waiting for HTTP/2 readiness"
			out.CompletedAt = time.Now()
			return out
		}
		if release != nil {
			defer release()
		}
	}
	req, err := tmpl.NewRequest()
	if err != nil {
		out.Error = err.Error()
		out.CompletedAt = time.Now()
		return out
	}
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	state := &traceState{}
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		state.mu.Lock()
		state.reused = i.Reused
		state.prepared = provider.IsPrepared(i.Conn)
		state.mu.Unlock()
		if gate != nil && release != nil {
			release()
		}
	}, WroteRequest: func(httptrace.WroteRequestInfo) { state.mu.Lock(); state.write = time.Now(); state.mu.Unlock() }, GotFirstResponseByte: func() { state.mu.Lock(); state.first = time.Now(); state.mu.Unlock() }}
	req = req.WithContext(httptrace.WithClientTrace(requestCtx, trace))
	out.DispatchedAt = time.Now()
	out.DispatchJitter = out.DispatchedAt.Sub(job.ScheduledAt)
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		out.TimedOut = requestCtx.Err() != nil
		out.CompletedAt = time.Now()
		out.Latency = out.CompletedAt.Sub(out.DispatchedAt)
		state.copy(&out)
		return out
	}
	out.StatusCode = resp.StatusCode
	out.HTTPProtocol = resp.Proto
	_, bodyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if bodyErr != nil {
		out.Error = bodyErr.Error()
		out.TimedOut = requestCtx.Err() != nil
	}
	out.CompletedAt = time.Now()
	out.Latency = out.CompletedAt.Sub(out.DispatchedAt)
	state.copy(&out)
	return out
}

type traceState struct {
	mu               sync.Mutex
	reused, prepared bool
	write, first     time.Time
}

func (s *traceState) copy(r *metrics.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.ConnectionReused = s.reused
	r.PreparedConnection = s.prepared
	r.WriteCompletedAt = s.write
	r.FirstResponseByteAt = s.first
}

type dispatchGate struct {
	ready   chan struct{}
	claimed atomic.Bool
	once    sync.Once
}

func (g *dispatchGate) release() { g.once.Do(func() { close(g.ready) }) }
func (g *dispatchGate) Enter(ctx context.Context) (func(), bool) {
	if g.claimed.CompareAndSwap(false, true) {
		return g.release, true
	}
	select {
	case <-g.ready:
		return nil, true
	case <-ctx.Done():
		return nil, false
	}
}
