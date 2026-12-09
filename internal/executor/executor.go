// Package executor orchestrates preparation, readiness delay, scheduling, and
// bounded HTTP execution for one API call.
package executor

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strings"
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

const maxResponseDrain = 8 << 20

type Options struct {
	Curl                string `json:"curl"`
	WarmupDelayMS       *int   `json:"warmup_delay_ms,omitempty"`
	IntervalMS          *int   `json:"interval_ms,omitempty"`
	DurationMS          *int   `json:"duration_ms,omitempty"`
	ParallelRequests    *int   `json:"parallel_requests,omitempty"`
	CompletionTimeoutMS *int   `json:"completion_timeout_ms,omitempty"`
}

// ExecutionProgress is a lightweight snapshot intended for non-blocking status
// consumers. Callbacks run during execution and should avoid waiting or doing
// network I/O.
type ExecutionProgress struct {
	Phase       string `json:"phase"`
	Message     string `json:"message"`
	Completed   int    `json:"completed_requests"`
	Total       int    `json:"total_requests"`
	RemainingMS int    `json:"remaining_ms,omitempty"`
}

type ProgressFunc func(ExecutionProgress)

type Executor struct {
	Limits     config.Limits
	Cache      *dns.Cache
	TLSRootCAs *x509.CertPool
}

type ExecutionConfig struct {
	WarmupDelayMS    int `json:"warmup_delay_ms"`
	IntervalMS       int `json:"interval_ms"`
	DurationMS       int `json:"duration_ms"`
	ParallelRequests int `json:"parallel_requests"`
	BatchCount       int `json:"batch_count"`
	PlannedRequests  int `json:"planned_requests"`
}

// ExecutionPlan is a validated immutable snapshot of one execution's parsed
// request and scheduling configuration.
type ExecutionPlan struct {
	template *curlparser.Template
	config   scheduler.Config
	warmup   time.Duration
	grace    time.Duration
	snapshot ExecutionConfig
}

func (p *ExecutionPlan) Snapshot() ExecutionConfig {
	if p == nil {
		return ExecutionConfig{}
	}
	return p.snapshot
}

type ClientError struct{ Message string }

func (e *ClientError) Error() string { return e.Message }
func invalid(message string) error   { return &ClientError{Message: message} }

func (e *Executor) Execute(ctx context.Context, input Options) (*metrics.Report, error) {
	return e.ExecuteWithProgress(ctx, input, nil)
}

func (e *Executor) ExecuteWithProgress(ctx context.Context, input Options, progress ProgressFunc) (*metrics.Report, error) {
	plan, err := e.Plan(input)
	if err != nil {
		return nil, err
	}
	return e.ExecutePlanWithProgress(ctx, plan, progress)
}

// Plan parses the cURL command and validates all request and scheduling limits
// without doing DNS lookups, dialing, or other network work.
func (e *Executor) Plan(input Options) (*ExecutionPlan, error) {
	if input.Curl == "" {
		return nil, invalid("curl is required")
	}
	tmpl, err := curlparser.Parse(input.Curl)
	if err != nil {
		return nil, invalid(err.Error())
	}
	if int64(len(tmpl.Body)) > e.Limits.MaxBodyBytes {
		return nil, invalid(fmt.Sprintf("request body exceeds %d-byte limit", e.Limits.MaxBodyBytes))
	}
	warmup, err := msOr(input.WarmupDelayMS, 5000, 0, 60000, "warmup_delay_ms")
	if err != nil {
		return nil, invalid(err.Error())
	}
	minIntervalMS := int((e.Limits.MinInterval + time.Millisecond - 1) / time.Millisecond)
	interval, err := msOr(input.IntervalMS, 300, minIntervalMS, 60000, "interval_ms")
	if err != nil {
		return nil, invalid(err.Error())
	}
	duration, err := msOr(input.DurationMS, 7000, 1, int(e.Limits.MaxDuration/time.Millisecond), "duration_ms")
	if err != nil {
		return nil, invalid(err.Error())
	}
	parallel, err := msOr(input.ParallelRequests, 10, 1, e.Limits.MaxConcurrency, "parallel_requests")
	if err != nil {
		return nil, invalid(err.Error())
	}
	grace, err := msOr(input.CompletionTimeoutMS, int(e.Limits.CompletionGrace/time.Millisecond), 1, 120000, "completion_timeout_ms")
	if err != nil {
		return nil, invalid(err.Error())
	}
	conf := scheduler.Config{Interval: time.Duration(interval) * time.Millisecond, Duration: time.Duration(duration) * time.Millisecond, RequestsPerBatch: parallel}
	batchCount := int((conf.Duration-1)/conf.Interval) + 1
	planned := batchCount * parallel
	requestLimit := min(e.Limits.MaxRequests, e.Limits.MaxExecutionRequests)
	if planned > requestLimit {
		return nil, invalid(fmt.Sprintf("execution would schedule %d requests; configured limit is %d", planned, requestLimit))
	}
	rate := float64(parallel) / (float64(interval) / 1000)
	if e.Limits.MaxRequestsPerSecond > 0 && rate > e.Limits.MaxRequestsPerSecond {
		return nil, invalid(fmt.Sprintf("requested rate %.1f requests/second exceeds configured limit %.1f", rate, e.Limits.MaxRequestsPerSecond))
	}
	return &ExecutionPlan{
		template: tmpl,
		config:   conf,
		warmup:   time.Duration(warmup) * time.Millisecond,
		grace:    time.Duration(grace) * time.Millisecond,
		snapshot: ExecutionConfig{WarmupDelayMS: warmup, IntervalMS: interval, DurationMS: duration, ParallelRequests: parallel, BatchCount: batchCount, PlannedRequests: planned},
	}, nil
}

func (e *Executor) ExecutePlanWithProgress(ctx context.Context, plan *ExecutionPlan, progress ProgressFunc) (*metrics.Report, error) {
	if plan == nil || plan.template == nil {
		return nil, invalid("execution plan is required")
	}
	emit := func(phase, message string, completed, total, remainingMS int) {
		if progress != nil {
			progress(ExecutionProgress{Phase: phase, Message: message, Completed: completed, Total: total, RemainingMS: remainingMS})
		}
	}
	tmpl := plan.template
	conf := plan.config
	warmup := int(plan.warmup / time.Millisecond)
	duration := plan.snapshot.DurationMS
	parallel := plan.snapshot.ParallelRequests
	planned := plan.snapshot.PlannedRequests
	grace := plan.grace
	var err error
	emit("preparing", "Preparing destination connections", 0, planned, 0)

	started := time.Now()
	provider := connectionpool.New(e.Cache, e.Limits, tmpl.ConnectTimeout)
	provider.RootCAs = e.TLSRootCAs
	defer provider.Close()
	connectionCount := parallel
	if tmpl.URL.Scheme == "https" && tmpl.Protocol != curlparser.ProtocolHTTP1 {
		connectionCount = 1
	}
	prep, err := provider.PrepareWithProgress(ctx, tmpl.URL, connectionCount, tmpl.Protocol, func(phase string) {
		messages := map[string]string{
			"resolving_dns":    "Resolving DNS",
			"establishing_tcp": "Establishing TCP connections",
			"completing_tls":   "Completing TLS handshakes",
		}
		emit(phase, messages[phase], 0, planned, 0)
	})
	if err != nil {
		if strings.Contains(err.Error(), "not authorized") || strings.Contains(err.Error(), "unauthorized address") || strings.Contains(err.Error(), "outside the authorized") {
			return nil, invalid(err.Error())
		}
		return nil, err
	}
	if connectionCount == 1 && parallel > 1 && prep.NegotiatedProtocol != "h2" {
		extra, prepErr := provider.PrepareWithProgress(ctx, tmpl.URL, parallel-1, curlparser.ProtocolHTTP1, nil)
		mergePreparation(&prep, extra)
		if prepErr != nil && prep.Prepared == 0 {
			return nil, prepErr
		}
	}
	transport := provider.Transport(tmpl.Protocol, max(parallel*2, 16), e.Limits.MaxConcurrency, tmpl.RequestTimeout)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !tmpl.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) > tmpl.MaxRedirects {
			return errors.New("maximum redirect count exceeded")
		}
		_, _, err := e.Limits.ValidateURL(req.Context(), req.URL, e.Cache)
		return err
	}
	var h2Gate *dispatchGate
	if tmpl.URL.Scheme == "https" && prep.NegotiatedProtocol == "h2" {
		h2Gate = &dispatchGate{ready: make(chan struct{})}
	}
	readyAt := time.Now()
	waitStarted := readyAt
	emit("connections_ready", "Connections ready", 0, planned, 0)
	waitFor := time.Duration(warmup) * time.Millisecond
	waitDeadline := time.Now().Add(waitFor)
	emit("waiting", "Waiting before execution", 0, planned, warmup)
	waitTimer := time.NewTimer(waitFor)
	countdown := time.NewTicker(time.Second)
	waiting := true
	for waiting {
		select {
		case <-waitTimer.C:
			waiting = false
		case <-countdown.C:
			remaining := time.Until(waitDeadline)
			if remaining < 0 {
				remaining = 0
			}
			emit("waiting", "Waiting before execution", 0, planned, int((remaining+time.Millisecond-1)/time.Millisecond))
		case <-ctx.Done():
			if !waitTimer.Stop() {
				select {
				case <-waitTimer.C:
				default:
				}
			}
			countdown.Stop()
			return nil, ctx.Err()
		}
	}
	countdown.Stop()
	executionStart := time.Now()
	emit("executing", "Executing requests", 0, planned, 0)
	before := provider.Snapshot()
	jobs := make(chan scheduler.Job, max(1, e.Limits.MaxConcurrency*4))
	results := make(chan metrics.Request, planned)
	var completed atomic.Int64
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workerWG sync.WaitGroup
	for i := 0; i < parallel; i++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for job := range jobs {
				result := e.doRequest(workerCtx, client, tmpl, provider, job, h2Gate)
				results <- result
				n := int(completed.Add(1))
				emit("executing", "Executing requests", n, planned, 0)
			}
		}()
	}
	schedBatches := scheduler.Run(ctx, conf, executionStart, func(job scheduler.Job) bool {
		select {
		case jobs <- job:
			return true
		default:
			results <- metrics.Request{Index: job.Index, Batch: job.Batch, ScheduledAt: job.ScheduledAt, Error: "bounded scheduler queue is full"}
			return false
		}
	})
	close(jobs)
	workersDone := make(chan struct{})
	go func() { workerWG.Wait(); close(workersDone) }()
	completionDeadline := time.NewTimer(grace)
	completedWorkers := false
	select {
	case <-workersDone:
		completedWorkers = true
	case <-completionDeadline.C:
		cancel()
	case <-ctx.Done():
		cancel()
	}
	if !completionDeadline.Stop() {
		select {
		case <-completionDeadline.C:
		default:
		}
	}
	if !completedWorkers {
		cancel()
		<-workersDone
	}
	close(results)
	all := make([]metrics.Request, 0, planned)
	for result := range results {
		all = append(all, result)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Index < all[j].Index })
	finish := time.Now()
	provider.Close()
	transport.CloseIdleConnections()
	after := provider.Snapshot()
	if len(all) > planned {
		all = all[:planned]
	}
	report := &metrics.Report{StartedAt: started, FinishedAt: finish, ExecutionWindow: time.Duration(duration) * time.Millisecond,
		Preparation:       metrics.Preparation{DNSResolution: prep.DNSDuration, TCPConnect: prep.TCPConnectDuration, TLSHandshake: prep.TLSHandshakeDuration, ConnectionPreparation: prep.PreparationDuration, ConnectionsPrepared: prep.Prepared, ConnectionFailures: prep.PreparationFailures, TLSResumptions: prep.SessionResumptions, NegotiatedProtocol: prep.NegotiatedProtocol, ReadyAt: readyAt, WaitStartedAt: waitStarted, ExecutionStart: executionStart, WaitDuration: executionStart.Sub(waitStarted)},
		RemoteArrivalNote: "The client records local dispatch and response events. Remote request arrival time requires instrumentation on the destination server.",
	}
	for _, b := range schedBatches {
		report.Batches = append(report.Batches, metrics.Batch{Number: b.Number, ScheduledAt: b.ScheduledAt, DispatchedAt: b.DispatchedAt, Jitter: b.Jitter, Missed: b.Missed})
	}
	report.Requests = all
	report.Summary.NewConnectionsDuringExecution = after.NewConnections - before.NewConnections
	report.Summary.ConnectionFailures = after.DialFailures - before.DialFailures
	report.Summary.DNSResolutionDuringExecution = after.TotalDNSDuration - before.TotalDNSDuration
	report.Summary.TCPConnectDuringExecution = after.TotalTCPDuration - before.TotalTCPDuration
	report.Summary.TLSHandshakeDuringExecution = after.TotalTLSDuration - before.TotalTLSDuration
	report.Summary.TLSResumptionsDuringExecution = after.SessionResumptions - before.SessionResumptions
	report.Calculate()
	// Calculate initializes a fresh summary; restore transport-level counters.
	report.Summary.NewConnectionsDuringExecution = after.NewConnections - before.NewConnections
	report.Summary.ConnectionFailures = after.DialFailures - before.DialFailures
	report.Summary.DNSResolutionDuringExecution = after.TotalDNSDuration - before.TotalDNSDuration
	report.Summary.TCPConnectDuringExecution = after.TotalTCPDuration - before.TotalTCPDuration
	report.Summary.TLSHandshakeDuringExecution = after.TotalTLSDuration - before.TotalTLSDuration
	report.Summary.TLSResumptionsDuringExecution = after.SessionResumptions - before.SessionResumptions
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	return report, nil
}

func (e *Executor) doRequest(ctx context.Context, client *http.Client, tmpl *curlparser.Template, provider *connectionpool.Provider, job scheduler.Job, h2Gate *dispatchGate) metrics.Request {
	result := metrics.Request{Index: job.Index, Batch: job.Batch, ScheduledAt: job.ScheduledAt}
	var releaseGate func()
	if h2Gate != nil {
		var ok bool
		releaseGate, ok = h2Gate.Enter(ctx)
		if !ok {
			result.Error = "request canceled while awaiting HTTP/2 connection readiness"
			result.CompletedAt = time.Now()
			return result
		}
		if releaseGate != nil {
			defer releaseGate()
		}
	}
	request, err := tmpl.NewRequest()
	if err != nil {
		result.Error = err.Error()
		result.CompletedAt = time.Now()
		return result
	}
	reqCtx, cancel := context.WithTimeout(ctx, tmpl.RequestTimeout)
	defer cancel()
	state := &traceState{}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			state.mu.Lock()
			state.reused = info.Reused
			state.prepared = provider.IsPrepared(info.Conn)
			state.mu.Unlock()
			if h2Gate != nil && releaseGate != nil {
				releaseGate()
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) { state.mu.Lock(); state.writeAt = time.Now(); state.mu.Unlock() },
		GotFirstResponseByte: func() {
			state.mu.Lock()
			if state.firstByte.IsZero() {
				state.firstByte = time.Now()
			}
			state.mu.Unlock()
		},
	}
	request = request.WithContext(httptrace.WithClientTrace(reqCtx, trace))
	result.DispatchedAt = time.Now()
	result.DispatchJitter = result.DispatchedAt.Sub(job.ScheduledAt)
	resp, err := client.Do(request)
	if err != nil {
		result.Error = sanitizeError(err)
		result.TimedOut = isTimeout(err, reqCtx)
		result.CompletedAt = time.Now()
		result.Latency = result.CompletedAt.Sub(result.DispatchedAt)
		state.copyTo(&result)
		return result
	}
	result.StatusCode = resp.StatusCode
	result.HTTPProtocol = resp.Proto
	_, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain+1))
	closeErr := resp.Body.Close()
	if drainErr != nil {
		result.Error = "response body read failed: " + sanitizeError(drainErr)
		result.TimedOut = isTimeout(drainErr, reqCtx)
	} else if closeErr != nil {
		result.Error = "response body close failed: " + sanitizeError(closeErr)
		result.TimedOut = isTimeout(closeErr, reqCtx)
	}
	result.CompletedAt = time.Now()
	result.Latency = result.CompletedAt.Sub(result.DispatchedAt)
	state.copyTo(&result)
	return result
}

type traceState struct {
	mu                 sync.Mutex
	reused, prepared   bool
	writeAt, firstByte time.Time
}
type dispatchGate struct {
	ready   chan struct{}
	claimed atomic.Bool
	once    sync.Once
}

func (g *dispatchGate) Release() { g.once.Do(func() { close(g.ready) }) }
func (g *dispatchGate) Enter(ctx context.Context) (func(), bool) {
	if g.claimed.CompareAndSwap(false, true) {
		return g.Release, true
	}
	select {
	case <-g.ready:
		return nil, true
	case <-ctx.Done():
		return nil, false
	}
}

func (s *traceState) copyTo(r *metrics.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.ConnectionReused = s.reused
	r.PreparedConnection = s.prepared
	r.WriteCompletedAt = s.writeAt
	r.FirstResponseByteAt = s.firstByte
}
func msOr(value *int, fallback, minValue, maxValue int, name string) (int, error) {
	v := fallback
	if value != nil {
		v = *value
	}
	if v < minValue || v > maxValue {
		return 0, fmt.Errorf("%s must be between %d and %d", name, minValue, maxValue)
	}
	return v, nil
}
func mergePreparation(dst *connectionpool.Stats, src connectionpool.Stats) {
	dst.Prepared += src.Prepared
	dst.PreparationFailures += src.PreparationFailures
	dst.DNSDuration += src.DNSDuration
	dst.TCPConnectDuration += src.TCPConnectDuration
	dst.TLSHandshakeDuration += src.TLSHandshakeDuration
	dst.PreparationDuration += src.PreparationDuration
	if dst.NegotiatedProtocol == "" {
		dst.NegotiatedProtocol = src.NegotiatedProtocol
	}
}
func isTimeout(err error, ctx context.Context) bool {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
func sanitizeError(err error) string {
	s := err.Error()
	if strings.Contains(strings.ToLower(s), "authorization") {
		return "request failed"
	}
	return errorURLPattern.ReplaceAllStringFunc(s, func(raw string) string {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "<destination>"
		}
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		return u.String()
	})
}

var errorURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)
