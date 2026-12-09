package metrics

import (
	"math"
	"sort"
	"time"
)

type Request struct {
	Index               int           `json:"index"`
	Batch               int           `json:"batch"`
	ScheduledAt         time.Time     `json:"scheduled_at"`
	DispatchedAt        time.Time     `json:"dispatched_at,omitempty"`
	DispatchJitter      time.Duration `json:"dispatch_jitter_ns"`
	WriteCompletedAt    time.Time     `json:"write_completed_at,omitempty"`
	FirstResponseByteAt time.Time     `json:"first_response_byte_at,omitempty"`
	CompletedAt         time.Time     `json:"completed_at,omitempty"`
	Latency             time.Duration `json:"latency_ns"`
	StatusCode          int           `json:"status_code,omitempty"`
	HTTPProtocol        string        `json:"http_protocol,omitempty"`
	Error               string        `json:"error,omitempty"`
	TimedOut            bool          `json:"timed_out"`
	ConnectionReused    bool          `json:"connection_reused"`
	PreparedConnection  bool          `json:"prepared_connection"`
}
type Batch struct {
	Number       int           `json:"number"`
	ScheduledAt  time.Time     `json:"scheduled_at"`
	DispatchedAt time.Time     `json:"dispatched_at,omitempty"`
	Jitter       time.Duration `json:"jitter_ns"`
	Missed       bool          `json:"missed"`
}
type Preparation struct {
	DNSResolution         time.Duration `json:"dns_resolution_duration_ns"`
	TCPConnect            time.Duration `json:"tcp_connect_duration_ns"`
	TLSHandshake          time.Duration `json:"tls_handshake_duration_ns"`
	ConnectionPreparation time.Duration `json:"connection_preparation_duration_ns"`
	ConnectionsPrepared   int           `json:"connections_prepared"`
	ConnectionFailures    int           `json:"connection_failures"`
	TLSResumptions        int64         `json:"tls_session_resumptions"`
	NegotiatedProtocol    string        `json:"negotiated_protocol,omitempty"`
	ReadyAt               time.Time     `json:"ready_at"`
	WaitStartedAt         time.Time     `json:"wait_started_at"`
	ExecutionStart        time.Time     `json:"execution_start"`
	WaitDuration          time.Duration `json:"wait_duration_ns"`
}
type Summary struct {
	TotalBatches                  int           `json:"total_batches"`
	MissedBatches                 int           `json:"missed_batches"`
	TotalRequests                 int           `json:"total_requests"`
	SuccessfulRequests            int           `json:"successful_requests"`
	FailedRequests                int           `json:"failed_requests"`
	Timeouts                      int           `json:"timeouts"`
	ConnectionReuseCount          int           `json:"connection_reuse_count"`
	ConnectionReusePercent        float64       `json:"connection_reuse_percent"`
	PreparedConnectionsUsed       int           `json:"prepared_connections_used"`
	NewConnectionsDuringExecution int64         `json:"new_connections_during_execution"`
	ConnectionFailures            int64         `json:"connection_failures_during_execution"`
	DNSResolutionDuringExecution  time.Duration `json:"dns_resolution_during_execution_ns"`
	TCPConnectDuringExecution     time.Duration `json:"tcp_connect_duration_during_execution_ns"`
	TLSHandshakeDuringExecution   time.Duration `json:"tls_handshake_duration_during_execution_ns"`
	TLSResumptionsDuringExecution int64         `json:"tls_session_resumptions_during_execution"`
	RequestsPerSecond             float64       `json:"requests_per_second"`
	MinLatency                    time.Duration `json:"min_latency_ns"`
	MaxLatency                    time.Duration `json:"max_latency_ns"`
	AverageLatency                time.Duration `json:"average_latency_ns"`
	P50Latency                    time.Duration `json:"p50_latency_ns"`
	P95Latency                    time.Duration `json:"p95_latency_ns"`
	P99Latency                    time.Duration `json:"p99_latency_ns"`
	MinDispatchJitter             time.Duration `json:"min_dispatch_jitter_ns"`
	MaxDispatchJitter             time.Duration `json:"max_dispatch_jitter_ns"`
	AverageDispatchJitter         time.Duration `json:"average_dispatch_jitter_ns"`
}
type Report struct {
	StartedAt         time.Time     `json:"started_at"`
	FinishedAt        time.Time     `json:"finished_at"`
	ExecutionWindow   time.Duration `json:"execution_window_ns"`
	Preparation       Preparation   `json:"preparation"`
	Summary           Summary       `json:"summary"`
	Batches           []Batch       `json:"batches"`
	Requests          []Request     `json:"requests"`
	RemoteArrivalNote string        `json:"remote_arrival_note"`
}

func (r *Report) Calculate() {
	s := Summary{TotalBatches: len(r.Batches), TotalRequests: len(r.Requests)}
	latencies := make([]time.Duration, 0, len(r.Requests))
	jitters := make([]time.Duration, 0, len(r.Requests))
	var latencySum, jitterSum time.Duration
	for _, b := range r.Batches {
		if b.Missed {
			s.MissedBatches++
		}
	}
	for _, req := range r.Requests {
		if req.StatusCode >= 200 && req.StatusCode < 400 && req.Error == "" {
			s.SuccessfulRequests++
		} else {
			s.FailedRequests++
		}
		if req.TimedOut {
			s.Timeouts++
		}
		if req.ConnectionReused {
			s.ConnectionReuseCount++
		}
		if req.PreparedConnection {
			s.PreparedConnectionsUsed++
		}
		if req.CompletedAt.IsZero() || req.DispatchedAt.IsZero() {
			continue
		}
		latencies = append(latencies, req.Latency)
		latencySum += req.Latency
		jitters = append(jitters, req.DispatchJitter)
		jitterSum += req.DispatchJitter
	}
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		s.MinLatency, s.MaxLatency = latencies[0], latencies[len(latencies)-1]
		s.AverageLatency = time.Duration(int64(latencySum) / int64(len(latencies)))
		s.P50Latency, s.P95Latency, s.P99Latency = percentile(latencies, .50), percentile(latencies, .95), percentile(latencies, .99)
	}
	if len(jitters) > 0 {
		sort.Slice(jitters, func(i, j int) bool { return jitters[i] < jitters[j] })
		s.MinDispatchJitter, s.MaxDispatchJitter = jitters[0], jitters[len(jitters)-1]
		s.AverageDispatchJitter = time.Duration(int64(jitterSum) / int64(len(jitters)))
	}
	if len(r.Requests) > 0 {
		s.ConnectionReusePercent = 100 * float64(s.ConnectionReuseCount) / float64(len(r.Requests))
	}
	if r.ExecutionWindow > 0 {
		s.RequestsPerSecond = float64(s.SuccessfulRequests) / r.ExecutionWindow.Seconds()
	}
	r.Summary = s
}
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(sorted) {
		i = len(sorted) - 1
	}
	return sorted[i]
}
