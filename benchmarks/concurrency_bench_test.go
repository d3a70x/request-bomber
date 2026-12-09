package benchmarks

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/dns"
	"request-bomber/internal/executor"
	"request-bomber/internal/metrics"
)

func BenchmarkExecutionConcurrency(b *testing.B) {
	for _, mode := range []struct {
		name       string
		executions int
	}{
		{name: "single", executions: 1},
		{name: "concurrent_2", executions: 2},
	} {
		b.Run(mode.name, func(b *testing.B) {
			benchmarkExecutionConcurrency(b, mode.executions)
		})
	}
}

type connectionCounter struct {
	open atomic.Int64
	peak atomic.Int64
}

func (c *connectionCounter) observe(_ net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		current := c.open.Add(1)
		for peak := c.peak.Load(); current > peak; peak = c.peak.Load() {
			if c.peak.CompareAndSwap(peak, current) {
				break
			}
		}
	case http.StateClosed, http.StateHijacked:
		c.open.Add(-1)
	}
}

func benchmarkExecutionConcurrency(b *testing.B, executionCount int) {
	var connections connectionCounter
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = connections.observe
	server.Start()
	defer server.Close()

	limits := config.DefaultLimits()
	cache := dns.NewCache(limits.DNSCacheTTL, nil)
	engine := &executor.Executor{Limits: limits, Cache: cache}
	intervalMS, durationMS, parallel := 10, 100, 4
	options := executor.Options{
		Curl:             "curl --http1.1 -X POST -H 'X-Benchmark: concurrency' -d 'payload' " + server.URL + "/echo",
		WarmupDelayMS:    intPointer(0),
		IntervalMS:       &intervalMS,
		DurationMS:       &durationMS,
		ParallelRequests: &parallel,
	}
	plans := make([]*executor.ExecutionPlan, executionCount)
	for i := range plans {
		plan, err := engine.Plan(options)
		if err != nil {
			b.Fatal(err)
		}
		plans[i] = plan
	}

	b.ReportAllocs()
	b.ResetTimer()
	var totalWall time.Duration
	var totalCPU float64
	var totalRequests, totalBatches, totalMissed, totalReused int
	var totalJitter time.Duration
	var maxJitter time.Duration
	var latencySamples []time.Duration
	var totalHeapPeak, totalHeapDelta int64
	var peakGoroutines, totalEndGoroutines, peakOpenConnections int64
	for i := 0; i < b.N; i++ {
		reports, wall, cpuSeconds, heapPeakDelta, heapDelta, goroutinePeakDelta, goroutineEndDelta, openPeak := runMeasuredExecutions(b, engine, plans, &connections)
		requests, batches, missed, jitter, opMaxJitter, latencies, reused := summarizeExecutionReports(reports)
		totalWall += wall
		totalCPU += cpuSeconds
		totalRequests += requests
		totalBatches += batches
		totalMissed += missed
		totalReused += reused
		totalJitter += jitter * time.Duration(requests)
		if opMaxJitter > maxJitter {
			maxJitter = opMaxJitter
		}
		latencySamples = append(latencySamples, latencies...)
		totalHeapPeak += int64(heapPeakDelta)
		totalHeapDelta += heapDelta
		if int64(goroutinePeakDelta) > peakGoroutines {
			peakGoroutines = int64(goroutinePeakDelta)
		}
		totalEndGoroutines += int64(goroutineEndDelta)
		if openPeak > peakOpenConnections {
			peakOpenConnections = openPeak
		}
	}
	if b.N == 0 {
		return
	}
	plannedRequests := b.N * executionCount * 10 * parallel
	plannedBatches := b.N * executionCount * 10
	accuracy := 100 * float64(totalRequests) / float64(plannedRequests)
	accuracyBatches := 100 * float64(plannedBatches-totalMissed) / float64(plannedBatches)
	reusePercent := 0.0
	if totalRequests > 0 {
		reusePercent = 100 * float64(totalReused) / float64(totalRequests)
	}
	averageJitter := time.Duration(0)
	if totalRequests > 0 {
		averageJitter = totalJitter / time.Duration(totalRequests)
	}
	sort.Slice(latencySamples, func(i, j int) bool { return latencySamples[i] < latencySamples[j] })
	b.ReportMetric(float64(totalMissed)/float64(b.N), "missed-batches/op")
	b.ReportMetric(accuracy, "dispatched-%")
	b.ReportMetric(accuracyBatches, "on-time-batches-%")
	b.ReportMetric(float64(totalReused)/float64(b.N), "reused-requests/op")
	b.ReportMetric(reusePercent, "reuse-%")
	b.ReportMetric(float64(averageJitter.Nanoseconds()), "avg-jitter-ns")
	b.ReportMetric(float64(maxJitter.Nanoseconds()), "max-jitter-ns")
	b.ReportMetric(float64(durationPercentile(latencySamples, .50).Nanoseconds()), "p50-latency-ns")
	b.ReportMetric(float64(durationPercentile(latencySamples, .95).Nanoseconds()), "p95-latency-ns")
	b.ReportMetric(float64(durationPercentile(latencySamples, .99).Nanoseconds()), "p99-latency-ns")
	b.ReportMetric(100*totalCPU/totalWall.Seconds(), "cpu-%")
	b.ReportMetric(float64(totalHeapPeak)/float64(b.N), "avg-peak-heap-delta-B")
	b.ReportMetric(float64(totalHeapDelta)/float64(b.N), "avg-heap-delta-B")
	b.ReportMetric(float64(peakGoroutines), "peak-extra-goroutines")
	b.ReportMetric(float64(totalEndGoroutines)/float64(b.N), "avg-end-extra-goroutines")
	b.ReportMetric(float64(peakOpenConnections), "peak-open-conns")
}

func intPointer(value int) *int { return &value }

func runMeasuredExecutions(b *testing.B, engine *executor.Executor, plans []*executor.ExecutionPlan, connections *connectionCounter) ([]*metrics.Report, time.Duration, float64, uint64, int64, int, int, int64) {
	b.Helper()
	var beforeMem, afterMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)
	startGoroutines := runtime.NumGoroutine()
	startCPU := processCPUSeconds()
	startedAt := time.Now()

	var peakHeap atomic.Uint64
	peakHeap.Store(beforeMem.HeapAlloc)
	var peakGoroutines atomic.Int64
	peakGoroutines.Store(int64(startGoroutines))
	stopSampler := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				var sample runtime.MemStats
				runtime.ReadMemStats(&sample)
				for peak := peakHeap.Load(); sample.HeapAlloc > peak; peak = peakHeap.Load() {
					if peakHeap.CompareAndSwap(peak, sample.HeapAlloc) {
						break
					}
				}
				currentGoroutines := runtime.NumGoroutine() - 1 // exclude this sampler
				for peak := peakGoroutines.Load(); int64(currentGoroutines) > peak; peak = peakGoroutines.Load() {
					if peakGoroutines.CompareAndSwap(peak, int64(currentGoroutines)) {
						break
					}
				}
			case <-stopSampler:
				return
			}
		}
	}()

	start := make(chan struct{})
	reports := make([]*metrics.Report, len(plans))
	errs := make([]error, len(plans))
	var wg sync.WaitGroup
	for i, plan := range plans {
		wg.Add(1)
		go func(index int, current *executor.ExecutionPlan) {
			defer wg.Done()
			<-start
			reports[index], errs[index] = engine.ExecutePlanWithProgress(context.Background(), current, nil)
		}(i, plan)
	}
	close(start)
	wg.Wait()
	wall := time.Since(startedAt)
	cpuSeconds := processCPUSeconds() - startCPU
	close(stopSampler)
	<-samplerDone
	runtime.ReadMemStats(&afterMem)
	endGoroutines := runtime.NumGoroutine()
	peakHeapBytes := peakHeap.Load()
	var heapPeakDelta uint64
	if peakHeapBytes > beforeMem.HeapAlloc {
		heapPeakDelta = peakHeapBytes - beforeMem.HeapAlloc
	}
	var heapDelta int64
	if afterMem.HeapAlloc >= beforeMem.HeapAlloc {
		heapDelta = int64(afterMem.HeapAlloc - beforeMem.HeapAlloc)
	} else {
		heapDelta = -int64(beforeMem.HeapAlloc - afterMem.HeapAlloc)
	}
	peakExtraGoroutines := int(peakGoroutines.Load()) - startGoroutines
	if peakExtraGoroutines < 0 {
		peakExtraGoroutines = 0
	}
	endExtraGoroutines := endGoroutines - startGoroutines
	for i, err := range errs {
		if err != nil {
			b.Fatalf("execution %d failed: %v", i, err)
		}
		if reports[i] == nil {
			b.Fatalf("execution %d returned no report", i)
		}
	}
	return reports, wall, cpuSeconds, heapPeakDelta, heapDelta, peakExtraGoroutines, endExtraGoroutines, connections.peak.Load()
}

func summarizeExecutionReports(reports []*metrics.Report) (requests, batches, missed int, averageJitter, maxJitter time.Duration, latencies []time.Duration, reused int) {
	var jitterTotal time.Duration
	var jitterCount int
	for _, report := range reports {
		requests += len(report.Requests)
		batches += len(report.Batches)
		for _, batch := range report.Batches {
			if batch.Missed {
				missed++
			}
		}
		for _, request := range report.Requests {
			if request.ConnectionReused {
				reused++
			}
			if !request.DispatchedAt.IsZero() {
				jitterTotal += request.DispatchJitter
				jitterCount++
				if request.DispatchJitter > maxJitter {
					maxJitter = request.DispatchJitter
				}
			}
			if !request.CompletedAt.IsZero() && !request.DispatchedAt.IsZero() {
				latencies = append(latencies, request.Latency)
			}
		}
	}
	if jitterCount > 0 {
		averageJitter = time.Duration(int64(jitterTotal) / int64(jitterCount))
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	return requests, batches, missed, averageJitter, maxJitter, latencies, reused
}

func durationPercentile(sorted []time.Duration, percentile float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	index := int(float64(len(sorted))*percentile+0.999999) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}
