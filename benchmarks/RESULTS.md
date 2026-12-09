# Local benchmark results

Measured in this workspace on Linux/amd64 with Go 1.26.8 and an Intel Core i5-12400F. These are local loopback measurements from one run; they do not predict performance on a remote destination. `cmd/bench` ran 100 requests per mode, 10 workers, 10 ms batch interval, and no server delay. All six modes completed 100 requests with no missed batches.

## Cold and warm execution

Durations below are milliseconds. CPU percentage is process user CPU divided by wall time and can exceed 100% because multiple cores are summed. CPU and memory include the in-process test server.

| Mode | First | P50 | P95 | P99 | Reused requests | New TCP connections | Prep TCP / TLS / wall | CPU | Allocated bytes/request |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 cold | 0.664 | 0.284 | 0.492 | 0.582 | 91% | 10 | 0 / 0 / 0 | 25.1% | 11,438 |
| HTTP/1.1 warm | 0.405 | 0.183 | 1.486 | 2.260 | 90% | 0 | 1.256 / 0 / 0.218 | 23.3% | 8,435 |
| HTTPS HTTP/1.1 cold | 16.432 | 0.333 | 16.889 | 17.332 | 95% | 10 | 0 / 0 / 0 | 178.7% | 23,701 |
| HTTPS HTTP/1.1 warm | 0.713 | 0.161 | 0.818 | 1.341 | 90% | 0 | 3.331 / 145.389 / 17.537 | 25.6% | 10,317 |
| HTTPS HTTP/2 cold | 16.461 | 0.842 | 16.450 | 16.541 | 99% | 10 | 0 / 0 / 0 | 174.1% | 24,666 |
| HTTPS HTTP/2 warm | 0.836 | 0.947 | 1.965 | 2.332 | 99% | 0 | 0.386 / 7.427 / 7.868 | 41.6% | 8,889 |

The prepared modes avoided replacement dials during the measured windows. Preparation runs TCP and TLS handshakes concurrently; the TCP and TLS columns are cumulative work across connections, while the wall column is elapsed preparation time. The HTTP/1.1 warm run had a higher P95 than its cold counterpart, which shows that local jitter can outweigh connection savings for some percentiles in a single short run. Repeat runs are needed before making protocol or capacity decisions.

The local URLs used IP literals, so DNS preparation duration was zero. DNS cache hit, expiry, and concurrent miss behavior are covered by unit tests.

## Go microbenchmarks

`go test -bench=. -benchmem ./...` measured the request operation on the same machine. Cold mode closes idle connections between requests and disables TLS session resumption. Warm mode prepares one connection before the timed loop and then reuses the transport connection.

| Benchmark | ns/op | B/op | allocs/op | New connections/op | Reuse |
|---|---:|---:|---:|---:|---:|
| Cold HTTP/1.1 | 106,721 | 20,613 | 156 | 1.0 | 0% |
| Warm HTTP/1.1 | 27,282 | 5,594 | 69 | 0.0 | 100% |
| Cold HTTPS HTTP/1.1 | 2,489,618 | 145,998 | 972 | 1.0 | 0% |
| Warm HTTPS HTTP/1.1 | 34,213 | 5,681 | 72 | 0.0 | 100% |
| Cold HTTPS HTTP/2 | 2,379,255 | 163,873 | 1,132 | 1.0 | 0% |
| Warm HTTPS HTTP/2 | 44,365 | 6,999 | 70 | 0.0 | 100% |

These microbenchmarks are steady local request operations. The Go benchmark output reports elapsed time and allocations; the `cmd/bench` run above reports process-wide CPU and allocation totals as a separate measurement.

## Dashboard status-stream overhead

Measured as part of `go test -bench=. -benchmem ./...` on the same host. Each execution schedules 10 batches of 4 local requests at 10 ms intervals. The SSE case keeps an HTTP client connected and drains the event stream while the backend runs.

| Mode | Wall time/op | Average dispatch jitter/op | Maximum dispatch jitter/op | B/op | allocs/op |
|---|---:|---:|---:|---:|---:|
| No SSE subscriber | 94,479,100 ns | 606,017 ns | 1,132,114 ns | 628,733 | 4,007 |
| Live SSE subscriber | 94,808,082 ns | 559,841 ns | 1,124,131 ns | 847,814 | 4,694 |
| Change with SSE | +0.03% | -7.62% | -0.71% | +219,081 (+34.8%) | +687 (+17.1%) |

The streamed case used more API allocations while sending status events. These figures are one local benchmark command and are sensitive to machine load; they do not predict remote-network behavior.

## Single versus concurrent executions

`BenchmarkExecutionConcurrency` ran in the same full benchmark command. Each operation used a 100 ms scheduling window, 10 ms intervals, four requests per batch, zero warmup, and a no-delay loopback HTTP/1.1 server. The single case dispatched 40 requests; the concurrent case dispatched 80 requests across two independent executor plans and transports. The benchmark collected 12 operations per case. CPU includes the in-process server. Heap peak is the average sampled peak delta at a 1 ms sampling period; heap delta is the average end-of-operation change.

| Mode | Wall/op | Avg / max dispatch jitter | Missed batches / dispatch accuracy | Reuse | P50 / P95 / P99 latency | CPU |
|---|---:|---:|---:|---:|---:|---:|
| One execution | 92.039 ms | 0.552 / 1.404 ms | 0 / 100% | 90.00% | 0.360 / 0.649 / 1.758 ms | 38.15% |
| Two concurrent | 92.864 ms | 0.557 / 1.687 ms | 0 / 100% | 90.00% | 0.427 / 1.112 / 1.517 ms | 72.39% |

| Mode | B/op | allocs/op | Avg peak heap delta | Avg heap delta | Peak extra goroutines | End extra goroutines | Peak open connections |
|---|---:|---:|---:|---:|---:|---:|---:|
| One execution | 497,511 | 4,182 | 345,368 B | 145,223 B | 20 | 1.17 | 4 |
| Two concurrent | 1,071,838 | 8,283 | 518,917 B | 127,335 B | 41 | 0.67 | 8 |

In this short local run, two executions completed the double request count in nearly the same wall time, with no missed batches. Maximum jitter rose by about 20%, P50 latency by about 19%, and P95 by about 71%; P99 happened to be lower in this run. Process CPU rose from 38.15% to 72.39%, and bytes allocated per operation rose by about 115%. These numbers vary between runs and measure a fast loopback handler, not a capacity guarantee. The global and per-session active-run caps bound production contention.

## Browser end-to-end runs

The embedded dashboard was exercised against the actual local HTTP/HTTPS `cmd/testserver` in two concurrent rounds. Round 1 used two dashboard tabs sharing one authenticated browser session. Round 2 used separate logins with the same administrator credentials at the host-scoped origins `127.0.0.1` and `localhost`, giving the requests independent session cookies. All four executions used a 5 second readiness wait and a 7 second scheduling window; A used HTTP/1.1 with 300 ms / 10 requests per batch, and B used HTTPS HTTP/2 with 500 ms / 5 requests per batch.

| Round | Session setup | HTTP/1.1 A | HTTPS HTTP/2 B | Testserver total after round |
|---|---|---|---|---:|
| 1 | Two tabs, one authenticated session | 240/240 successful; 200: 240 | 70/70 successful; 200: 70 | 310 |
| 2 | Two separately authenticated sessions | 240/240 successful; 200: 240 | 70/70 successful; 200: 70 | 620 cumulative |

| Round / execution | Reuse | P50 / P95 / P99 latency | Avg / max dispatch jitter | Preparation | Total time |
|---|---:|---:|---:|---|---:|
| Same session, HTTP/1.1 A | 230/240 (95.8%) | 0.80 / 1.59 / 2.44 ms | 0.80 / 1.46 ms | TCP 0.88 ms | 11,903 ms |
| Same session, HTTPS HTTP/2 B | 69/70 (98.6%) | 1.59 / 2.39 / 3.29 ms | 0.81 / 1.38 ms | TCP 0.10 ms; TLS 0.97 ms | 11,504 ms |
| Separate sessions, HTTP/1.1 A | 231/240 (96.3%) | 0.75 / 1.40 / 1.66 ms | 0.84 / 1.53 ms | TCP 3.22 ms | 11,904 ms |
| Separate sessions, HTTPS HTTP/2 B | 69/70 (98.6%) | 1.61 / 3.28 / 3.56 ms | 0.81 / 1.25 ms | TCP 0.10 ms; TLS 1.59 ms | 11,508 ms |

The final testserver snapshot contained exactly 620 successful `/echo` POSTs: 240 HTTP/1.1 requests with 6-byte bodies, another 240 HTTP/1.1 requests with 15-byte bodies, 70 HTTP/2 requests with 6-byte bodies, and 70 HTTP/2 requests with 12-byte bodies. There were no active requests at the snapshot. The different body sizes distinguish the two runs in each protocol; `TestConcurrentExecutionsIsolateSessionsBodiesHeadersAndProtocols` separately asserts exact body and header isolation against an instrumented handler. That test also verifies that cancelling the slow HTTP/1.1 run leaves the in-flight HTTPS/HTTP/2 run intact, and that one session receives 404 for another session's status, events, and cancel routes. A separate same-session test verifies the per-session limit and cancellation isolation between two jobs.

The UI showed each execution ID, its own waiting countdown and progress, and the correct final 240/240 and 70/70 totals. Interval zero was rejected in the dashboard and disabled Execute. Browser console logs had no errors or warnings in the three result tabs. The browser pass did not cancel a live dashboard execution; cancellation isolation was verified by the Go integration tests.
