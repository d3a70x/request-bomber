# Low latency HTTP request engine

A bounded Go REST service that parses a supported cURL command into a native
`net/http` request, resolves and authorizes its destination, prepares TCP/TLS
connections, waits for readiness, then schedules parallel request batches.
The command string is never passed to a shell. The same executable embeds a
small dark-mode web dashboard with administrator login, live run status, and
measured request results. Its HTML, CSS, and vanilla JavaScript are embedded
with `go:embed`; there is no frontend build step or external CDN.

## Run locally

Requirements: Go 1.24 or later.

```bash
go mod tidy
go run ./cmd/testserver
```

The test server binds to `127.0.0.1:8090` (HTTP) and `127.0.0.1:8443` (HTTPS
with HTTP/1.1 and HTTP/2). It creates a development certificate and prints its
path. In another terminal, trust that certificate for the local HTTPS target.
Set `TEST_CERT` to the PEM path printed by the test server:

```bash
export TEST_CERT=/path/from/startup-log/localhost-cert.pem
go run ./cmd/server --ca-file "$TEST_CERT"
```

The service binds to `127.0.0.1:8080`. Open the dashboard at
<http://127.0.0.1:8080/> and sign in with the administrator credential supplied
for this project. The stored default password is a PBKDF2-SHA256 hash; it is
not included as plaintext in the source or frontend. Set credentials before
startup to override them:

```bash
export REQUEST_ENGINE_ADMIN_USERNAME=admin
export REQUEST_ENGINE_ADMIN_PASSWORD='choose-a-local-password'
go run ./cmd/server --ca-file "$TEST_CERT"
```

The session cookie is HttpOnly and SameSite Strict. HTTPS requests receive a
Secure cookie automatically. To serve the UI over HTTPS directly, pass both
`--tls-cert` and `--tls-key`; if TLS terminates at a trusted local reverse
proxy, set `REQUEST_ENGINE_COOKIE_SECURE=true`. The default bind address stays
loopback. By default, only `localhost`, `127.0.0.1`, and `::1` are authorized
as request destinations. The test server exposes `GET /stats` and `POST /reset`
for request timestamps, HTTP protocol, TCP connection counts, TLS handshakes,
and maximum concurrent requests.

Paste a full multiline cURL command into the dashboard and press **Execute**.
For example, use `curl http://127.0.0.1:8090/echo` for HTTP/1.1 or
`curl --http2 https://127.0.0.1:8443/echo` for HTTP/2. For the HTTPS test
server, start the service with `--ca-file` pointing to the certificate printed
by `cmd/testserver`; normal certificate verification remains enabled.

## Docker Compose

Docker Compose starts the request engine and publishes the dashboard on the
host's loopback interface. The local HTTP/HTTPS testserver is available in
the native Go setup described above.

```bash
export REQUEST_ENGINE_ADMIN_PASSWORD='choose-a-local-password'
docker compose up --build
```

Set `REQUEST_ENGINE_ALLOWED_HOSTS` to the exact comma-separated destination
hostnames you need. Docker Compose passes this setting into the container; if it
is unset, only localhost destinations are authorized. Restart the service after
changing it.

Run the stack in the background and follow the API logs with:

```bash
docker compose up --build -d
docker compose ps
docker compose logs -f request-engine
```

For a one-off attached engine container, use `docker compose run` with service
ports enabled so the dashboard is reachable from the host:

```bash
docker compose run --build --rm --service-ports request-engine
```

Use either `up` or `run` for the engine; don’t start both at once because both
claim host port 8080.

Open <http://127.0.0.1:8080/> and sign in as `admin` with the password you set.
If port 8080 is busy, start with `REQUEST_ENGINE_HOST_PORT=18080 docker compose up --build` and open <http://127.0.0.1:18080/>.
Set `REQUEST_ENGINE_ADMIN_USERNAME` to change the username. Loopback addresses
in dashboard cURL commands resolve inside the engine container. Stop the stack
with `docker compose down`.

## API

`POST /api/v1/execute` accepts one JSON object after session authentication and
a valid `X-CSRF-Token` header:

```json
{
  "curl": "curl 'http://127.0.0.1:8090/api/test' -H 'Content-Type: application/json' -X POST -d '{\"test\":true}'",
  "warmup_delay_ms": 5000,
  "interval_ms": 300,
  "duration_ms": 7000,
  "parallel_requests": 10,
  "completion_timeout_ms": 30000
}
```

The endpoint returns `202 Accepted` promptly with an execution ID and links to
`GET /api/v1/executions/{id}`, `GET /api/v1/executions/{id}/events` (Server-Sent
Events), and `POST /api/v1/executions/{id}/cancel`. The status response includes
the selected configuration, current phase and request counts, and the final
report after completion. The dashboard exposes the interval and requests per
batch fields; their defaults are 300 ms and 10 requests. Its expected request
count updates before each run. Batch count is `ceil(duration_ms / interval_ms)`
because the first batch is scheduled at time zero. With the fixed 7,000 ms
window, defaults produce 24 batches and 240 requests.

Each accepted run has a copied, validated execution plan. The initial HTTP
request does not own its lifetime; the run has an independent context,
connection provider, transport, scheduler, progress state, metrics, and SSE
queue. The one-slot event queue coalesces progress signals, and request workers
update atomic counters without waiting for browser writes. For compatibility,
`Prefer: respond-sync` requests the older synchronous JSON report response.
Legacy event, result, and cancel aliases remain available at
`/api/v1/events/{id}`, `/api/v1/results/{id}`, and `/api/v1/cancel/{id}`.

Defaults are 5000 ms readiness wait, 300 ms batch interval, 7000 ms scheduling
window, 10 requests per batch, and a 30 second completion grace period. With
those settings the scheduler plans batches at T=0 through T=6900 ms. A batch
missed by at least one whole interval is recorded as missed and skipped; the
scheduler does not issue a catch-up burst. Bounded queue or completion-timeout
failures are included in the report. The API also accepts omitted scheduling
fields and supplies these defaults; explicitly supplied zero, negative,
malformed, or out-of-range values are rejected before acceptance.

Supported cURL options include URL, `-X`, `-H`, `-b` cookie pairs, `-u`, `-d`,
`--data-raw`, `--data-binary`, `--data-urlencode`, `-F` text fields, `-G`, `-A`,
`-e`, `--max-time`, `--connect-timeout`, `--max-redirs`, `-L`, `--compressed`,
`--http1.1`, and `--http2`. File uploads, cookie files, proxies, insecure TLS,
cleartext HTTP/2 (h2c), and unknown options return explicit errors. cURL
substitutions, pipes, and shell syntax are treated as input text and never run.
Multiline commands with ordinary line breaks and shell-style backslash line
continuations are accepted, including pasted CRLF continuations.

## Authorization and limits

Login attempts are limited to five per remote address in 15 minutes. Login and
state-changing API requests validate CSRF tokens and same-origin requests.
Administrator username and password can be set with
`REQUEST_ENGINE_ADMIN_USERNAME` and `REQUEST_ENGINE_ADMIN_PASSWORD`; an
overridden password is PBKDF2-SHA256 hashed at process startup.

The server listens on loopback by default. The destination hostname must match
an exact allowlist entry. Add public destinations with `--allowed-hosts` or
`REQUEST_ENGINE_ALLOWED_HOSTS`; every redirect is checked again. DNS results
are cached for 60 seconds by default, and every address must be public or fall
inside an explicitly configured CIDR. Loopback is allowed by default for the
local test server; private and link-local addresses require `--allowed-cidrs`
or `REQUEST_ENGINE_ALLOWED_CIDRS` in addition to host authorization.

The server caps request bodies at 1 MiB, total active executions at 8, active
executions per authenticated session at 2, request concurrency per execution
at 64, total planned requests per execution at 10,000, and the average request
rate per execution at 1,000 requests/second. Batch intervals must be at least
10 ms and scheduling windows at most 60 seconds by default. Per-execution rate
limits apply independently; the global and per-session active-run caps bound
aggregate preparation, scheduling, and network resource use. The limits can be
tightened or raised with server flags, including
`--max-concurrency`, `--max-requests`, `--max-request-rate`, `--min-interval`,
`--max-duration`, `--max-body-bytes`, `--max-active-executions`, and
`--max-active-executions-per-session`. Per-session limits apply to the session
cookie, so two separately authenticated sessions using the same administrator
credentials have independent quotas. Completed execution records are retained
in memory for up to 10 minutes, with a hard limit of 128 records; when full, the
oldest completed record is evicted. Active executions are never evicted.

Use an exact host allowlist for authorized public targets:

```bash
go run ./cmd/server --allowed-hosts=approved.example.test
```

Use an explicit CIDR as well when an authorized lab destination resolves to a
private address:

```bash
go run ./cmd/server --allowed-hosts=lab.example.test --allowed-cidrs=10.24.0.0/16
```

Do not bind the service to a public interface without putting it behind an
appropriate access control layer.

## Design and measurement

1. The parser tokenizes quotes and backslashes itself; it does not use a shell.
2. The exact destination host is authorized, resolved through a concurrency
   safe TTL cache, and each returned IP is checked before connection.
3. TCP connections (and verified TLS/ALPN handshakes for HTTPS) are established
   before the readiness delay. Custom `DialContext` and `DialTLSContext` hooks
   pass those sockets into `net/http`, where they become standard pooled
   connections. A manually opened socket alone would not enter that pool.
4. HTTP/1.1 prepares one connection per configured batch concurrency. HTTPS
   auto/HTTP/2 first prepares one TLS connection; if ALPN chooses HTTP/1.1, it
   prepares the remaining connections. HTTP/2 multiplexing and stream limits
   are handled by Go's transport. Go does not expose the server's negotiated
   stream limit as a public client setting.
5. A fixed worker pool consumes a bounded queue. Absolute deadlines use Go's
   monotonic clock. Per-request `httptrace` records connection reuse, write
   completion, and first response byte. The DNS/TCP/TLS provider records the
   preparation and runtime connection costs.

Response durations and jitter in JSON are integer nanoseconds (`*_ns` fields);
event timestamps are RFC 3339 timestamps. `dispatched_at` is a client-side
timestamp immediately before `Client.Do`; `write_completed_at` and
`first_response_byte_at` are separate local events. The engine cannot know the
exact remote arrival time without destination-side instrumentation. The test
server records handler arrival times for local comparisons.

## Tests and benchmarks

```bash
go fmt ./...
go mod tidy
go vet ./...
go test ./...
go test -race ./...
go test -count=10 ./...
go test -bench=. -benchmem ./...
go run ./cmd/bench --requests=100 --concurrency=10 --interval=10ms
```

The cold/warm benchmark suite covers HTTP/1.1 and HTTPS HTTP/1.1/HTTP/2. Cold
mode starts a fresh transport and establishes a connection in the timed
operation. Warm mode resolves/prepares a connection before timing the request.
The Go benchmarks report elapsed ns/op, B/op, allocs/op, reuse percentage, and
new connections per operation. `BenchmarkExecutionConcurrency` compares one
execution with two concurrent executions against a local HTTP/1.1 test server;
it reports dispatch jitter, missed batches and dispatch accuracy, connection
reuse, P50/P95/P99 latency, process CPU, heap deltas, goroutine deltas, and peak
open connections. `cmd/bench` compares cold and warm modes across HTTP/1.1,
HTTPS/HTTP/1.1, and HTTPS/HTTP/2 and reports first request latency, P50/P95/P99,
dispatch jitter, DNS/TCP/TLS preparation cost, connection reuse, CPU time, and
allocated bytes. CPU and allocation totals are process-wide and include the
in-process test server. These are measurements of this local setup, not a
prediction of remote network performance. See
[`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)
for the measured output from this workspace, including the observed
single-versus-concurrent trade-offs.


## Known limits

- HTTP/2 support is TLS ALPN only; h2c is rejected explicitly.
- Go controls HTTP/2 stream scheduling internally. A destination with a low
  stream limit may cause extra connections during the execution window; those
  are counted.
- A destination can close an idle prepared socket during the readiness wait.
  The engine does not send a probe request, since that would violate the no
  application request preparation phase. A stale connection is surfaced as a
  request failure or transport retry and any replacement dial is counted.
- The cURL grammar is intentionally limited to the documented options. File
  upload and proxy semantics are not implemented.
- The concurrency benchmark's resource samples are process-wide and include the
  local test server. Heap peak is sampled at 1 ms intervals, so very brief
  allocations can be missed; CPU use is user plus system CPU on Linux and Go
  runtime user CPU on other platforms.
