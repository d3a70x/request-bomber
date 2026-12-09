package benchmarks

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"request-bomber/internal/api"
	"request-bomber/internal/config"
	"request-bomber/internal/dns"
	"request-bomber/internal/executor"
	"request-bomber/internal/metrics"
)

func BenchmarkAPIExecutionWithoutStatusStream(b *testing.B) {
	benchmarkStatusStream(b, false)
}

func BenchmarkAPIExecutionWithSSEStatusStream(b *testing.B) {
	benchmarkStatusStream(b, true)
}

func benchmarkStatusStream(b *testing.B, connected bool) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer target.Close()
	limits := config.DefaultLimits()
	engine := &executor.Executor{Limits: limits, Cache: dns.NewCache(limits.DNSCacheTTL, nil)}
	auth, err := api.NewAuthManager("benchmark", "benchmark-password", false)
	if err != nil {
		b.Fatal(err)
	}
	application := &api.Server{Executor: engine, Auth: auth}
	uiServer := httptest.NewServer(application.Handler())
	defer func() {
		application.Shutdown()
		uiServer.Close()
	}()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	page, err := client.Get(uiServer.URL + "/login")
	if err != nil {
		b.Fatal(err)
	}
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	_, csrfTail, ok := strings.Cut(string(pageBody), `name="csrf-token" content="`)
	if !ok {
		b.Fatal("login page has no CSRF token")
	}
	loginCSRF, _, _ := strings.Cut(csrfTail, `"`)
	loginBody, _ := json.Marshal(map[string]string{"username": "benchmark", "password": "benchmark-password"})
	login, _ := http.NewRequest(http.MethodPost, uiServer.URL+"/api/v1/login", bytes.NewReader(loginBody))
	login.Header.Set("Content-Type", "application/json")
	login.Header.Set("X-CSRF-Token", loginCSRF)
	login.Header.Set("Origin", uiServer.URL)
	loginResponse, err := client.Do(login)
	if err != nil {
		b.Fatal(err)
	}
	loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		b.Fatalf("login status=%d", loginResponse.StatusCode)
	}
	dashboard, err := client.Get(uiServer.URL + "/")
	if err != nil {
		b.Fatal(err)
	}
	dashboardBody, _ := io.ReadAll(dashboard.Body)
	dashboard.Body.Close()
	_, csrfTail, ok = strings.Cut(string(dashboardBody), `name="csrf-token" content="`)
	if !ok {
		b.Fatal("dashboard has no CSRF token")
	}
	csrf, _, _ := strings.Cut(csrfTail, `"`)
	options := executor.Options{Curl: "curl " + target.URL, WarmupDelayMS: intPointerBench(0), IntervalMS: intPointerBench(10), DurationMS: intPointerBench(100), ParallelRequests: intPointerBench(4)}
	payload, _ := json.Marshal(options)
	var jitterTotal int64
	var maxJitterTotal int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		request, _ := http.NewRequest(http.MethodPost, uiServer.URL+"/api/v1/execute", bytes.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Origin", uiServer.URL)
		var report *metrics.Report
		if connected {
			request.Header.Set("Prefer", "respond-async")
			response, requestErr := client.Do(request)
			if requestErr != nil {
				b.Fatal(requestErr)
			}
			var started struct {
				EventsURL string `json:"events_url"`
			}
			if err := json.NewDecoder(response.Body).Decode(&started); err != nil {
				response.Body.Close()
				b.Fatal(err)
			}
			response.Body.Close()
			stream, err := client.Get(uiServer.URL + started.EventsURL)
			if err != nil {
				b.Fatal(err)
			}
			scanner := bufio.NewScanner(stream.Body)
			scanner.Buffer(make([]byte, 4096), 1<<20)
			for scanner.Scan() {
				line := scanner.Text()
				if !strings.HasPrefix(line, "data: ") {
					continue
				}
				var update struct {
					Phase  string          `json:"phase"`
					Report *metrics.Report `json:"report"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &update); err != nil {
					stream.Body.Close()
					b.Fatal(err)
				}
				if update.Phase == "completed" {
					report = update.Report
					break
				}
				if update.Phase == "failed" || update.Phase == "cancelled" {
					stream.Body.Close()
					b.Fatalf("run ended in %s", update.Phase)
				}
			}
			stream.Body.Close()
			if err := scanner.Err(); err != nil {
				b.Fatal(err)
			}
		} else {
			request.Header.Set("Prefer", "respond-sync")
			response, requestErr := client.Do(request)
			if requestErr != nil {
				b.Fatal(requestErr)
			}
			if response.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				b.Fatalf("execute status=%d body=%s", response.StatusCode, body)
			}
			if err := json.NewDecoder(response.Body).Decode(&report); err != nil {
				response.Body.Close()
				b.Fatal(err)
			}
			response.Body.Close()
		}
		if report == nil {
			b.Fatal("execution returned no report")
		}
		jitterTotal += int64(report.Summary.AverageDispatchJitter)
		maxJitterTotal += int64(report.Summary.MaxDispatchJitter)
	}
	b.StopTimer()
	b.ReportMetric(float64(jitterTotal)/float64(b.N), "avg-dispatch-jitter-ns/op")
	b.ReportMetric(float64(maxJitterTotal)/float64(b.N), "max-dispatch-jitter-ns/op")
	b.ReportMetric(10, "batches/op")
	b.ReportMetric(float64(4), "requests/batch")
	b.ReportMetric(10, "interval-ms")
}

func intPointerBench(value int) *int { return &value }
