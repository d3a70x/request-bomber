package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"request-bomber/internal/config"
	"request-bomber/internal/dns"
	"request-bomber/internal/executor"
)

type testApp struct {
	server *httptest.Server
	client *http.Client
	csrf   string
	app    *Server
}

func newTestApp(t *testing.T, tlsMode bool) (*testApp, *http.Cookie) {
	t.Helper()
	limits := config.DefaultLimits()
	engine := &executor.Executor{Limits: limits, Cache: dns.NewCache(limits.DNSCacheTTL, nil)}
	auth, err := NewAuthManager("operator", "correct-test-password", false)
	if err != nil {
		t.Fatal(err)
	}
	app := &Server{Executor: engine, Auth: auth}
	handler := app.Handler()
	var server *httptest.Server
	if tlsMode {
		server = httptest.NewTLSServer(handler)
	} else {
		server = httptest.NewServer(handler)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if tlsMode {
		client.Transport = server.Client().Transport
	}
	state := &testApp{server: server, client: client, app: app}
	loginPage, err := client.Get(server.URL + "/login")
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	page, _ := io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	loginCSRF := csrfFromPage(string(page))
	loginBody, _ := json.Marshal(map[string]string{"username": "operator", "password": "correct-test-password"})
	loginRequest, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/login", bytes.NewReader(loginBody))
	loginRequest.Header.Set("Content-Type", "application/json")
	loginRequest.Header.Set("X-CSRF-Token", loginCSRF)
	loginRequest.Header.Set("Origin", server.URL)
	loginResponse, err := client.Do(loginRequest)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	defer loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(loginResponse.Body)
		server.Close()
		t.Fatalf("login status=%d body=%s", loginResponse.StatusCode, body)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range loginResponse.Cookies() {
		if cookie.Name == sessionCookieName {
			copy := *cookie
			sessionCookie = &copy
		}
	}
	dashboard, err := client.Get(server.URL + "/")
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	dashboardBody, _ := io.ReadAll(dashboard.Body)
	dashboard.Body.Close()
	if dashboard.StatusCode != http.StatusOK {
		server.Close()
		t.Fatalf("dashboard status=%d body=%s", dashboard.StatusCode, dashboardBody)
	}
	state.csrf = csrfFromPage(string(dashboardBody))
	return state, sessionCookie
}

func (a *testApp) close() { a.server.Close() }

func newTestSession(t *testing.T, server *httptest.Server) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if strings.HasPrefix(server.URL, "https://") {
		client.Transport = server.Client().Transport
	}
	page, err := client.Get(server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	loginBody, _ := json.Marshal(map[string]string{"username": "operator", "password": "correct-test-password"})
	login, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/login", bytes.NewReader(loginBody))
	login.Header.Set("Content-Type", "application/json")
	login.Header.Set("X-CSRF-Token", csrfFromPage(string(pageBody)))
	login.Header.Set("Origin", server.URL)
	response, err := client.Do(login)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("test session login status=%d", response.StatusCode)
	}
	dashboard, err := client.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	dashboardBody, _ := io.ReadAll(dashboard.Body)
	dashboard.Body.Close()
	if dashboard.StatusCode != http.StatusOK {
		t.Fatalf("test session dashboard status=%d", dashboard.StatusCode)
	}
	return client, csrfFromPage(string(dashboardBody))
}

type startedExecution struct {
	ID        string                   `json:"id"`
	Execution string                   `json:"execution_id"`
	EventsURL string                   `json:"events_url"`
	StatusURL string                   `json:"status_url"`
	CancelURL string                   `json:"cancel_url"`
	Config    executor.ExecutionConfig `json:"config"`
}

func startTestExecution(t *testing.T, state *testApp, client *http.Client, csrf string, options executor.Options) startedExecution {
	t.Helper()
	startedAt := time.Now()
	response := postExecution(t, state, client, csrf, options, "respond-async")
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("start execution status=%d body=%s", response.StatusCode, body)
	}
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		t.Fatalf("execute endpoint blocked for %s", elapsed)
	}
	var started startedExecution
	if err := json.NewDecoder(response.Body).Decode(&started); err != nil {
		t.Fatal(err)
	}
	if started.ID == "" || started.ID != started.Execution || started.EventsURL == "" || started.StatusURL == "" || started.CancelURL == "" {
		t.Fatalf("incomplete execution response: %#v", started)
	}
	return started
}

func postExecution(t *testing.T, state *testApp, client *http.Client, csrf string, options executor.Options, prefer string) *http.Response {
	t.Helper()
	body, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodPost, state.server.URL+"/api/v1/execute", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Origin", state.server.URL)
	if prefer != "" {
		request.Header.Set("Prefer", prefer)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func readFinalUpdate(t *testing.T, client *http.Client, baseURL, eventsURL string) runUpdate {
	t.Helper()
	response, err := client.Get(baseURL + eventsURL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("events status=%d body=%s", response.StatusCode, body)
	}
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var update runUpdate
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &update); err != nil {
			t.Fatal(err)
		}
		if update.Phase == "completed" || update.Phase == "failed" || update.Phase == "cancelled" {
			return update
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatal("execution events ended without a terminal update")
	return runUpdate{}
}

func requestWithSession(t *testing.T, client *http.Client, baseURL, method, path, csrf, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, baseURL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", baseURL)
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestUnauthenticatedDashboardAndExecutionAreProtected(t *testing.T) {
	limits := config.DefaultLimits()
	app := (&Server{Executor: &executor.Executor{Limits: limits, Cache: dns.NewCache(limits.DNSCacheTTL, nil)}}).Handler()
	server := httptest.NewServer(app)
	defer server.Close()
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

	response, err := client.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/login" {
		t.Fatalf("dashboard status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}

	response, err = client.Post(server.URL+"/api/v1/execute", "application/json", strings.NewReader(`{"curl":"curl http://127.0.0.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "authentication required") {
		t.Fatalf("execute status=%d body=%s", response.StatusCode, body)
	}
	response, err = client.Get(server.URL + "/api/v1/events/forged")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SSE without session status=%d", response.StatusCode)
	}
}

func TestDynamicConfigurationIsValidatedAndSnapshottedByDefaultAsyncAPI(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer target.Close()
	state, _ := newTestApp(t, false)
	defer state.close()
	interval, parallel := 500, 5
	options := executor.Options{Curl: "curl " + target.URL, IntervalMS: &interval, ParallelRequests: &parallel}
	startedAt := time.Now()
	response := postExecution(t, state, state.client, state.csrf, options, "")
	if response.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("default execute status=%d body=%s", response.StatusCode, body)
	}
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		response.Body.Close()
		t.Fatalf("default execute blocked for %s", elapsed)
	}
	var started startedExecution
	if err := json.NewDecoder(response.Body).Decode(&started); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	want := executor.ExecutionConfig{WarmupDelayMS: 5000, IntervalMS: 500, DurationMS: 7000, ParallelRequests: 5, BatchCount: 14, PlannedRequests: 70}
	if started.Config != want || !strings.HasPrefix(started.EventsURL, "/api/v1/executions/") || !strings.HasSuffix(started.EventsURL, "/events") {
		t.Fatalf("accepted configuration=%#v response=%#v", started.Config, started)
	}
	statusResponse, err := state.client.Get(state.server.URL + started.StatusURL)
	if err != nil {
		t.Fatal(err)
	}
	var status executionStatus
	if err := json.NewDecoder(statusResponse.Body).Decode(&status); err != nil {
		statusResponse.Body.Close()
		t.Fatal(err)
	}
	statusResponse.Body.Close()
	if status.ID != started.ID || status.Config != want || status.TotalRequests != 70 {
		t.Fatalf("execution status=%#v", status)
	}
	cancel := apiRequest(t, state, http.MethodPost, "/api/v1/executions/"+started.ID+"/cancel", state.csrf, "")
	cancel.Body.Close()
	if cancel.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel status=%d", cancel.StatusCode)
	}
	final := readFinalUpdate(t, state.client, state.server.URL, started.EventsURL)
	if final.Phase != "cancelled" || final.Config != want {
		t.Fatalf("cancel event=%#v", final)
	}

	for _, raw := range []string{
		`{"curl":"curl http://127.0.0.1","interval_ms":0,"parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":-1,"parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":60001,"parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":300,"parallel_requests":0}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":300,"parallel_requests":65}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":300.5,"parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":"300","parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":null,"parallel_requests":1}`,
		`{"curl":"curl http://127.0.0.1","interval_ms":300,"parallel_requests":null}`,
	} {
		invalidResponse := apiRequest(t, state, http.MethodPost, "/api/v1/execute", state.csrf, raw)
		body, _ := io.ReadAll(invalidResponse.Body)
		invalidResponse.Body.Close()
		if invalidResponse.StatusCode != http.StatusBadRequest {
			t.Errorf("invalid configuration status=%d body=%s for %s", invalidResponse.StatusCode, body, raw)
		}
	}
	if active, _ := state.app.Manager.ActiveCounts(); active != 0 {
		t.Fatalf("invalid/cancelled executions leaked active admission slots: %d", active)
	}
}

func TestDashboardDefaultsMatchRequestedSchedule(t *testing.T) {
	data := makeDashboardData("csrf", config.DefaultLimits())
	if data.DefaultIntervalMS != 300 || data.DefaultParallelRequests != 10 || data.DefaultExpectedRequests != 240 {
		t.Fatalf("dashboard defaults interval=%d parallel=%d expected=%d", data.DefaultIntervalMS, data.DefaultParallelRequests, data.DefaultExpectedRequests)
	}
}

func TestLoginSessionCSRFLogoutAndDestinationValidation(t *testing.T) {
	state, sessionCookie := newTestApp(t, false)
	defer state.close()
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Secure {
		t.Fatalf("unexpected HTTP session cookie attributes: %#v", sessionCookie)
	}
	if strings.Contains(sessionCookie.Value, "correct-test-password") {
		t.Fatal("session cookie contains the password")
	}

	request, _ := http.NewRequest(http.MethodPost, state.server.URL+"/api/v1/execute", strings.NewReader(`{"curl":"curl https://example.com/","warmup_delay_ms":0,"duration_ms":1,"interval_ms":10,"parallel_requests":1}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", state.csrf)
	request.Header.Set("Origin", state.server.URL)
	request.Header.Set("Prefer", "respond-sync")
	response, err := state.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusBadRequest {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("unauthorized target status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()

	response = apiRequest(t, state, http.MethodPost, "/api/v1/execute", "", `{"curl":"curl https://example.com/"}`)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("request without CSRF status=%d", response.StatusCode)
	}

	response = apiRequest(t, state, http.MethodPost, "/api/v1/logout", state.csrf, "")
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", response.StatusCode)
	}
	state.client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err = state.client.Get(state.server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("dashboard after logout status=%d", response.StatusCode)
	}
	response, err = state.client.Post(state.server.URL+"/api/v1/execute", "application/json", strings.NewReader(`{"curl":"curl http://127.0.0.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("execute after logout status=%d", response.StatusCode)
	}
}

func TestLoginRejectsInvalidCredentialsAndCrossOrigin(t *testing.T) {
	limits := config.DefaultLimits()
	auth, err := NewAuthManager("operator", "correct-test-password", false)
	if err != nil {
		t.Fatal(err)
	}
	application := &Server{Executor: &executor.Executor{Limits: limits, Cache: dns.NewCache(limits.DNSCacheTTL, nil)}, Auth: auth}
	server := httptest.NewServer(application.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginPage, err := client.Get(server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	token := csrfFromPage(string(body))

	badCredentials, _ := json.Marshal(map[string]string{"username": "operator", "password": "wrong"})
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/login", bytes.NewReader(badCredentials))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", token)
	request.Header.Set("Origin", "https://attacker.example")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login status=%d", response.StatusCode)
	}

	request, _ = http.NewRequest(http.MethodPost, server.URL+"/api/v1/login", bytes.NewReader(badCredentials))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", token)
	request.Header.Set("Origin", server.URL)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid credentials status=%d", response.StatusCode)
	}
}

func TestLoginAttemptLimiter(t *testing.T) {
	auth, err := NewAuthManager("operator", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loginMaxAttempts; i++ {
		if !auth.allowLogin("127.0.0.1") {
			t.Fatalf("attempt %d unexpectedly limited", i+1)
		}
	}
	if auth.allowLogin("127.0.0.1") {
		t.Fatal("sixth attempt was not limited")
	}
	if !auth.allowLogin("127.0.0.2") {
		t.Fatal("rate limit leaked across remote addresses")
	}
}

func TestSecureSessionCookiesOnHTTPS(t *testing.T) {
	state, sessionCookie := newTestApp(t, true)
	defer state.close()
	if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected HTTPS session cookie attributes: %#v", sessionCookie)
	}
	for _, cookie := range state.client.Jar.Cookies(mustURL(t, state.server.URL)) {
		if cookie.Name == sessionCookieName {
			return
		}
	}
	// Secure cookies are intentionally not returned by the cookie jar for HTTP;
	// the TLS test request above already validated that the session worked.
}

func TestAsyncExecutionStreamsMeasuredResult(t *testing.T) {
	var count atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	state, _ := newTestApp(t, false)
	defer state.close()
	options := executor.Options{Curl: "curl " + target.URL, WarmupDelayMS: intPointer(0), IntervalMS: intPointer(10), DurationMS: intPointer(20), ParallelRequests: intPointer(2)}
	body, _ := json.Marshal(options)
	request, _ := http.NewRequest(http.MethodPost, state.server.URL+"/api/v1/execute", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Prefer", "respond-async")
	request.Header.Set("X-CSRF-Token", state.csrf)
	request.Header.Set("Origin", state.server.URL)
	response, err := state.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var started struct {
		ID        string `json:"id"`
		EventsURL string `json:"events_url"`
	}
	if err := json.NewDecoder(response.Body).Decode(&started); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted || started.ID == "" {
		t.Fatalf("start status=%d response=%#v", response.StatusCode, started)
	}
	events, err := state.client.Get(state.server.URL + started.EventsURL)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	if events.StatusCode != http.StatusOK || events.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events status=%d content-type=%q", events.StatusCode, events.Header.Get("Content-Type"))
	}
	var final runUpdate
	scanner := bufio.NewScanner(events.Body)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var update runUpdate
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &update); err != nil {
			t.Fatal(err)
		}
		if update.Phase == "executing" && update.Completed > 0 {
			// Confirm that intermediate worker progress really reaches the stream.
			if update.Total != 4 {
				t.Fatalf("stream total=%d, want 4", update.Total)
			}
		}
		if update.Phase == "completed" || update.Phase == "failed" || update.Phase == "cancelled" {
			final = update
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if final.Phase != "completed" || final.Report == nil {
		t.Fatalf("terminal update: %#v", final)
	}
	if count.Load() != 4 || final.Report.Summary.SuccessfulRequests != 4 || final.Report.Summary.TotalRequests != 4 {
		t.Fatalf("server received=%d report=%#v", count.Load(), final.Report.Summary)
	}
	if final.Completed != 4 || final.Total != 4 {
		t.Fatalf("terminal progress completed=%d total=%d", final.Completed, final.Total)
	}
}

func TestAsyncCancellationIsStreamed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer target.Close()
	state, _ := newTestApp(t, false)
	defer state.close()
	options := executor.Options{Curl: "curl " + target.URL, WarmupDelayMS: intPointer(5000), IntervalMS: intPointer(10), DurationMS: intPointer(10), ParallelRequests: intPointer(1)}
	body, _ := json.Marshal(options)
	request, _ := http.NewRequest(http.MethodPost, state.server.URL+"/api/v1/execute", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Prefer", "respond-async")
	request.Header.Set("X-CSRF-Token", state.csrf)
	request.Header.Set("Origin", state.server.URL)
	response, err := state.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&started); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	response = apiRequest(t, state, http.MethodPost, "/api/v1/cancel/"+started.ID, state.csrf, "")
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("cancel status=%d", response.StatusCode)
	}
	events, err := state.client.Get(state.server.URL + "/api/v1/events/" + started.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	scanner := bufio.NewScanner(events.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var update runUpdate
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &update); err != nil {
			t.Fatal(err)
		}
		if update.Phase == "cancelled" {
			return
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	t.Fatal("cancelled terminal phase was not streamed")
}

func TestInvalidCurlRejectedBeforeAsyncAcceptance(t *testing.T) {
	state, _ := newTestApp(t, false)
	defer state.close()
	request, _ := http.NewRequest(http.MethodPost, state.server.URL+"/api/v1/execute", strings.NewReader(`{"curl":"curl --unsupported-option http://127.0.0.1","warmup_delay_ms":0,"interval_ms":10,"duration_ms":10,"parallel_requests":1}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Prefer", "respond-async")
	request.Header.Set("Origin", state.server.URL)
	request.Header.Set("X-CSRF-Token", state.csrf)
	response, err := state.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "unsupported curl option") {
		t.Fatalf("invalid cURL status=%d body=%s", response.StatusCode, body)
	}
}

func TestConcurrentExecutionsIsolateSessionsBodiesHeadersAndProtocols(t *testing.T) {
	type observedRequest struct {
		owner, body, protocol string
	}
	var observedMu sync.Mutex
	var observed []observedRequest
	aStarted := make(chan struct{}, 1)
	bStarted := make(chan struct{}, 1)
	makeHandler := func(expectedOwner string, delay time.Duration) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			owner := r.Header.Get("X-Execution-ID")
			observedMu.Lock()
			observed = append(observed, observedRequest{owner: owner, body: string(body), protocol: r.Proto})
			observedMu.Unlock()
			if owner == expectedOwner && expectedOwner == "A" {
				select {
				case aStarted <- struct{}{}:
				default:
				}
			}
			if owner == expectedOwner && expectedOwner == "B" {
				select {
				case bStarted <- struct{}{}:
				default:
				}
			}
			if delay > 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
	httpTarget := httptest.NewServer(makeHandler("A", 300*time.Millisecond))
	defer httpTarget.Close()
	tlsTarget := httptest.NewUnstartedServer(makeHandler("B", 350*time.Millisecond))
	tlsTarget.EnableHTTP2 = true
	tlsTarget.StartTLS()
	defer tlsTarget.Close()

	state, _ := newTestApp(t, false)
	defer state.close()
	clientB, csrfB := newTestSession(t, state.server)
	roots := x509.NewCertPool()
	roots.AddCert(tlsTarget.Certificate())
	state.app.Executor.TLSRootCAs = roots

	intervalA, durationA, parallelA := 20, 500, 1
	optionsA := executor.Options{Curl: "curl --http1.1 -X POST -H 'X-Execution-ID: A' -d 'body-A' " + httpTarget.URL + "/slow", WarmupDelayMS: intPointer(0), IntervalMS: &intervalA, DurationMS: &durationA, ParallelRequests: &parallelA}
	startA := startTestExecution(t, state, state.client, state.csrf, optionsA)
	select {
	case <-aStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/1.1 execution did not reach its target")
	}
	intervalB, durationB, parallelB := 10, 40, 1
	optionsB := executor.Options{Curl: "curl --http2 -X POST -H 'X-Execution-ID: B' -d 'body-B' " + tlsTarget.URL + "/fast", WarmupDelayMS: intPointer(0), IntervalMS: &intervalB, DurationMS: &durationB, ParallelRequests: &parallelB}
	startB := startTestExecution(t, state, clientB, csrfB, optionsB)
	if startA.ID == startB.ID {
		t.Fatal("concurrent executions reused an ID")
	}
	select {
	case <-bStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTPS/HTTP2 execution did not reach its target")
	}

	for _, path := range []struct{ method, suffix, csrf string }{
		{method: http.MethodGet, suffix: startA.StatusURL},
		{method: http.MethodGet, suffix: startA.EventsURL},
		{method: http.MethodPost, suffix: startA.CancelURL, csrf: csrfB},
	} {
		response, err := clientB.Do(func() *http.Request {
			req, _ := http.NewRequest(path.method, state.server.URL+path.suffix, nil)
			req.Header.Set("Origin", state.server.URL)
			if path.csrf != "" {
				req.Header.Set("X-CSRF-Token", path.csrf)
			}
			return req
		}())
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("session B %s %s returned %d for session A execution", path.method, path.suffix, response.StatusCode)
		}
	}

	statusResponse := apiRequest(t, state, http.MethodGet, startA.StatusURL, "", "")
	var statusA executionStatus
	if err := json.NewDecoder(statusResponse.Body).Decode(&statusA); err != nil {
		statusResponse.Body.Close()
		t.Fatal(err)
	}
	statusResponse.Body.Close()
	if statusA.Status != "running" || statusA.Config.IntervalMS != 20 || statusA.Config.ParallelRequests != 1 {
		t.Fatalf("session A was affected by session B: %#v", statusA)
	}
	statusBResponse, err := clientB.Get(state.server.URL + startB.StatusURL)
	if err != nil {
		t.Fatal(err)
	}
	var statusB executionStatus
	if err := json.NewDecoder(statusBResponse.Body).Decode(&statusB); err != nil {
		statusBResponse.Body.Close()
		t.Fatal(err)
	}
	statusBResponse.Body.Close()
	if statusB.Status != "running" {
		t.Fatalf("slow HTTPS/HTTP2 execution finished before cancellation isolation check: %#v", statusB)
	}
	cancelA := apiRequest(t, state, http.MethodPost, startA.CancelURL, state.csrf, "")
	cancelA.Body.Close()
	if cancelA.StatusCode != http.StatusAccepted {
		t.Fatalf("session A cancel status=%d", cancelA.StatusCode)
	}
	finalA := readFinalUpdate(t, state.client, state.server.URL, startA.EventsURL)
	if finalA.Phase != "cancelled" || finalA.Config.IntervalMS != 20 {
		t.Fatalf("session A cancellation=%#v", finalA)
	}
	finalB := readFinalUpdate(t, clientB, state.server.URL, startB.EventsURL)
	if finalB.Phase != "completed" || finalB.Report == nil || finalB.Report.Summary.TotalRequests != 4 || finalB.Report.Summary.SuccessfulRequests != 4 || finalB.Config.ParallelRequests != 1 || finalB.Config.IntervalMS != 10 {
		t.Fatalf("session B was affected by cancelling session A: %#v", finalB)
	}

	shortInterval, shortDuration, shortParallel, shortWarmup := 10, 20, 1, 1000
	optionsA2 := executor.Options{Curl: "curl --http1.1 " + httpTarget.URL + "/slow", WarmupDelayMS: &shortWarmup, IntervalMS: &shortInterval, DurationMS: &shortDuration, ParallelRequests: &shortParallel}
	optionsB2 := executor.Options{Curl: "curl --http2 " + tlsTarget.URL + "/slow", WarmupDelayMS: &shortWarmup, IntervalMS: &shortInterval, DurationMS: &shortDuration, ParallelRequests: &shortParallel}
	startA2 := startTestExecution(t, state, state.client, state.csrf, optionsA2)
	startB2 := startTestExecution(t, state, clientB, csrfB, optionsB2)
	cancelB2 := requestWithSession(t, clientB, state.server.URL, http.MethodPost, startB2.CancelURL, csrfB, "")
	cancelB2.Body.Close()
	if cancelB2.StatusCode != http.StatusAccepted {
		t.Fatalf("session B cancellation status=%d", cancelB2.StatusCode)
	}
	finalB2 := readFinalUpdate(t, clientB, state.server.URL, startB2.EventsURL)
	if finalB2.Phase != "cancelled" || finalB2.ID != startB2.ID {
		t.Fatalf("session B cancellation result=%#v", finalB2)
	}
	statusA2Response := apiRequest(t, state, http.MethodGet, startA2.StatusURL, "", "")
	var statusA2 executionStatus
	if err := json.NewDecoder(statusA2Response.Body).Decode(&statusA2); err != nil {
		statusA2Response.Body.Close()
		t.Fatal(err)
	}
	statusA2Response.Body.Close()
	if statusA2.Status == "cancelled" || statusA2.Status == "completed" || statusA2.Status == "failed" {
		t.Fatalf("cancelling session B also stopped session A: %#v", statusA2)
	}
	cancelA2 := apiRequest(t, state, http.MethodPost, startA2.CancelURL, state.csrf, "")
	cancelA2.Body.Close()
	if cancelA2.StatusCode != http.StatusAccepted {
		t.Fatalf("session A cleanup cancellation status=%d", cancelA2.StatusCode)
	}
	finalA2 := readFinalUpdate(t, state.client, state.server.URL, startA2.EventsURL)
	if finalA2.Phase != "cancelled" || finalA2.ID != startA2.ID {
		t.Fatalf("session A cleanup result=%#v", finalA2)
	}

	observedMu.Lock()
	defer observedMu.Unlock()
	countA, countB := 0, 0
	for _, request := range observed {
		switch request.owner {
		case "A":
			countA++
			if request.body != "body-A" || request.protocol != "HTTP/1.1" {
				t.Errorf("HTTP/1.1 request leaked or changed data: %#v", request)
			}
		case "B":
			countB++
			if request.body != "body-B" || request.protocol != "HTTP/2.0" {
				t.Errorf("HTTP/2 request leaked or changed data: %#v", request)
			}
		default:
			t.Errorf("unidentified request: %#v", request)
		}
	}
	if countA < 1 || countB != 4 {
		t.Fatalf("request counts A=%d B=%d", countA, countB)
	}
}

func TestSameSessionCanOwnTwoIndependentExecutions(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer target.Close()
	state, _ := newTestApp(t, false)
	defer state.close()
	interval, duration, parallel := 10, 20, 1
	options := executor.Options{Curl: "curl " + target.URL, WarmupDelayMS: intPointer(1000), IntervalMS: &interval, DurationMS: &duration, ParallelRequests: &parallel}
	first := startTestExecution(t, state, state.client, state.csrf, options)
	second := startTestExecution(t, state, state.client, state.csrf, options)
	if first.ID == second.ID {
		t.Fatal("two executions in one authenticated session shared an ID")
	}
	third := postExecution(t, state, state.client, state.csrf, options, "")
	third.Body.Close()
	if third.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third same-session execution status=%d, want 429", third.StatusCode)
	}
	response := apiRequest(t, state, http.MethodPost, first.CancelURL, state.csrf, "")
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("first execution cancel status=%d", response.StatusCode)
	}
	firstFinal := readFinalUpdate(t, state.client, state.server.URL, first.EventsURL)
	if firstFinal.Phase != "cancelled" || firstFinal.ID != first.ID {
		t.Fatalf("first execution final update=%#v", firstFinal)
	}
	secondStatusResponse := apiRequest(t, state, http.MethodGet, second.StatusURL, "", "")
	var secondStatus executionStatus
	if err := json.NewDecoder(secondStatusResponse.Body).Decode(&secondStatus); err != nil {
		secondStatusResponse.Body.Close()
		t.Fatal(err)
	}
	secondStatusResponse.Body.Close()
	if secondStatus.Status == "cancelled" || secondStatus.Status == "completed" || secondStatus.Status == "failed" {
		t.Fatalf("cancelling the first same-session execution stopped the second: %#v", secondStatus)
	}
	response = apiRequest(t, state, http.MethodPost, second.CancelURL, state.csrf, "")
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("second execution cancel status=%d", response.StatusCode)
	}
	secondFinal := readFinalUpdate(t, state.client, state.server.URL, second.EventsURL)
	if secondFinal.Phase != "cancelled" || secondFinal.ID != second.ID {
		t.Fatalf("second execution final update=%#v", secondFinal)
	}
}

func apiRequest(t *testing.T, state *testApp, method, path, csrf, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, state.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", state.server.URL)
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := state.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func csrfFromPage(page string) string {
	_, tail, ok := strings.Cut(page, `name="csrf-token" content="`)
	if !ok {
		return ""
	}
	token, _, _ := strings.Cut(tail, `"`)
	return token
}

func intPointer(value int) *int { return &value }

func mustURL(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
