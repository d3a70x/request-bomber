package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"request-bomber/internal/executor"
	"request-bomber/internal/metrics"
)

type Server struct {
	Executor                          *executor.Executor
	Auth                              *AuthManager
	Manager                           *ExecutionManager
	MaxConcurrentExecutions           int
	MaxConcurrentExecutionsPerSession int
	managerOnce                       sync.Once
}

type errorResponse struct {
	Error string `json:"error"`
}

type runUpdate struct {
	ID          string                   `json:"id"`
	Phase       string                   `json:"phase"`
	Message     string                   `json:"message"`
	Completed   int                      `json:"completed_requests"`
	Total       int                      `json:"total_requests"`
	RemainingMS int                      `json:"remaining_ms,omitempty"`
	Error       string                   `json:"error,omitempty"`
	Config      executor.ExecutionConfig `json:"config"`
	Report      *metrics.Report          `json:"report,omitempty"`
}

type asyncRun struct {
	id        string
	owner     [32]byte
	cancel    context.CancelFunc
	updates   chan struct{}
	latest    atomic.Pointer[runUpdate]
	report    atomic.Pointer[metrics.Report]
	finished  atomic.Int64
	completed atomic.Int64
	total     atomic.Int64
	executing atomic.Bool
	config    executor.ExecutionConfig
}

type executionStatus struct {
	ID                string                   `json:"id"`
	Status            string                   `json:"status"`
	Phase             string                   `json:"phase"`
	Message           string                   `json:"message"`
	CompletedRequests int                      `json:"completed_requests"`
	TotalRequests     int                      `json:"total_requests"`
	Config            executor.ExecutionConfig `json:"config"`
	Error             string                   `json:"error,omitempty"`
	Report            *metrics.Report          `json:"report,omitempty"`
}

func (s *Server) executionManager() *ExecutionManager {
	s.managerOnce.Do(func() {
		if s.Manager == nil {
			s.Manager = NewExecutionManager(s.MaxConcurrentExecutions, s.MaxConcurrentExecutionsPerSession)
		}
	})
	return s.Manager
}

func (s *Server) Handler() http.Handler {
	s.executionManager()
	if s.Auth == nil {
		s.Auth, _ = NewAuthManager("", "", false)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /assets/", webFiles())
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /api/v1/login", s.Auth.login)
	mux.HandleFunc("GET /", s.dashboard)
	mux.HandleFunc("POST /api/v1/logout", s.Auth.requireAPI(true, s.Auth.logout))
	mux.HandleFunc("POST /api/v1/execute", s.Auth.requireAPI(true, s.execute))
	mux.HandleFunc("GET /api/v1/executions/{id}", s.Auth.requireAPI(false, s.getExecution))
	mux.HandleFunc("GET /api/v1/executions/{id}/events", s.Auth.requireAPI(false, s.streamRun))
	mux.HandleFunc("POST /api/v1/executions/{id}/cancel", s.Auth.requireAPI(true, s.cancelRun))
	// Legacy aliases remain available for clients from earlier releases.
	mux.HandleFunc("GET /api/v1/events/{id}", s.Auth.requireAPI(false, s.streamRun))
	mux.HandleFunc("GET /api/v1/results/{id}", s.Auth.requireAPI(false, s.getRunResult))
	mux.HandleFunc("POST /api/v1/cancel/{id}", s.Auth.requireAPI(true, s.cancelRun))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"status\":\"ok\"}\n")
	})
	return securityHeaders(mux)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.Auth.sessionForRequest(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf := s.Auth.newLoginCSRF()
	renderTemplate(w, "login.html", map[string]string{"CSRF": csrf})
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	session, _, ok := s.Auth.sessionForRequest(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	renderTemplate(w, "dashboard.html", makeDashboardData(session.csrf, s.Executor.Limits))
}

func (s *Server) execute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	owner := authSessionKey(r)
	manager := s.executionManager()
	if !manager.TryAcquire(owner) {
		writeError(w, http.StatusTooManyRequests, "server execution limit reached")
		return
	}
	input, ok := decodeOptions(w, r)
	if !ok {
		manager.Release(owner)
		return
	}
	plan, err := s.Executor.Plan(input)
	if err != nil {
		manager.Release(owner)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// An immutable plan copies all submitted values before this handler returns.
	if !strings.Contains(strings.ToLower(r.Header.Get("Prefer")), "respond-sync") {
		s.startAsync(w, owner, plan)
		return
	}
	defer manager.Release(owner)
	report, err := s.Executor.ExecutePlanWithProgress(r.Context(), plan, nil)
	if err != nil {
		code := http.StatusBadGateway
		var inputErr *executor.ClientError
		if errors.As(err, &inputErr) {
			code = http.StatusBadRequest
		}
		if r.Context().Err() != nil {
			code = http.StatusRequestTimeout
		}
		writeError(w, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func decodeOptions(w http.ResponseWriter, r *http.Request) (executor.Options, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON request")
		}
		return executor.Options{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return executor.Options{}, false
	}
	for name, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%s must not be null", name))
			return executor.Options{}, false
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var input executor.Options
	if err := dec.Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON request")
		}
		return executor.Options{}, false
	}
	return input, true
}

func (s *Server) startAsync(w http.ResponseWriter, owner [32]byte, plan *executor.ExecutionPlan) {
	manager := s.executionManager()
	ctx, cancel := context.WithCancel(context.Background())
	configSnapshot := plan.Snapshot()
	run := &asyncRun{owner: owner, cancel: cancel, updates: make(chan struct{}, 1), config: configSnapshot}
	if err := manager.Register(run); err != nil {
		cancel()
		manager.Release(owner)
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	go func() {
		report, err := s.Executor.ExecutePlanWithProgress(ctx, plan, func(progress executor.ExecutionProgress) {
			if progress.Phase == "executing" {
				if run.executing.CompareAndSwap(false, true) {
					run.publish(runUpdate{ID: run.id, Phase: progress.Phase, Message: progress.Message, Completed: progress.Completed, Total: progress.Total})
					return
				}
				run.updateProgress(progress.Completed, progress.Total)
				return
			}
			run.publish(runUpdate{ID: run.id, Phase: progress.Phase, Message: progress.Message, Completed: progress.Completed, Total: progress.Total, RemainingMS: progress.RemainingMS})
		})
		if report != nil {
			run.report.Store(report)
		}
		final := runUpdate{ID: run.id, Total: configSnapshot.PlannedRequests, Report: report}
		if report != nil {
			final.Completed = report.Summary.TotalRequests
		}
		switch {
		case errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled:
			final.Phase, final.Message = "cancelled", "Execution cancelled."
		case err != nil:
			final.Phase, final.Message, final.Error = "failed", err.Error(), err.Error()
		case report != nil:
			final.Phase, final.Message = "completed", "Execution completed."
		default:
			final.Phase, final.Message = "failed", "Execution ended without a report."
		}
		run.publish(final)
		manager.Complete(run)
		cancel()
	}()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":           run.id,
		"execution_id": run.id,
		"events_url":   "/api/v1/executions/" + run.id + "/events",
		"status_url":   "/api/v1/executions/" + run.id,
		"result_url":   "/api/v1/results/" + run.id,
		"cancel_url":   "/api/v1/executions/" + run.id + "/cancel",
		"config":       configSnapshot,
	})
}

func (s *Server) Shutdown() {
	s.executionManager().Shutdown()
}

func (s *Server) Wait() {
	s.executionManager().Wait()
}

func (s *Server) getRun(r *http.Request) (*asyncRun, bool) {
	return s.executionManager().Get(r.PathValue("id"), authSessionKey(r))
}

func (s *Server) getExecution(w http.ResponseWriter, r *http.Request) {
	run, ok := s.getRun(r)
	if !ok {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	update := run.snapshot()
	result := executionStatus{ID: run.id, Status: "queued", Phase: "queued", Message: "Execution accepted.", TotalRequests: run.config.PlannedRequests, Config: run.config}
	if update != nil {
		result.Phase = update.Phase
		result.Message = update.Message
		result.CompletedRequests = update.Completed
		result.TotalRequests = update.Total
		result.Error = update.Error
		if update.Phase != "queued" {
			result.Status = "running"
		}
		if update.Phase == "completed" || update.Phase == "cancelled" || update.Phase == "failed" {
			result.Status = update.Phase
		}
	}
	if report := run.report.Load(); report != nil {
		result.Report = report
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *Server) streamRun(w http.ResponseWriter, r *http.Request) {
	run, ok := s.getRun(r)
	if !ok {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming is unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	last := run.snapshot()
	if last != nil {
		if !writeSSE(w, flusher, last) {
			return
		}
		if isTerminalPhase(last.Phase) {
			return
		}
	}
	if run.finished.Load() != 0 {
		if final := finishedUpdate(run, last); final != nil {
			writeSSE(w, flusher, final)
		}
		return
	}
	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-run.updates:
			update := run.snapshot()
			if update != nil {
				if !writeSSE(w, flusher, update) {
					return
				}
				last = update
				if isTerminalPhase(update.Phase) {
					return
				}
			}
			if run.finished.Load() != 0 {
				if final := finishedUpdate(run, last); final != nil {
					writeSSE(w, flusher, final)
				}
				return
			}
		case <-keepalive.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func finishedUpdate(run *asyncRun, last *runUpdate) *runUpdate {
	if run.finished.Load() == 0 {
		return nil
	}
	final := run.snapshot()
	if final != nil && isTerminalPhase(final.Phase) && (last == nil || !isTerminalPhase(last.Phase)) {
		return final
	}
	return nil
}

func isTerminalPhase(phase string) bool {
	return phase == "completed" || phase == "cancelled" || phase == "failed"
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, update *runUpdate) bool {
	data, err := json.Marshal(update)
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(w, "event: update\ndata: %s\n\n", data); err != nil {
		return false
	}
	flusher.Flush()
	return true
}

func (s *Server) getRunResult(w http.ResponseWriter, r *http.Request) {
	run, ok := s.getRun(r)
	if !ok {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	if run.finished.Load() == 0 {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusAccepted, "execution is still running")
		return
	}
	if report := run.report.Load(); report != nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
		return
	}
	update := run.latest.Load()
	message := "execution did not produce a report"
	if update != nil && update.Error != "" {
		message = update.Error
	}
	writeError(w, http.StatusUnprocessableEntity, message)
}

func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request) {
	run, ok := s.getRun(r)
	if !ok {
		writeError(w, http.StatusNotFound, "execution not found")
		return
	}
	if run.finished.Load() != 0 {
		writeError(w, http.StatusConflict, "execution has already finished")
		return
	}
	run.cancel()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "cancellation requested"})
}

func (run *asyncRun) publish(update runUpdate) {
	if update.Config.PlannedRequests == 0 {
		update.Config = run.config
	}
	run.latest.Store(&update)
	run.total.Store(int64(update.Total))
	run.completed.Store(int64(update.Completed))
	select {
	case run.updates <- struct{}{}:
	default:
	}
}

func (run *asyncRun) updateProgress(completed, total int) {
	run.completed.Store(int64(completed))
	run.total.Store(int64(total))
	select {
	case run.updates <- struct{}{}:
	default:
	}
}

func (run *asyncRun) snapshot() *runUpdate {
	current := run.latest.Load()
	if current == nil {
		return nil
	}
	copy := *current
	if copy.Phase == "executing" {
		copy.Completed = int(run.completed.Load())
		copy.Total = int(run.total.Load())
	}
	return &copy
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: message})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
