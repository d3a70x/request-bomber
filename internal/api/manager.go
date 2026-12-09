package api

import (
	"errors"
	"sync"
	"time"
)

const (
	defaultMaxActiveExecutions     = 8
	defaultMaxExecutionsPerSession = 2
	maxRememberedExecutions        = 128
	executionRetention             = 10 * time.Minute
)

// ExecutionManager owns execution identity, session ownership, admission
// limits, and bounded result retention. It never holds its lock while jobs run.
type ExecutionManager struct {
	mu            sync.Mutex
	runs          map[string]*asyncRun
	active        int
	activeByOwner map[[32]byte]int
	maxActive     int
	maxPerSession int
	stopping      bool
	activeWG      sync.WaitGroup
}

func NewExecutionManager(maxActive, maxPerSession int) *ExecutionManager {
	if maxActive < 1 {
		maxActive = defaultMaxActiveExecutions
	}
	if maxActive > maxRememberedExecutions {
		maxActive = maxRememberedExecutions
	}
	if maxPerSession < 1 {
		maxPerSession = defaultMaxExecutionsPerSession
	}
	if maxPerSession > maxActive {
		maxPerSession = maxActive
	}
	return &ExecutionManager{
		runs:          make(map[string]*asyncRun),
		activeByOwner: make(map[[32]byte]int),
		maxActive:     maxActive,
		maxPerSession: maxPerSession,
	}
}

func (m *ExecutionManager) TryAcquire(owner [32]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping || m.active >= m.maxActive || m.activeByOwner[owner] >= m.maxPerSession {
		return false
	}
	m.active++
	m.activeByOwner[owner]++
	m.activeWG.Add(1)
	return true
}

func (m *ExecutionManager) Release(owner [32]byte) {
	m.mu.Lock()
	count := m.activeByOwner[owner]
	if count == 0 {
		m.mu.Unlock()
		return
	}
	m.active--
	if count == 1 {
		delete(m.activeByOwner, owner)
	} else {
		m.activeByOwner[owner] = count - 1
	}
	m.mu.Unlock()
	m.activeWG.Done()
}

func (m *ExecutionManager) Register(run *asyncRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping {
		return errors.New("server is shutting down")
	}
	m.pruneLocked(time.Now())
	for len(m.runs) >= maxRememberedExecutions {
		if !m.removeOldestFinishedLocked() {
			return errors.New("execution history is full")
		}
	}
	for {
		id := randomToken()
		if _, exists := m.runs[id]; exists {
			continue
		}
		run.id = id
		break
	}
	run.publish(runUpdate{ID: run.id, Phase: "queued", Message: "Execution accepted.", Total: run.config.PlannedRequests})
	m.runs[run.id] = run
	return nil
}

func (m *ExecutionManager) Get(id string, owner [32]byte) (*asyncRun, bool) {
	m.mu.Lock()
	m.pruneLocked(time.Now())
	run := m.runs[id]
	m.mu.Unlock()
	if run == nil || run.owner != owner {
		return nil, false
	}
	return run, true
}

func (m *ExecutionManager) Complete(run *asyncRun) {
	if run.finished.CompareAndSwap(0, time.Now().UnixNano()) {
		m.Release(run.owner)
	}
}

func (m *ExecutionManager) Shutdown() {
	m.mu.Lock()
	m.stopping = true
	cancels := make([]func(), 0, m.active)
	for _, run := range m.runs {
		if run.finished.Load() == 0 {
			cancels = append(cancels, run.cancel)
		}
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (m *ExecutionManager) Wait() {
	m.activeWG.Wait()
}

func (m *ExecutionManager) ActiveCounts() (global int, bySession map[[32]byte]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bySession = make(map[[32]byte]int, len(m.activeByOwner))
	for owner, count := range m.activeByOwner {
		bySession[owner] = count
	}
	return m.active, bySession
}

func (m *ExecutionManager) pruneLocked(now time.Time) {
	for id, run := range m.runs {
		finished := run.finished.Load()
		if finished != 0 && now.Sub(time.Unix(0, finished)) > executionRetention {
			delete(m.runs, id)
		}
	}
}

func (m *ExecutionManager) removeOldestFinishedLocked() bool {
	var oldestID string
	var oldest int64
	for id, run := range m.runs {
		finished := run.finished.Load()
		if finished != 0 && (oldest == 0 || finished < oldest) {
			oldest, oldestID = finished, id
		}
	}
	if oldestID == "" {
		return false
	}
	delete(m.runs, oldestID)
	return true
}
