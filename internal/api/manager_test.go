package api

import (
	"context"
	"testing"
	"time"
)

func TestExecutionManagerEnforcesPerSessionAndGlobalLimits(t *testing.T) {
	manager := NewExecutionManager(2, 1)
	var sessionA, sessionB, sessionC [32]byte
	sessionA[0], sessionB[0], sessionC[0] = 1, 2, 3
	if !manager.TryAcquire(sessionA) {
		t.Fatal("first session could not acquire an execution slot")
	}
	if manager.TryAcquire(sessionA) {
		t.Fatal("per-session execution limit was not enforced")
	}
	if !manager.TryAcquire(sessionB) {
		t.Fatal("second session was blocked by the first session")
	}
	if manager.TryAcquire(sessionC) {
		t.Fatal("global active-execution limit was not enforced")
	}
	active, owners := manager.ActiveCounts()
	if active != 2 || owners[sessionA] != 1 || owners[sessionB] != 1 {
		t.Fatalf("active counts=%d owners=%v", active, owners)
	}
	manager.Release(sessionA)
	if !manager.TryAcquire(sessionA) {
		t.Fatal("released session slot was not reusable")
	}
	manager.Release(sessionA)
	manager.Release(sessionB)
	if active, _ := manager.ActiveCounts(); active != 0 {
		t.Fatalf("active count after release=%d", active)
	}
}

func TestExecutionManagerShutdownCancelsRunsAndWaits(t *testing.T) {
	manager := NewExecutionManager(2, 2)
	var owner [32]byte
	owner[0] = 9
	ctx, cancel := context.WithCancel(context.Background())
	run := &asyncRun{owner: owner, cancel: cancel, updates: make(chan struct{}, 1)}
	if !manager.TryAcquire(owner) {
		t.Fatal("could not acquire execution slot")
	}
	if err := manager.Register(run); err != nil {
		t.Fatal(err)
	}

	manager.Shutdown()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("shutdown did not cancel the active execution")
	}
	if manager.TryAcquire(owner) {
		t.Fatal("shutdown admitted a new execution")
	}

	waitDone := make(chan struct{})
	go func() {
		manager.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("Wait returned before the active execution released its slot")
	case <-time.After(10 * time.Millisecond):
	}

	manager.Complete(run)
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("Wait did not return after the active execution completed")
	}
	if active, _ := manager.ActiveCounts(); active != 0 {
		t.Fatalf("active count after shutdown=%d", active)
	}
}

func TestExecutionManagerPrunesExpiredFinishedExecutionsOnLookup(t *testing.T) {
	manager := NewExecutionManager(1, 1)
	var owner [32]byte
	owner[0] = 4
	run := &asyncRun{owner: owner, updates: make(chan struct{}, 1)}
	if !manager.TryAcquire(owner) {
		t.Fatal("could not acquire execution slot")
	}
	if err := manager.Register(run); err != nil {
		t.Fatal(err)
	}
	manager.Complete(run)
	run.finished.Store(time.Now().Add(-executionRetention - time.Second).UnixNano())
	if _, ok := manager.Get(run.id, owner); ok {
		t.Fatal("expired execution remained available")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if _, ok := manager.runs[run.id]; ok {
		t.Fatal("expired execution was not removed from retained history")
	}
}
