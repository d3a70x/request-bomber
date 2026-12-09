package scheduler

import (
	"context"
	"testing"
	"time"
)

func TestScheduleProducesTwentyFourBatches(t *testing.T) {
	cfg := Config{Interval: 3 * time.Millisecond, Duration: 70 * time.Millisecond, RequestsPerBatch: 10}
	start := time.Now()
	count := 0
	batches := Run(context.Background(), cfg, start, func(Job) bool { count++; return true })
	if len(batches) != 24 || count != 240 {
		t.Fatalf("batches=%d requests=%d", len(batches), count)
	}
	for i, b := range batches {
		if b.Missed {
			t.Fatalf("batch %d missed", i+1)
		}
		if i > 0 && b.ScheduledAt.Sub(batches[i-1].ScheduledAt) != 3*time.Millisecond {
			t.Fatalf("batch deadline delta=%s", b.ScheduledAt.Sub(batches[i-1].ScheduledAt))
		}
	}
}
func TestSchedulerMarksMissesWithoutCatchup(t *testing.T) {
	cfg := Config{Interval: 15 * time.Millisecond, Duration: 70 * time.Millisecond, RequestsPerBatch: 1}
	count := 0
	batches := Run(context.Background(), cfg, time.Now(), func(Job) bool { count++; time.Sleep(20 * time.Millisecond); return true })
	if len(batches) != 5 {
		t.Fatalf("batches=%d, want 5", len(batches))
	}
	if count >= 5 {
		t.Fatalf("late batches were caught up: dispatched=%d", count)
	}
}
