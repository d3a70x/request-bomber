// Package scheduler implements an absolute-deadline batch scheduler.
package scheduler

import (
	"context"
	"time"
)

type Config struct {
	Interval, Duration time.Duration
	RequestsPerBatch   int
}
type Job struct {
	Index, Batch int
	ScheduledAt  time.Time
}
type Batch struct {
	Number                    int
	ScheduledAt, DispatchedAt time.Time
	Jitter                    time.Duration
	Missed                    bool
}
type Dispatch func(Job) bool

// Run anchors all deadlines to one monotonic start time. If execution falls a
// full interval behind, that batch is marked missed instead of triggering a
// catch-up burst.
func Run(ctx context.Context, cfg Config, start time.Time, dispatch Dispatch) []Batch {
	if cfg.Interval <= 0 || cfg.Duration <= 0 || cfg.RequestsPerBatch <= 0 {
		return nil
	}
	count := int((cfg.Duration-1)/cfg.Interval) + 1
	batches := make([]Batch, 0, count)
	index := 0
	for b := 0; b < count; b++ {
		deadline := start.Add(time.Duration(b) * cfg.Interval)
		if b > 0 {
			delay := time.Until(deadline)
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					return batches
				}
			}
		}
		if ctx.Err() != nil {
			return batches
		}
		now := time.Now()
		batch := Batch{Number: b + 1, ScheduledAt: deadline}
		if b > 0 && now.Sub(deadline) >= cfg.Interval {
			batch.Missed = true
			batches = append(batches, batch)
			continue
		}
		batch.DispatchedAt = now
		batch.Jitter = now.Sub(deadline)
		for i := 0; i < cfg.RequestsPerBatch; i++ {
			accepted := dispatch(Job{Index: index + 1, Batch: b + 1, ScheduledAt: deadline})
			index++
			if !accepted { /* the caller records an explicit resource-limit result */
			}
		}
		batches = append(batches, batch)
	}
	return batches
}
