package server

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
)

// Scheduler dispatches configured recurring probes across matching online agents.
type Scheduler struct {
	hub    *AgentHub
	tasks  []config.ScheduledTask
	logger *slog.Logger
	wg     sync.WaitGroup
}

// NewScheduler creates a background periodic probe scheduler.
func NewScheduler(hub *AgentHub, tasks []config.ScheduledTask, logger *slog.Logger) *Scheduler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{
		hub:    hub,
		tasks:  tasks,
		logger: logger,
	}
}

// Start launches ticker loops for all configured scheduled tasks until ctx is canceled.
func (s *Scheduler) Start(ctx context.Context) {
	for _, task := range s.tasks {
		interval := config.ParseDurationOr(task.Interval, 60*time.Second)
		t := task
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if s.hub.OnlineCount() == 0 {
						continue
					}
					runCtx, cancel := context.WithTimeout(ctx, min(interval, 15*time.Second))
					taskID, outcomes, err := s.hub.Dispatch(runCtx, t.Selector, t.Request)
					cancel()
					if err != nil {
						s.logger.Debug("scheduled dispatch skipped", "component", "scheduler", "task", t.Name, "err", err)
						continue
					}
					s.logger.Info("scheduled task completed", "component", "scheduler", "task", t.Name, "task_id", taskID, "agents", len(outcomes))
				}
			}
		}()
	}
}

// Wait blocks until all scheduler goroutines exit after ctx cancellation.
func (s *Scheduler) Wait() {
	s.wg.Wait()
}
