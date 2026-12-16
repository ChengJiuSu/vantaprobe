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
	if len(s.tasks) > 0 {
		s.logger.Info("scheduler started", "component", "scheduler", "tasks", len(s.tasks))
	}
	for _, task := range s.tasks {
		interval := config.ParseDurationOr(task.Interval, 60*time.Second)
		t := task
		if t.Request.Protocol == "" || t.Request.Target == "" {
			s.logger.Warn("scheduled task missing protocol or target", "component", "scheduler", "task", t.Name, "protocol", t.Request.Protocol, "target", t.Request.Target)
		} else {
			s.logger.Info("scheduled task registered", "component", "scheduler", "task", t.Name, "interval", interval.String(), "protocol", t.Request.Protocol, "target", t.Request.Target, "selector", t.Selector)
		}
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
						s.logger.Warn("scheduled dispatch skipped", "component", "scheduler", "task", t.Name, "selector", t.Selector, "online_agents", s.hub.OnlineCount(), "err", err)
						continue
					}
					var (
						okCount   int
						errCount  int
						sampleErr string
					)
					for _, o := range outcomes {
						if o.Result != nil {
							okCount++
						}
						if o.Error != "" {
							errCount++
							if sampleErr == "" {
								sampleErr = o.Error
							}
						}
					}
					if errCount > 0 {
						s.logger.Warn("scheduled task finished with agent errors", "component", "scheduler", "task", t.Name, "task_id", taskID, "protocol", t.Request.Protocol, "target", t.Request.Target, "ok", okCount, "errors", errCount, "sample_error", sampleErr)
						continue
					}
					s.logger.Info("scheduled task completed", "component", "scheduler", "task", t.Name, "task_id", taskID, "agents", okCount)
				}
			}
		}()
	}
}

// Wait blocks until all scheduler goroutines exit after ctx cancellation.
func (s *Scheduler) Wait() {
	s.wg.Wait()
}
