package server

import (
	"sync"
	"time"
)

type rateBucket struct {
	windowStart time.Time
	count       int
}

// ipRateLimiter enforces a simple bounded per-IP fixed-window request rate limit
// to protect public user-diagnostic endpoints against storage/bandwidth abuse.
type ipRateLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	maxKeys   int
	buckets   map[string]*rateBucket
	lastPrune time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	if limit <= 0 {
		limit = 30
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipRateLimiter{
		limit:     limit,
		window:    window,
		maxKeys:   8192,
		buckets:   make(map[string]*rateBucket),
		lastPrune: time.Now(),
	}
}

// Allow reports whether key (e.g. client IP) is within the allowed quota for the current window.
func (l *ipRateLimiter) Allow(key string) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	if key == "" {
		key = "unknown"
	}
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > l.maxKeys || now.Sub(l.lastPrune) > l.window*2 {
		for k, b := range l.buckets {
			if now.Sub(b.windowStart) >= l.window {
				delete(l.buckets, k)
			}
		}
		l.lastPrune = now
	}

	b, ok := l.buckets[key]
	if !ok || now.Sub(b.windowStart) >= l.window {
		l.buckets[key] = &rateBucket{windowStart: now, count: 1}
		return true
	}
	if b.count >= l.limit {
		return false
	}
	b.count++
	return true
}
