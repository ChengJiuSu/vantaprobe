package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var safeTicketIDPattern = regexp.MustCompile(`^VP-TKT-[A-F0-9]{10,32}$`)

var (
	errTicketNotFound  = errors.New("diagnostic ticket not found")
	errTicketExpired   = errors.New("diagnostic ticket expired")
	errTicketExhausted = errors.New("diagnostic ticket usage limit reached")
)

// DiagTicket is a short-lived, scope-bound diagnostic invitation issued by ops/support
// to let an end user run /t/{ticket} or `vantaprobe diag --ticket ...` safely.
type DiagTicket struct {
	ID        string    `json:"id"`
	Profile   string    `json:"profile,omitempty"`
	Region    string    `json:"region,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	MaxUses   int       `json:"max_uses"`
	UsedCount int       `json:"used_count"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type ticketManager struct {
	mu      sync.RWMutex
	tickets map[string]*DiagTicket
}

func newTicketManager() *ticketManager {
	return &ticketManager{
		tickets: make(map[string]*DiagTicket),
	}
}

// Create issues a new short-lived diagnostic ticket.
func (tm *ticketManager) Create(profile, region, note, createdBy string, ttl time.Duration, maxUses int) *DiagTicket {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if ttl > 30*24*time.Hour {
		ttl = 30 * 24 * time.Hour
	}
	if maxUses <= 0 {
		maxUses = 5
	}
	if maxUses > 100 {
		maxUses = 100
	}

	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	id := "VP-TKT-" + strings.ToUpper(hex.EncodeToString(buf))
	now := time.Now().UTC()

	t := &DiagTicket{
		ID:        id,
		Profile:   strings.TrimSpace(profile),
		Region:    strings.ToUpper(strings.TrimSpace(region)),
		Note:      strings.TrimSpace(note),
		CreatedBy: strings.TrimSpace(createdBy),
		MaxUses:   maxUses,
		UsedCount: 0,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()
	// Prune expired tickets opportunistically.
	for k, existing := range tm.tickets {
		if now.After(existing.ExpiresAt) {
			delete(tm.tickets, k)
		}
	}
	tm.tickets[id] = t
	cp := *t
	return &cp
}

// Get validates a ticket without consuming a usage slot.
func (tm *ticketManager) Get(id string) (*DiagTicket, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !safeTicketIDPattern.MatchString(id) {
		return nil, errTicketNotFound
	}
	tm.mu.RLock()
	t, ok := tm.tickets[id]
	if !ok {
		tm.mu.RUnlock()
		return nil, errTicketNotFound
	}
	cp := *t
	tm.mu.RUnlock()

	if time.Now().UTC().After(cp.ExpiresAt) {
		return nil, errTicketExpired
	}
	if cp.UsedCount >= cp.MaxUses {
		return nil, errTicketExhausted
	}
	return &cp, nil
}

// Consume validates a ticket and atomically increments UsedCount.
func (tm *ticketManager) Consume(id string) (*DiagTicket, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !safeTicketIDPattern.MatchString(id) {
		return nil, errTicketNotFound
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()

	t, ok := tm.tickets[id]
	if !ok {
		return nil, errTicketNotFound
	}
	if time.Now().UTC().After(t.ExpiresAt) {
		return nil, errTicketExpired
	}
	if t.UsedCount >= t.MaxUses {
		return nil, errTicketExhausted
	}
	t.UsedCount++
	cp := *t
	return &cp, nil
}

// List returns active (non-expired) tickets sorted newest first.
func (tm *ticketManager) List() []DiagTicket {
	now := time.Now().UTC()
	tm.mu.RLock()
	out := make([]DiagTicket, 0, len(tm.tickets))
	for _, t := range tm.tickets {
		if now.Before(t.ExpiresAt) {
			out = append(out, *t)
		}
	}
	tm.mu.RUnlock()

	slices.SortFunc(out, func(a, b DiagTicket) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}
