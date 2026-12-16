package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ChengJiuSu/vantaprobe/internal/protocol"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// DispatchOutcome represents the result of dispatching a probe task to one online agent.
type DispatchOutcome struct {
	AgentID string             `json:"agent_id"`
	Region  string             `json:"region,omitempty"`
	Country string             `json:"country,omitempty"`
	ASN     uint               `json:"asn,omitempty"`
	Result  *model.ProbeResult `json:"result,omitempty"`
	Error   string             `json:"error,omitempty"`
}

type agentConn struct {
	info    protocol.AgentInfo
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (a *agentConn) send(ctx context.Context, data []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	return a.conn.Write(ctx, websocket.MessageText, data)
}

// AgentHub manages outbound WebSocket connections from distributed probe agents
// and handles fan-out task dispatching & result collection.
type AgentHub struct {
	store      storage.Store
	metrics    *Metrics
	agentToken string
	logger     *slog.Logger

	mu       sync.RWMutex
	agents   map[string]*agentConn
	pending  map[string]chan protocol.TaskResult
	onResult func(context.Context, storage.ProbeRunRecord)
}

// SetProbeObserver registers an optional callback invoked whenever a probe run is persisted.
func (h *AgentHub) SetProbeObserver(fn func(context.Context, storage.ProbeRunRecord)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onResult = fn
}

// NewAgentHub constructs an AgentHub.
func NewAgentHub(store storage.Store, metrics *Metrics, agentToken string, logger *slog.Logger) *AgentHub {
	if logger == nil {
		logger = slog.Default()
	}
	return &AgentHub{
		store:      store,
		metrics:    metrics,
		agentToken: agentToken,
		logger:     logger,
		agents:     make(map[string]*agentConn),
		pending:    make(map[string]chan protocol.TaskResult),
	}
}

// OnlineCount returns the number of currently connected agents.
func (h *AgentHub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.agents)
}

// HandleAgentWS upgrades an outbound agent WebSocket connection, authenticates it,
// registers the agent, and processes heartbeats and task results until disconnect.
func (h *AgentHub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	if h.agentToken != "" && !checkBearerOrQueryToken(r, h.agentToken) {
		http.Error(w, "unauthorized agent token", http.StatusUnauthorized)
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		h.logger.Warn("websocket accept failed", "component", "hub", "err", err)
		return
	}
	wsConn.SetReadLimit(4 << 20)
	defer wsConn.Close(websocket.StatusNormalClosure, "closing")

	// First frame must be agent.register within 10s.
	regCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	_, raw, err := wsConn.Read(regCtx)
	cancel()
	if err != nil {
		h.logger.Warn("agent register read failed", "component", "hub", "err", err)
		return
	}

	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Type != protocol.MsgAgentRegister {
		_ = wsConn.Close(websocket.StatusPolicyViolation, "expected agent.register")
		return
	}
	var info protocol.AgentInfo
	if err := json.Unmarshal(env.Payload, &info); err != nil || strings.TrimSpace(info.ID) == "" {
		_ = wsConn.Close(websocket.StatusPolicyViolation, "invalid agent info")
		return
	}
	if info.Name == "" {
		info.Name = info.ID
	}
	if info.Region == "" && info.Tags != nil {
		info.Region = strings.ToUpper(info.Tags["region"])
	}
	if info.Country == "" && info.Tags != nil {
		info.Country = strings.ToUpper(info.Tags["country"])
	}

	ac := &agentConn{info: info, conn: wsConn}
	now := time.Now().UTC()

	h.mu.Lock()
	if old, exists := h.agents[info.ID]; exists {
		_ = old.conn.Close(websocket.StatusGoingAway, "replaced by reconnect")
	} else if h.metrics != nil {
		h.metrics.AgentsOnline.WithLabelValues(regionLabel(info.Region)).Inc()
	}
	h.agents[info.ID] = ac
	h.mu.Unlock()

	if h.store != nil {
		_ = h.store.UpsertAgent(context.Background(), storage.AgentRecord{
			ID:          info.ID,
			Name:        info.Name,
			Region:      info.Region,
			Country:     info.Country,
			ASN:         info.ASN,
			ISP:         info.ISP,
			Tags:        info.Tags,
			Version:     info.Version,
			Status:      "online",
			ConnectedAt: now,
			LastSeenAt:  now,
		})
	}

	if ackBytes, mErr := protocol.MustMarshalEnvelope(protocol.MsgServerAck, env.RequestID, protocol.Ack{OK: true, Message: "registered"}); mErr == nil {
		_ = ac.send(r.Context(), ackBytes)
	}
	h.logger.Info("agent connected", "component", "hub", "agent_id", info.ID, "region", info.Region, "asn", info.ASN)

	defer func() {
		h.mu.Lock()
		if cur, ok := h.agents[info.ID]; ok && cur == ac {
			delete(h.agents, info.ID)
			if h.metrics != nil {
				h.metrics.AgentsOnline.WithLabelValues(regionLabel(info.Region)).Dec()
			}
		}
		h.mu.Unlock()
		if h.store != nil {
			_ = h.store.MarkAgentOffline(context.Background(), info.ID, time.Now().UTC())
		}
		h.logger.Info("agent disconnected", "component", "hub", "agent_id", info.ID)
	}()

	// Main read loop.
	for {
		_, data, rErr := wsConn.Read(r.Context())
		if rErr != nil {
			return
		}
		var frame protocol.Envelope
		if err := json.Unmarshal(data, &frame); err != nil {
			continue
		}
		switch frame.Type {
		case protocol.MsgAgentHeartbeat:
			if h.store != nil {
				_ = h.store.UpsertAgent(context.Background(), storage.AgentRecord{
					ID:         info.ID,
					Name:       info.Name,
					Region:     info.Region,
					Country:    info.Country,
					ASN:        info.ASN,
					ISP:        info.ISP,
					Tags:       info.Tags,
					Version:    info.Version,
					Status:     "online",
					LastSeenAt: time.Now().UTC(),
				})
			}
		case protocol.MsgAgentResult:
			var tr protocol.TaskResult
			if err := json.Unmarshal(frame.Payload, &tr); err != nil {
				continue
			}
			tr.AgentID = info.ID
			h.deliverResult(tr)
		}
	}
}

func (h *AgentHub) deliverResult(tr protocol.TaskResult) {
	key := pendingKey(tr.TaskID, tr.AgentID)
	h.mu.RLock()
	ch, ok := h.pending[key]
	h.mu.RUnlock()
	if ok {
		select {
		case ch <- tr:
		default:
		}
	}
}

// Dispatch fans out a ProbeRequest to all online agents matching selector (empty selector matches all),
// collects their results within ctx timeout, persists results to Store, and updates Prometheus metrics.
func (h *AgentHub) Dispatch(ctx context.Context, selector map[string]string, req model.ProbeRequest) (string, []DispatchOutcome, error) {
	matched := h.matchAgents(selector)
	if len(matched) == 0 {
		return "", nil, fmt.Errorf("no online agents matched selector %v", selector)
	}

	taskID := newTaskID()
	frameBytes, err := protocol.MustMarshalEnvelope(protocol.MsgServerDispatch, taskID, protocol.TaskDispatch{
		TaskID:  taskID,
		Request: req,
	})
	if err != nil {
		return "", nil, fmt.Errorf("marshal task dispatch: %w", err)
	}

	outcomes := make([]DispatchOutcome, len(matched))
	var wg sync.WaitGroup

	for i, ac := range matched {
		wg.Add(1)
		go func(idx int, agent *agentConn) {
			defer wg.Done()
			out := DispatchOutcome{
				AgentID: agent.info.ID,
				Region:  agent.info.Region,
				Country: agent.info.Country,
				ASN:     agent.info.ASN,
			}

			key := pendingKey(taskID, agent.info.ID)
			ch := make(chan protocol.TaskResult, 1)
			h.mu.Lock()
			h.pending[key] = ch
			h.mu.Unlock()
			defer func() {
				h.mu.Lock()
				delete(h.pending, key)
				h.mu.Unlock()
			}()

			if sendErr := agent.send(ctx, frameBytes); sendErr != nil {
				out.Error = fmt.Sprintf("dispatch write failed: %v", sendErr)
				outcomes[idx] = out
				return
			}

			select {
			case tr := <-ch:
				out.Result = tr.Result
				out.Error = tr.Error
				if tr.Result != nil {
					h.recordProbeRun(taskID, agent.info, tr.Result)
				}
			case <-ctx.Done():
				out.Error = "dispatch timeout waiting for agent result"
			}
			outcomes[idx] = out
		}(i, ac)
	}

	wg.Wait()
	return taskID, outcomes, nil
}

func (h *AgentHub) recordProbeRun(taskID string, info protocol.AgentInfo, res *model.ProbeResult) {
	sanitizeProbeResult(res)
	if h.metrics != nil {
		h.metrics.ObserveProbeRun(res.Protocol, info.Region, res.Success, string(res.ErrorCode), res.DurationMS)
	}
	raw, _ := json.Marshal(res)
	host, port, path := storage.ParseCanonicalTarget(res.Target, res.Protocol)
	rec := storage.ProbeRunRecord{
		TaskID:     taskID,
		AgentID:    info.ID,
		Region:     info.Region,
		Country:    info.Country,
		ASN:        info.ASN,
		ISP:        info.ISP,
		Target:     res.Target,
		TargetHost: host,
		TargetPort: port,
		TargetPath: path,
		Protocol:   res.Protocol,
		Success:    res.Success,
		ErrorCode:  string(res.ErrorCode),
		DurationMS: res.DurationMS,
		ResultJSON: string(raw),
		CreatedAt:  time.Now().UTC(),
	}
	if h.store != nil {
		_ = h.store.SaveProbeRun(context.Background(), rec)
	}
	h.mu.RLock()
	obs := h.onResult
	h.mu.RUnlock()
	if obs != nil {
		obs(context.Background(), rec)
	}
}

func (h *AgentHub) matchAgents(selector map[string]string) []*agentConn {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]*agentConn, 0, len(h.agents))
	for _, ac := range h.agents {
		if agentMatches(ac.info, selector) {
			out = append(out, ac)
		}
	}
	return out
}

func agentMatches(info protocol.AgentInfo, selector map[string]string) bool {
	for k, want := range selector {
		kl := strings.ToLower(strings.TrimSpace(k))
		wl := strings.ToLower(strings.TrimSpace(want))
		if wl == "" {
			continue
		}
		switch kl {
		case "id":
			if !strings.EqualFold(info.ID, wl) {
				return false
			}
		case "region":
			if !strings.EqualFold(info.Region, wl) && !strings.EqualFold(info.Tags["region"], wl) {
				return false
			}
		case "country":
			if !strings.EqualFold(info.Country, wl) && !strings.EqualFold(info.Tags["country"], wl) {
				return false
			}
		case "asn":
			if strconv.FormatUint(uint64(info.ASN), 10) != wl && !strings.EqualFold(info.Tags["asn"], wl) {
				return false
			}
		case "isp":
			if !strings.Contains(strings.ToLower(info.ISP), wl) && !strings.EqualFold(info.Tags["isp"], wl) {
				return false
			}
		default:
			if !strings.EqualFold(info.Tags[k], wl) && !strings.EqualFold(info.Tags[kl], wl) {
				return false
			}
		}
	}
	return true
}

func pendingKey(taskID, agentID string) string {
	return taskID + "|" + agentID
}

func regionLabel(r string) string {
	if strings.TrimSpace(r) == "" {
		return "UNKNOWN"
	}
	return strings.ToUpper(strings.TrimSpace(r))
}

func newTaskID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "tsk-" + hex.EncodeToString(b)
}

func checkBearerOrQueryToken(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		got := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
			return true
		}
	}
	qTok := r.URL.Query().Get("token")
	return subtle.ConstantTimeCompare([]byte(qTok), []byte(expected)) == 1
}
