package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/ChengJiuSu/vantaprobe/internal/protocol"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Config defines runtime parameters for a distributed VantaProbe Agent.
type Config struct {
	ServerURL         string
	Token             string
	Info              protocol.AgentInfo
	MaxConcurrency    int
	HeartbeatInterval time.Duration
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
}

// Agent maintains an outbound WebSocket control connection to VantaProbe Server
// and executes dispatched probes using its local probe.Registry.
type Agent struct {
	cfg      Config
	registry *probe.Registry
	logger   *slog.Logger
	active   atomic.Int32
}

// New constructs a distributed probe Agent.
func New(cfg Config, reg *probe.Registry, logger *slog.Logger) *Agent {
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 8
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 500 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{
		cfg:      cfg,
		registry: reg,
		logger:   logger,
	}
}

// Run connects outbound to the control plane and automatically reconnects until ctx is canceled.
func (a *Agent) Run(ctx context.Context) error {
	wsURL, err := buildAgentWSURL(a.cfg.ServerURL)
	if err != nil {
		return err
	}

	backoff := a.cfg.InitialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		sessionErr := a.runSession(ctx, wsURL)
		if ctx.Err() != nil {
			return ctx.Err()
		}

		a.logger.Warn("agent session disconnected, reconnecting", "component", "agent", "agent_id", a.cfg.Info.ID, "err", sessionErr, "backoff", backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > a.cfg.MaxBackoff {
			backoff = a.cfg.MaxBackoff
		}
	}
}

func (a *Agent) runSession(ctx context.Context, wsURL string) error {
	headers := http.Header{}
	if a.cfg.Token != "" {
		headers.Set("Authorization", "Bearer "+a.cfg.Token)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: headers,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("dial server %s: %w", wsURL, err)
	}
	conn.SetReadLimit(4 << 20)
	defer conn.Close(websocket.StatusNormalClosure, "agent shutdown")

	var writeMu sync.Mutex
	sendFrame := func(fctx context.Context, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.Write(fctx, websocket.MessageText, data)
	}

	// 1. Register agent metadata.
	regBytes, err := protocol.MustMarshalEnvelope(protocol.MsgAgentRegister, "reg-1", a.cfg.Info)
	if err != nil {
		return err
	}
	if err := sendFrame(ctx, regBytes); err != nil {
		return fmt.Errorf("send register: %w", err)
	}

	// Wait for server ack.
	ackCtx, ackCancel := context.WithTimeout(ctx, 10*time.Second)
	_, ackRaw, err := conn.Read(ackCtx)
	ackCancel()
	if err != nil {
		return fmt.Errorf("read register ack: %w", err)
	}
	var ackEnv protocol.Envelope
	if err := json.Unmarshal(ackRaw, &ackEnv); err != nil || ackEnv.Type != protocol.MsgServerAck {
		return fmt.Errorf("unexpected register ack frame")
	}

	a.logger.Info("agent registered with server", "component", "agent", "agent_id", a.cfg.Info.ID, "server", wsURL)

	// 2. Heartbeat loop.
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(a.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				hbBytes, mErr := protocol.MustMarshalEnvelope(protocol.MsgAgentHeartbeat, "", protocol.Heartbeat{
					AgentID:     a.cfg.Info.ID,
					ActiveTasks: int(a.active.Load()),
					Timestamp:   time.Now().UTC(),
				})
				if mErr == nil {
					if wErr := sendFrame(sessCtx, hbBytes); wErr != nil {
						sessCancel()
						return
					}
				}
			}
		}
	}()

	// 3. Dispatch task execution loop.
	sem := make(chan struct{}, a.cfg.MaxConcurrency)
	for {
		_, data, rErr := conn.Read(sessCtx)
		if rErr != nil {
			sessCancel()
			wg.Wait()
			return rErr
		}

		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.Type != protocol.MsgServerDispatch {
			continue
		}

		var task protocol.TaskDispatch
		if err := json.Unmarshal(env.Payload, &task); err != nil {
			continue
		}

		wg.Add(1)
		go func(t protocol.TaskDispatch) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-sessCtx.Done():
				return
			}

			a.active.Add(1)
			defer a.active.Add(-1)

			tr := a.executeTask(sessCtx, t)
			resBytes, mErr := protocol.MustMarshalEnvelope(protocol.MsgAgentResult, t.TaskID, tr)
			if mErr == nil {
				_ = sendFrame(sessCtx, resBytes)
			}
		}(task)
	}
}

func (a *Agent) executeTask(ctx context.Context, task protocol.TaskDispatch) protocol.TaskResult {
	out := protocol.TaskResult{
		TaskID:  task.TaskID,
		AgentID: a.cfg.Info.ID,
	}
	prober, ok := a.registry.Get(task.Request.Protocol)
	if !ok {
		out.Error = fmt.Sprintf("unsupported protocol %q on agent %s", task.Request.Protocol, a.cfg.Info.ID)
		return out
	}
	res, err := prober.Probe(ctx, task.Request)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Result = res
	return out
}

func buildAgentWSURL(serverURL string) (string, error) {
	raw := strings.TrimSpace(serverURL)
	if raw == "" {
		return "", fmt.Errorf("server URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "ws://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse server URL %q: %w", serverURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/api/v1/agent/ws"
	}
	return u.String(), nil
}
