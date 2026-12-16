package protocol

import (
	"encoding/json"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// MessageType identifies Agent <-> Server WebSocket control frames.
type MessageType string

const (
	MsgAgentRegister  MessageType = "agent.register"
	MsgAgentHeartbeat MessageType = "agent.heartbeat"
	MsgServerDispatch MessageType = "server.dispatch"
	MsgAgentResult    MessageType = "agent.result"
	MsgServerAck      MessageType = "server.ack"
)

// Envelope wraps every bidirectional control frame exchanged between Agent and Server.
type Envelope struct {
	Type      MessageType     `json:"type"`
	RequestID string          `json:"request_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// AgentInfo describes a distributed PoP probe agent registering with the control plane.
type AgentInfo struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Region  string            `json:"region,omitempty"`
	Country string            `json:"country,omitempty"`
	ASN     uint              `json:"asn,omitempty"`
	ISP     string            `json:"isp,omitempty"`
	Tags    map[string]string `json:"tags,omitempty"`
	Version string            `json:"version,omitempty"`
}

// Heartbeat carries lightweight liveness telemetry from Agent to Server.
type Heartbeat struct {
	AgentID     string    `json:"agent_id"`
	ActiveTasks int       `json:"active_tasks"`
	Timestamp   time.Time `json:"timestamp"`
}

// TaskDispatch instructs an agent to execute a single ProbeRequest and return a TaskResult.
type TaskDispatch struct {
	TaskID  string             `json:"task_id"`
	Request model.ProbeRequest `json:"request"`
}

// TaskResult carries the probe execution output back from Agent to Server.
type TaskResult struct {
	TaskID  string             `json:"task_id"`
	AgentID string             `json:"agent_id"`
	Result  *model.ProbeResult `json:"result,omitempty"`
	Error   string             `json:"error,omitempty"`
}

// Ack confirms receipt of register/heartbeat frames.
type Ack struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// MustMarshalEnvelope encodes a typed payload into a JSON Envelope.
func MustMarshalEnvelope(msgType MessageType, reqID string, payload any) ([]byte, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Envelope{
		Type:      msgType,
		RequestID: reqID,
		Payload:   raw,
	})
}
