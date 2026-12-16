package storage

import (
	"context"
	"errors"
	"time"
)

// ErrReportAlreadyExists is returned when attempting to persist a report with an existing ReportID.
var ErrReportAlreadyExists = errors.New("diagnostic report already exists")

// AgentRecord persists metadata and liveness state for a distributed probe agent.
type AgentRecord struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Region      string            `json:"region,omitempty"`
	Country     string            `json:"country,omitempty"`
	ASN         uint              `json:"asn,omitempty"`
	ISP         string            `json:"isp,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	Version     string            `json:"version,omitempty"`
	Status      string            `json:"status"` // "online" or "offline"
	ConnectedAt time.Time         `json:"connected_at"`
	LastSeenAt  time.Time         `json:"last_seen_at"`
}

// ProbeRunRecord persists a single distributed probe execution result.
type ProbeRunRecord struct {
	ID         int64     `json:"id"`
	TaskID     string    `json:"task_id"`
	AgentID    string    `json:"agent_id"`
	Region     string    `json:"region,omitempty"`
	Country    string    `json:"country,omitempty"`
	ASN        uint      `json:"asn,omitempty"`
	ISP        string    `json:"isp,omitempty"`
	Target     string    `json:"target"`
	TargetHost string    `json:"target_host,omitempty"`
	TargetPort int       `json:"target_port,omitempty"`
	TargetPath string    `json:"target_path,omitempty"`
	Protocol   string    `json:"protocol"`
	Success    bool      `json:"success"`
	ErrorCode  string    `json:"error_code,omitempty"`
	DurationMS float64   `json:"duration_ms"`
	ResultJSON string    `json:"result_json"`
	CreatedAt  time.Time `json:"created_at"`
}

// ProbeRunFilter filters historical probe runs for baseline diffing and API queries.
type ProbeRunFilter struct {
	Target     string
	TargetHost string
	TargetPort int
	TargetPath string
	MatchPath  bool
	Protocol   string
	Region     string
	Country    string
	ASN        uint
	Since      time.Time
	Limit      int
}

// DiagReportRecord persists an uploaded player/CLI diagnostic bundle and its baseline diff.
type DiagReportRecord struct {
	ReportID      string    `json:"report_id"`
	ProfileName   string    `json:"profile_name"`
	Region        string    `json:"region,omitempty"`
	Country       string    `json:"country,omitempty"`
	ASN           uint      `json:"asn,omitempty"`
	ISP           string    `json:"isp,omitempty"`
	ClientIPAnon  string    `json:"client_ip_anon,omitempty"`
	OverallStatus string    `json:"overall_status"`
	Scope         string    `json:"scope,omitempty"`
	VerdictCodes  []string  `json:"verdict_codes,omitempty"`
	ShareToken    string    `json:"share_token,omitempty"`
	ReportJSON    string    `json:"report_json"`
	DiffJSON      string    `json:"diff_json,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Store defines the pluggable persistence contract (SQLite default; PG+ClickHouse ready).
type Store interface {
	UpsertAgent(ctx context.Context, rec AgentRecord) error
	MarkAgentOffline(ctx context.Context, agentID string, seenAt time.Time) error
	ListAgents(ctx context.Context) ([]AgentRecord, error)

	SaveProbeRun(ctx context.Context, rec ProbeRunRecord) error
	ListProbeRuns(ctx context.Context, filter ProbeRunFilter) ([]ProbeRunRecord, error)

	SaveDiagReport(ctx context.Context, rec DiagReportRecord) error
	GetDiagReport(ctx context.Context, reportID string) (*DiagReportRecord, error)
	GetDiagReportByShareToken(ctx context.Context, shareToken string) (*DiagReportRecord, error)
	ListDiagReports(ctx context.Context, limit int) ([]DiagReportRecord, error)
	CountRecentReportsByASNVerdict(ctx context.Context, country string, asn uint, verdictCode string, since time.Time) (int, error)

	QueryProbeSummary(ctx context.Context, since time.Time) (ProbeSummaryStats, error)
	QueryProbeHeatmap(ctx context.Context, q HeatmapQuery) (*ProbeHeatmapData, error)
	QueryReportHeatmap(ctx context.Context, q HeatmapQuery) (*ReportHeatmapData, error)
	PruneExpiredData(ctx context.Context, before time.Time) (PruneStats, error)

	Close() error
}
