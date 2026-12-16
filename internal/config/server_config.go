package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// ServerConfig holds runtime settings for `vantaprobe server`.
type ServerConfig struct {
	ListenAddr        string          `yaml:"listen_addr" json:"listen_addr"`
	StorageDriver     string          `yaml:"storage_driver" json:"storage_driver"`
	StorageDSN        string          `yaml:"storage_dsn" json:"storage_dsn"`
	ClickHouseURL     string          `yaml:"clickhouse_url" json:"clickhouse_url"`
	AgentToken        string          `yaml:"agent_token" json:"agent_token"`
	AdminToken        string          `yaml:"admin_token" json:"admin_token"`
	GeoIPASNPath        string          `yaml:"geoip_asn_path" json:"geoip_asn_path"`
	GeoIPCityPath       string          `yaml:"geoip_city_path" json:"geoip_city_path"`
	GeoIPFallbackAPI    bool            `yaml:"geoip_fallback_api" json:"geoip_fallback_api"`
	GeoIPFallbackURL    string          `yaml:"geoip_fallback_url" json:"geoip_fallback_url"`
	AnonymizeClientIP   *bool           `yaml:"anonymize_client_ip" json:"anonymize_client_ip"`
	BaselineWindow      string          `yaml:"baseline_window" json:"baseline_window"`
	RetentionDays       int             `yaml:"retention_days" json:"retention_days"`
	ProfilesDir         string          `yaml:"profiles_dir" json:"profiles_dir"`
	TrustedProxies      []string        `yaml:"trusted_proxies" json:"trusted_proxies"`
	MetricsMaxASNLabels int             `yaml:"metrics_max_asn_labels" json:"metrics_max_asn_labels"`
	Auth                AuthConfig      `yaml:"auth" json:"auth"`
	Alert               AlertConfig     `yaml:"alert" json:"alert"`
	UserDiag            UserDiagConfig  `yaml:"user_diag" json:"user_diag"`
	ScheduledTasks      []ScheduledTask `yaml:"scheduled_tasks" json:"scheduled_tasks"`
}

// UserDiagConfig configures the zero-install Web self-check (/diag), Echo/DNS-Echo endpoints,
// public upload rate limiting, support ticket enforcement, and dead-network fallback collectors.
type UserDiagConfig struct {
	Enabled               *bool           `yaml:"enabled" json:"enabled"`
	DefaultProfile        string          `yaml:"default_profile" json:"default_profile"`
	IPv4EchoURL           string          `yaml:"ipv4_echo_url" json:"ipv4_echo_url"`
	IPv6EchoURL           string          `yaml:"ipv6_echo_url" json:"ipv6_echo_url"`
	DNSEchoDomain         string          `yaml:"dns_echo_domain" json:"dns_echo_domain"`
	DNSEchoListenAddr     string          `yaml:"dns_echo_listen_addr" json:"dns_echo_listen_addr"`
	DNSEchoAnswerIP       string          `yaml:"dns_echo_answer_ip" json:"dns_echo_answer_ip"`
	UploadRateLimitPerMin int             `yaml:"upload_rate_limit_per_min" json:"upload_rate_limit_per_min"`
	RequireTicket         bool            `yaml:"require_ticket" json:"require_ticket"`
	FallbackUploadURLs    []string        `yaml:"fallback_upload_urls" json:"fallback_upload_urls"`
	Targets               []WebDiagTarget `yaml:"targets" json:"targets"`
}

// WebDiagTarget defines a whitelisted browser-probeable HTTPS/HTTP endpoint for /diag.
type WebDiagTarget struct {
	Name            string `yaml:"name" json:"name"`
	URL             string `yaml:"url" json:"url"`
	Region          string `yaml:"region,omitempty" json:"region,omitempty"`
	Check16KBStall  bool   `yaml:"check_16kb_stall,omitempty" json:"check_16kb_stall,omitempty"`
	ExpectedStatus  int    `yaml:"expected_status,omitempty" json:"expected_status,omitempty"`
}

// AuthConfig configures Web Console & Admin API authentication:
//   - Built-in login page with HMAC-signed HttpOnly cookie (username/password or admin_token)
//   - Trusted reverse-proxy SSO header (ForwardAuth / OAuth2-Proxy / Authelia / Cloudflare Access)
//   - Open intranet mode ("none" or no credentials configured)
type AuthConfig struct {
	Mode          string `yaml:"mode" json:"mode"`                     // "auto" (default), "none", "password", "proxy"
	Username      string `yaml:"username" json:"username"`             // default "admin" when password is set
	Password      string `yaml:"password" json:"password"`             // plaintext or bcrypt hash ($2a$/$2b$)
	SessionTTL    string `yaml:"session_ttl" json:"session_ttl"`       // default "168h" (7 days)
	SessionSecret string `yaml:"session_secret" json:"session_secret"` // optional HMAC signing key
	ProxyHeader   string `yaml:"proxy_header" json:"proxy_header"`     // e.g. "X-Forwarded-User" (trusted only from trusted_proxies)
	CookieSecure  *bool  `yaml:"cookie_secure" json:"cookie_secure"`   // nil = auto-detect HTTPS
}

// AlertConfig configures ASN-level critical report and PoP probe alerting with webhook delivery.
type AlertConfig struct {
	Enabled               bool            `yaml:"enabled" json:"enabled"`
	Window                string          `yaml:"window" json:"window"`
	Threshold             int             `yaml:"threshold" json:"threshold"`
	ProbeFailureThreshold int             `yaml:"probe_failure_threshold" json:"probe_failure_threshold"`
	NotifyRecovery        *bool           `yaml:"notify_recovery" json:"notify_recovery"`
	Cooldown              string          `yaml:"cooldown" json:"cooldown"`
	WebhookTargets        []WebhookTarget `yaml:"webhooks" json:"webhooks"`
}

// WebhookTarget configures an outbound alert webhook (generic JSON, Lark/Feishu, or Slack).
type WebhookTarget struct {
	Name string `yaml:"name" json:"name"`
	Type string `yaml:"type" json:"type"` // "generic", "lark", "slack"
	URL  string `yaml:"url" json:"url"`
}

// ScheduledTask defines a recurring probe dispatched to matching online agents.
type ScheduledTask struct {
	Name     string             `yaml:"name" json:"name"`
	Interval string             `yaml:"interval" json:"interval"`
	Selector map[string]string  `yaml:"selector,omitempty" json:"selector,omitempty"`
	Request  model.ProbeRequest `yaml:"request" json:"request"`
}

// DefaultServerConfig returns sensible single-binary defaults (SQLite + IP anonymization on).
func DefaultServerConfig() *ServerConfig {
	anon := true
	notifyRec := true
	userDiagEnabled := true
	return &ServerConfig{
		ListenAddr:          ":8080",
		StorageDriver:       "sqlite",
		StorageDSN:          "vantaprobe.db",
		AnonymizeClientIP:   &anon,
		BaselineWindow:      "30m",
		RetentionDays:       30,
		TrustedProxies:      []string{"127.0.0.1/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
		MetricsMaxASNLabels: 200,
		Auth: AuthConfig{
			Mode:       "auto",
			Username:   "admin",
			SessionTTL: "168h",
		},
		Alert: AlertConfig{
			Enabled:               false,
			Window:                "10m",
			Threshold:             3,
			ProbeFailureThreshold: 3,
			NotifyRecovery:        &notifyRec,
			Cooldown:              "15m",
		},
		UserDiag: UserDiagConfig{
			Enabled:               &userDiagEnabled,
			UploadRateLimitPerMin: 30,
		},
	}
}

// LoadServerConfig reads a YAML server config file and fills missing defaults.
func LoadServerConfig(path string) (*ServerConfig, error) {
	cfg := DefaultServerConfig()
	if path == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse server config %q: %w", path, err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.StorageDriver == "" {
		cfg.StorageDriver = "sqlite"
	}
	if cfg.StorageDSN == "" {
		cfg.StorageDSN = "vantaprobe.db"
	}
	if cfg.BaselineWindow == "" {
		cfg.BaselineWindow = "30m"
	}
	if cfg.RetentionDays == 0 {
		cfg.RetentionDays = 30
	}
	if cfg.AnonymizeClientIP == nil {
		anon := true
		cfg.AnonymizeClientIP = &anon
	}
	if cfg.Alert.Window == "" {
		cfg.Alert.Window = "10m"
	}
	if cfg.Alert.Threshold <= 0 {
		cfg.Alert.Threshold = 3
	}
	if cfg.Alert.ProbeFailureThreshold <= 0 {
		cfg.Alert.ProbeFailureThreshold = 3
	}
	if cfg.Alert.NotifyRecovery == nil {
		nr := true
		cfg.Alert.NotifyRecovery = &nr
	}
	if cfg.MetricsMaxASNLabels <= 0 {
		cfg.MetricsMaxASNLabels = 200
	}
	if cfg.Auth.Mode == "" {
		cfg.Auth.Mode = "auto"
	}
	if cfg.Auth.Username == "" {
		cfg.Auth.Username = "admin"
	}
	if cfg.Auth.SessionTTL == "" {
		cfg.Auth.SessionTTL = "168h"
	}
	if cfg.Alert.Cooldown == "" {
		cfg.Alert.Cooldown = "15m"
	}
	if cfg.UserDiag.Enabled == nil {
		en := true
		cfg.UserDiag.Enabled = &en
	}
	if cfg.UserDiag.UploadRateLimitPerMin <= 0 {
		cfg.UserDiag.UploadRateLimitPerMin = 30
	}
	return cfg, nil
}

// ParseDurationOr parses s into a time.Duration or returns fallback on empty/invalid input.
func ParseDurationOr(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}
