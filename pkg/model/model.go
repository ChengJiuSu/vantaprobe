package model

import "time"

// SchemaVersion is the current schema version for diagnostic profiles and reports.
const SchemaVersion = "v1"

// ErrorCode classifies low-level probe failures into canonical, engine-readable codes.
type ErrorCode string

const (
	ErrNone               ErrorCode = ""
	ErrInvalidInput       ErrorCode = "INVALID_INPUT"
	ErrDNSNXDomain        ErrorCode = "DNS_NXDOMAIN"
	ErrDNSServFail        ErrorCode = "DNS_SERVFAIL"
	ErrDNSTimeout         ErrorCode = "DNS_TIMEOUT"
	ErrDNSFailed          ErrorCode = "DNS_FAILED"
	ErrTCPTimeout         ErrorCode = "TCP_TIMEOUT"
	ErrTCPConnRefused     ErrorCode = "TCP_CONN_REFUSED"
	ErrTCPNetUnreachable  ErrorCode = "TCP_NET_UNREACHABLE"
	ErrTCPRST             ErrorCode = "TCP_RST"
	ErrTCPFailed          ErrorCode = "TCP_FAILED"
	ErrTLSHandshakeRST    ErrorCode = "TLS_HANDSHAKE_RST"
	ErrTLSHandshakeEOF    ErrorCode = "TLS_HANDSHAKE_EOF"
	ErrTLSHandshakeTimeout ErrorCode = "TLS_HANDSHAKE_TIMEOUT"
	ErrTLSCertInvalid     ErrorCode = "TLS_CERT_INVALID"
	ErrTLSFailed          ErrorCode = "TLS_FAILED"
	ErrHTTPTTFBTimeout    ErrorCode = "HTTP_TTFB_TIMEOUT"
	ErrHTTPBodyStall      ErrorCode = "HTTP_BODY_STALL"
	ErrHTTPBadStatus      ErrorCode = "HTTP_BAD_STATUS"
	ErrHTTPFailed         ErrorCode = "HTTP_FAILED"
	ErrUDPTimeout         ErrorCode = "UDP_TIMEOUT"
	ErrUDPHighLoss        ErrorCode = "UDP_HIGH_LOSS"
	ErrPMTUReduced        ErrorCode = "PMTU_REDUCED"
	ErrPrivilegeDegraded  ErrorCode = "PRIVILEGE_DEGRADED"
)

// IPVersion constrains IP address family selection.
type IPVersion string

const (
	IPVersionAuto IPVersion = ""
	IPVersion4    IPVersion = "4"
	IPVersion6    IPVersion = "6"
)

// ProbeRequest specifies parameters for a single protocol probe execution.
type ProbeRequest struct {
	Protocol  string        `json:"protocol" yaml:"protocol"`
	Target    string        `json:"target" yaml:"target"`
	Port      int           `json:"port,omitempty" yaml:"port,omitempty"`
	Timeout   time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	IPVersion IPVersion     `json:"ip_version,omitempty" yaml:"ip_version,omitempty"`
	ResolveIP string        `json:"resolve_ip,omitempty" yaml:"resolve_ip,omitempty"`

	DNS  *DNSRequestOptions  `json:"dns,omitempty" yaml:"dns,omitempty"`
	TLS  *TLSRequestOptions  `json:"tls,omitempty" yaml:"tls,omitempty"`
	HTTP *HTTPRequestOptions `json:"http,omitempty" yaml:"http,omitempty"`
}

// DNSRequestOptions tunes DNS probing behavior.
type DNSRequestOptions struct {
	// Resolver is an explicit host:port DNS server (empty uses system resolver).
	Resolver string `json:"resolver,omitempty" yaml:"resolver,omitempty"`
	// ControlResolver is a secondary UDP/TCP resolver (e.g. "1.1.1.1:53") for poisoning comparison.
	ControlResolver string `json:"control_resolver,omitempty" yaml:"control_resolver,omitempty"`
	// ControlDoHURL is an optional DoH RFC 8484 endpoint (e.g. "https://cloudflare-dns.com/dns-query").
	ControlDoHURL string `json:"control_doh_url,omitempty" yaml:"control_doh_url,omitempty"`
	// RecordTypes specifies DNS record types to query (defaults to ["A", "AAAA"]).
	RecordTypes []string `json:"record_types,omitempty" yaml:"record_types,omitempty"`
	// UseTCP forces DNS over TCP instead of UDP when querying explicit resolvers.
	UseTCP bool `json:"use_tcp,omitempty" yaml:"use_tcp,omitempty"`
}

// TLSRequestOptions tunes TLS and DPI/SNI probing behavior.
type TLSRequestOptions struct {
	// ServerName overrides TLS SNI (defaults to Target host).
	ServerName string `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	// ControlSNI enables a DPI differential check by probing the same IP with a neutral SNI.
	ControlSNI string `json:"control_sni,omitempty" yaml:"control_sni,omitempty"`
	// ExpectedSPKI is an optional base64 SHA-256 SPKI pin to detect MITM substitution.
	ExpectedSPKI string `json:"expected_spki,omitempty" yaml:"expected_spki,omitempty"`
	// InsecureSkipVerify disables standard CA/hostname verification (still records cert metadata).
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
}

// HTTPRequestOptions tunes HTTP/HTTPS probing behavior.
type HTTPRequestOptions struct {
	Method             string            `json:"method,omitempty" yaml:"method,omitempty"`
	Headers            map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	ExpectedStatuses   []int             `json:"expected_statuses,omitempty" yaml:"expected_statuses,omitempty"`
	MaxBodyBytes       int64             `json:"max_body_bytes,omitempty" yaml:"max_body_bytes,omitempty"`
	Check16KBStall     bool              `json:"check_16kb_stall,omitempty" yaml:"check_16kb_stall,omitempty"`
	FollowRedirects    bool              `json:"follow_redirects,omitempty" yaml:"follow_redirects,omitempty"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
}

// ProbeResult is the structured output of any Prober implementation.
type ProbeResult struct {
	Protocol     string    `json:"protocol"`
	Target       string    `json:"target"`
	ResolvedIP   string    `json:"resolved_ip,omitempty"`
	IPVersion    IPVersion `json:"ip_version,omitempty"`
	Success      bool      `json:"success"`
	ErrorCode    ErrorCode `json:"error_code,omitempty"`
	ErrorMessage string    `json:"error_message,omitempty"`
	DurationMS   float64   `json:"duration_ms"`
	Timestamp    time.Time `json:"timestamp"`

	DNS  *DNSDetails  `json:"dns,omitempty"`
	TCP  *TCPDetails  `json:"tcp,omitempty"`
	TLS  *TLSDetails  `json:"tls,omitempty"`
	HTTP *HTTPDetails `json:"http,omitempty"`
}

// DNSDetails holds detailed DNS resolution and poisoning-comparison evidence.
type DNSDetails struct {
	QueryHost         string           `json:"query_host"`
	LocalResolver     string           `json:"local_resolver"`
	ControlResolver   string           `json:"control_resolver,omitempty"`
	LocalAnswers      []DNSRecord      `json:"local_answers,omitempty"`
	ControlAnswers    []DNSRecord      `json:"control_answers,omitempty"`
	LocalIPs          []string         `json:"local_ips,omitempty"`
	ControlIPs        []string         `json:"control_ips,omitempty"`
	LocalRCode        string           `json:"local_rcode,omitempty"`
	ControlRCode      string           `json:"control_rcode,omitempty"`
	CNAMEChain        []string         `json:"cname_chain,omitempty"`
	LocalDurationMS   float64          `json:"local_duration_ms"`
	ControlDurationMS float64          `json:"control_duration_ms,omitempty"`
	HasSinkholeIP     bool             `json:"has_sinkhole_ip,omitempty"`
	Diverged          bool             `json:"diverged,omitempty"`
	DivergenceReason  string           `json:"divergence_reason,omitempty"`
	LocalError        ErrorCode        `json:"local_error,omitempty"`
	ControlError      ErrorCode        `json:"control_error,omitempty"`
}

// DNSRecord represents a single normalized DNS answer record.
type DNSRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
}

// TCPDetails holds L4 TCP connect metrics and remote address evidence.
type TCPDetails struct {
	RemoteAddr string  `json:"remote_addr,omitempty"`
	LocalAddr  string  `json:"local_addr,omitempty"`
	ConnectMS  float64 `json:"connect_ms"`
}

// TLSDetails holds L4.5 TLS handshake decomposition, cert metadata, and SNI/DPI differential evidence.
type TLSDetails struct {
	ServerName       string       `json:"server_name"`
	RemoteAddr       string       `json:"remote_addr,omitempty"`
	TCPConnectMS     float64      `json:"tcp_connect_ms"`
	HandshakeMS      float64      `json:"handshake_ms"`
	TLSVersion       string       `json:"tls_version,omitempty"`
	CipherSuite      string       `json:"cipher_suite,omitempty"`
	ALPN             string       `json:"alpn,omitempty"`
	CertSubject      string       `json:"cert_subject,omitempty"`
	CertIssuer       string       `json:"cert_issuer,omitempty"`
	CertNotAfter     *time.Time   `json:"cert_not_after,omitempty"`
	CertSPKISHA256   string       `json:"cert_spki_sha256,omitempty"`
	CertVerified     bool         `json:"cert_verified"`
	SPKIMatch        *bool        `json:"spki_match,omitempty"`
	ControlSNIResult *SNICtrlDiff `json:"control_sni_result,omitempty"`
}

// SNICtrlDiff captures the outcome of probing the same IP with a neutral control SNI.
type SNICtrlDiff struct {
	ControlSNI   string    `json:"control_sni"`
	TCPConnected bool      `json:"tcp_connected"`
	TLSResponded bool      `json:"tls_responded"`
	ErrorCode    ErrorCode `json:"error_code,omitempty"`
	ErrorMessage string    `json:"error_message,omitempty"`
	HandshakeMS  float64   `json:"handshake_ms,omitempty"`
}

// HTTPDetails captures L7 HTTP timing breakdown, edge/WAF headers, and body stall metrics.
type HTTPDetails struct {
	URL            string            `json:"url"`
	Method         string            `json:"method"`
	Proto          string            `json:"proto,omitempty"`
	StatusCode     int               `json:"status_code,omitempty"`
	RemoteAddr     string            `json:"remote_addr,omitempty"`
	DNSMS          float64           `json:"dns_ms,omitempty"`
	TCPMS          float64           `json:"tcp_ms,omitempty"`
	TLSMS          float64           `json:"tls_ms,omitempty"`
	TTFBMS         float64           `json:"ttfb_ms,omitempty"`
	BodyMS         float64           `json:"body_ms,omitempty"`
	TotalMS        float64           `json:"total_ms"`
	BytesRead      int64             `json:"bytes_read"`
	ThroughputKBps float64           `json:"throughput_kbps,omitempty"`
	StalledAtBytes int64             `json:"stalled_at_bytes,omitempty"`
	SafeHeaders    map[string]string `json:"safe_headers,omitempty"`
	TLSVersion     string            `json:"tls_version,omitempty"`
	CertIssuer     string            `json:"cert_issuer,omitempty"`
}

// VerdictCode represents a high-level root-cause diagnosis code.
type VerdictCode string

const (
	VerdictHealthy                VerdictCode = "HEALTHY"
	VerdictDNSPoisoningOrHijack   VerdictCode = "DNS_POISONING_OR_HIJACK"
	VerdictDNSResolutionFailed    VerdictCode = "DNS_RESOLUTION_FAILED"
	VerdictIPv6BrokenDualStack    VerdictCode = "IPV6_BROKEN_DUALSTACK"
	VerdictIPBlockedOrBlackholed  VerdictCode = "IP_BLOCKED_OR_BLACKHOLED"
	VerdictTLSDPISNIRST           VerdictCode = "TLS_DPI_SNI_RST"
	VerdictTLSDPIThrottle16KB     VerdictCode = "TLS_DPI_THROTTLE_16KB"
	VerdictTLSCertMITMOrInvalid   VerdictCode = "TLS_CERT_MITM_OR_INVALID"
	VerdictL7WAFOrGeoBlock        VerdictCode = "L7_WAF_OR_GEO_BLOCK"
	VerdictL7OriginError          VerdictCode = "L7_ORIGIN_ERROR"
	VerdictUnknownFailure         VerdictCode = "UNKNOWN_NETWORK_FAILURE"
)

// Severity indicates the operational impact of a Verdict.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Verdict is a single root-cause conclusion produced by pkg/diagnose.
type Verdict struct {
	Code            VerdictCode `json:"code"`
	Severity        Severity    `json:"severity"`
	Confidence      float64     `json:"confidence"`
	Summary         string      `json:"summary"`
	Evidence        []string    `json:"evidence,omitempty"`
	Recommendations []string    `json:"recommendations,omitempty"`
}

// DiagProfile defines a declarative multi-target diagnostic suite (loaded from YAML/JSON).
type DiagProfile struct {
	SchemaVersion string       `json:"schema_version" yaml:"schema_version"`
	Name          string       `json:"name" yaml:"name"`
	Description   string       `json:"description,omitempty" yaml:"description,omitempty"`
	Region        string       `json:"region,omitempty" yaml:"region,omitempty"`
	Timeout       string       `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	DNS           *ProfileDNS  `json:"dns,omitempty" yaml:"dns,omitempty"`
	Targets       []DiagTarget `json:"targets" yaml:"targets"`
}

// ProfileDNS specifies profile-wide DNS control settings for poisoning detection.
type ProfileDNS struct {
	LocalResolver   string `json:"local_resolver,omitempty" yaml:"local_resolver,omitempty"`
	ControlResolver string `json:"control_resolver,omitempty" yaml:"control_resolver,omitempty"`
	ControlDoHURL   string `json:"control_doh_url,omitempty" yaml:"control_doh_url,omitempty"`
}

// DiagTarget describes a single game endpoint (login API, auth gateway, CDN patch host, etc.) to diagnose.
type DiagTarget struct {
	Name               string   `json:"name" yaml:"name"`
	Host               string   `json:"host" yaml:"host"`
	Port               int      `json:"port,omitempty" yaml:"port,omitempty"`
	URL                string   `json:"url,omitempty" yaml:"url,omitempty"`
	ResolveIP          string   `json:"resolve_ip,omitempty" yaml:"resolve_ip,omitempty"`
	ControlSNI         string   `json:"control_sni,omitempty" yaml:"control_sni,omitempty"`
	ExpectedSPKI       string   `json:"expected_spki,omitempty" yaml:"expected_spki,omitempty"`
	ExpectedStatuses   []int    `json:"expected_statuses,omitempty" yaml:"expected_statuses,omitempty"`
	CheckDualStack     bool     `json:"check_dual_stack,omitempty" yaml:"check_dual_stack,omitempty"`
	Check16KBStall     bool     `json:"check_16kb_stall,omitempty" yaml:"check_16kb_stall,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	Tags               []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// ClientContext captures privacy-safe execution environment metadata.
type ClientContext struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	HasIPv4       bool   `json:"has_ipv4"`
	HasIPv6       bool   `json:"has_ipv6"`
	LocalResolver string `json:"local_resolver,omitempty"`
}

// TargetDiagResult groups all layered probe outputs and verdicts for a single DiagTarget.
type TargetDiagResult struct {
	Target   DiagTarget     `json:"target"`
	DNS      *ProbeResult   `json:"dns,omitempty"`
	TCPv4    *ProbeResult   `json:"tcp_v4,omitempty"`
	TCPv6    *ProbeResult   `json:"tcp_v6,omitempty"`
	TLS      *ProbeResult   `json:"tls,omitempty"`
	HTTP     *ProbeResult   `json:"http,omitempty"`
	Verdicts []Verdict      `json:"verdicts"`
	Healthy  bool           `json:"healthy"`
}

// DiagReport is the complete, portable diagnostic bundle produced by `vantaprobe diag`.
type DiagReport struct {
	SchemaVersion string             `json:"schema_version"`
	ReportID      string             `json:"report_id"`
	ProfileName   string             `json:"profile_name"`
	Region        string             `json:"region,omitempty"`
	StartedAt     time.Time          `json:"started_at"`
	CompletedAt   time.Time          `json:"completed_at"`
	DurationMS    float64            `json:"duration_ms"`
	Client        ClientContext      `json:"client"`
	Results       []TargetDiagResult `json:"results"`
	OverallStatus string             `json:"overall_status"`
}
