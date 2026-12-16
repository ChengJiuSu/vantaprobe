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
	ErrPingTimeout        ErrorCode = "PING_TIMEOUT"
	ErrPingHighLoss       ErrorCode = "PING_HIGH_LOSS"
	ErrPMTUReduced        ErrorCode = "PMTU_REDUCED"
	ErrPMTUUnverifiable   ErrorCode = "PMTU_UNVERIFIABLE"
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
	UDP  *UDPRequestOptions  `json:"udp,omitempty" yaml:"udp,omitempty"`
	QUIC *QUICRequestOptions `json:"quic,omitempty" yaml:"quic,omitempty"`
	MTR  *MTRRequestOptions  `json:"mtr,omitempty" yaml:"mtr,omitempty"`
	PMTU *PMTURequestOptions `json:"pmtu,omitempty" yaml:"pmtu,omitempty"`
	Ping *PingRequestOptions `json:"ping,omitempty" yaml:"ping,omitempty"`
}

// PingRequestOptions tunes continuous latency/loss/jitter burst probing (ICMP with automatic TCP burst fallback).
type PingRequestOptions struct {
	Count                int           `json:"count,omitempty" yaml:"count,omitempty"`
	Interval             time.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	PreferMode           string        `json:"prefer_mode,omitempty" yaml:"prefer_mode,omitempty"` // "auto", "icmp", "tcp"
	LossThresholdPercent float64       `json:"loss_threshold_percent,omitempty" yaml:"loss_threshold_percent,omitempty"`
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

// UDPRequestOptions tunes UDP game-handshake / burst loss & jitter probing.
type UDPRequestOptions struct {
	// Count is the number of probe packets to send (defaults to 10).
	Count int `json:"count,omitempty" yaml:"count,omitempty"`
	// Interval is the spacing between probe packets (defaults to 50ms).
	Interval time.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	// PayloadHex is an optional custom hex-encoded game handshake payload.
	// When empty, VantaProbe sends its built-in sequenced echo packet ("VP01" + seq + ts).
	PayloadHex string `json:"payload_hex,omitempty" yaml:"payload_hex,omitempty"`
	// ExpectPrefixHex optionally validates the leading bytes of each UDP response.
	ExpectPrefixHex string `json:"expect_prefix_hex,omitempty" yaml:"expect_prefix_hex,omitempty"`
	// LossThresholdPercent marks the probe as UDP_HIGH_LOSS when exceeded (defaults to 5.0).
	LossThresholdPercent float64 `json:"loss_threshold_percent,omitempty" yaml:"loss_threshold_percent,omitempty"`
}

// QUICRequestOptions tunes QUIC & HTTP/3 probing behavior.
type QUICRequestOptions struct {
	ServerName         string   `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	ALPN               []string `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	HTTP3Path          string   `json:"http3_path,omitempty" yaml:"http3_path,omitempty"`
	ExpectedStatuses   []int    `json:"expected_statuses,omitempty" yaml:"expected_statuses,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
}

// MTRRequestOptions tunes hop-by-hop route tracing and ASN enrichment.
type MTRRequestOptions struct {
	MaxHops int `json:"max_hops,omitempty" yaml:"max_hops,omitempty"`
	Cycles  int `json:"cycles,omitempty" yaml:"cycles,omitempty"`
	// PreferMode optionally selects "icmp" (default) or "tcp-fallback".
	PreferMode string `json:"prefer_mode,omitempty" yaml:"prefer_mode,omitempty"`
}

// PMTURequestOptions tunes binary-search Path MTU discovery.
type PMTURequestOptions struct {
	MinMTU int `json:"min_mtu,omitempty" yaml:"min_mtu,omitempty"`
	MaxMTU int `json:"max_mtu,omitempty" yaml:"max_mtu,omitempty"`
	// ExpectReply is kept for schema compatibility; end-to-end reply verification is enabled by default
	// unless LocalKernelOnly is explicitly set to true.
	ExpectReply bool `json:"expect_reply,omitempty" yaml:"expect_reply,omitempty"`
	// LocalKernelOnly skips waiting for remote UDP echo replies (only detects local interface EMSGSIZE;
	// sets CapabilityDegraded=true because silent upstream blackholes cannot be detected without replies).
	LocalKernelOnly bool `json:"local_kernel_only,omitempty" yaml:"local_kernel_only,omitempty"`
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
	UDP  *UDPDetails  `json:"udp,omitempty"`
	QUIC *QUICDetails `json:"quic,omitempty"`
	MTR  *MTRDetails  `json:"mtr,omitempty"`
	PMTU *PMTUDetails `json:"pmtu,omitempty"`
	Ping *PingDetails `json:"ping,omitempty"`
}

// PingDetails holds continuous RTT quantile, packet-loss, and jitter statistics.
type PingDetails struct {
	RemoteAddr         string  `json:"remote_addr,omitempty"`
	Mode               string  `json:"mode"` // "icmp-dgram", "icmp-raw", "tcp-burst"
	CapabilityDegraded bool    `json:"capability_degraded,omitempty"`
	Sent               int     `json:"sent"`
	Received           int     `json:"received"`
	LossPercent        float64 `json:"loss_percent"`
	MinMS              float64 `json:"min_ms,omitempty"`
	AvgMS              float64 `json:"avg_ms,omitempty"`
	P50MS              float64 `json:"p50_ms,omitempty"`
	P95MS              float64 `json:"p95_ms,omitempty"`
	MaxMS              float64 `json:"max_ms,omitempty"`
	JitterMS           float64 `json:"jitter_ms,omitempty"`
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

// UDPDetails captures L4 UDP burst loss, RTT quantiles, RFC 3550 jitter, and packet reordering.
type UDPDetails struct {
	RemoteAddr      string  `json:"remote_addr,omitempty"`
	Mode            string  `json:"mode"` // "echo" or "custom"
	Sent            int     `json:"sent"`
	Received        int     `json:"received"`
	LossPercent     float64 `json:"loss_percent"`
	MinMS           float64 `json:"min_ms,omitempty"`
	AvgMS           float64 `json:"avg_ms,omitempty"`
	MaxMS           float64 `json:"max_ms,omitempty"`
	P95MS           float64 `json:"p95_ms,omitempty"`
	JitterMS        float64 `json:"jitter_ms,omitempty"`
	OutOfOrderCount int     `json:"out_of_order_count,omitempty"`
}

// QUICDetails captures QUIC / HTTP3 handshake, protocol negotiation, and response details.
type QUICDetails struct {
	URL             string            `json:"url,omitempty"`
	RemoteAddr      string            `json:"remote_addr,omitempty"`
	ServerName      string            `json:"server_name"`
	ALPN            string            `json:"alpn,omitempty"`
	TLSVersion      string            `json:"tls_version,omitempty"`
	CertIssuer      string            `json:"cert_issuer,omitempty"`
	HandshakeMS     float64           `json:"handshake_ms,omitempty"`
	TTFBMS          float64           `json:"ttfb_ms,omitempty"`
	HTTP3StatusCode int               `json:"http3_status_code,omitempty"`
	BytesRead       int64             `json:"bytes_read,omitempty"`
	SafeHeaders     map[string]string `json:"safe_headers,omitempty"`
}

// MTRDetails captures hop-by-hop route tracing with GeoIP/ASN annotations.
type MTRDetails struct {
	RemoteIP           string   `json:"remote_ip"`
	ProbeMode          string   `json:"probe_mode"` // "icmp", "icmp-unpriv", "tcp-fallback"
	CapabilityDegraded bool     `json:"capability_degraded,omitempty"`
	ReachedTarget      bool     `json:"reached_target"`
	Hops               []MTRHop `json:"hops,omitempty"`
}

// MTRHop represents aggregated telemetry for a single TTL hop.
type MTRHop struct {
	TTL         int     `json:"ttl"`
	IP          string  `json:"ip,omitempty"`
	ASN         uint    `json:"asn,omitempty"`
	ISP         string  `json:"isp,omitempty"`
	Country     string  `json:"country,omitempty"`
	City        string  `json:"city,omitempty"`
	ASNChanged  bool    `json:"asn_changed,omitempty"`
	Sent        int     `json:"sent"`
	Received    int     `json:"received"`
	LossPercent float64 `json:"loss_percent"`
	MinMS       float64 `json:"min_ms,omitempty"`
	AvgMS       float64 `json:"avg_ms,omitempty"`
	MaxMS       float64 `json:"max_ms,omitempty"`
}

// PMTUDetails captures binary-search Path MTU discovery results.
type PMTUDetails struct {
	RemoteAddr         string     `json:"remote_addr,omitempty"`
	MinMTU             int        `json:"min_mtu"`
	MaxMTU             int        `json:"max_mtu"`
	DiscoveredMTU      int        `json:"discovered_mtu"`
	HeaderOverhead     int        `json:"header_overhead"`
	Method             string     `json:"method"` // "udp-df-local-only", "udp-echo"
	CapabilityDegraded bool       `json:"capability_degraded,omitempty"`
	Unverifiable       bool       `json:"unverifiable,omitempty"`
	Steps              []PMTUStep `json:"steps,omitempty"`
}

// PMTUStep logs one probe size attempt during PMTU binary search.
type PMTUStep struct {
	MTU     int    `json:"mtu"`
	Passed  bool   `json:"passed"`
	Reason  string `json:"reason,omitempty"`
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
	VerdictL7WAFOrGeoBlock          VerdictCode = "L7_WAF_OR_GEO_BLOCK"
	VerdictL7OriginError            VerdictCode = "L7_ORIGIN_ERROR"
	VerdictUDPBlockedOrThrottled    VerdictCode = "UDP_BLOCKED_OR_THROTTLED"
	VerdictQUICBlockedOrFailed      VerdictCode = "QUIC_BLOCKED_OR_FAILED"
	VerdictPathMTUBlackhole         VerdictCode = "PATH_MTU_BLACKHOLE"
	VerdictPeeringCongestionDetour  VerdictCode = "PEERING_CONGESTION_OR_DETOUR"
	VerdictClockSkewTLSRisk         VerdictCode = "CLOCK_SKEW_TLS_RISK"
	VerdictLDNSEgressMismatch       VerdictCode = "LDNS_EGRESS_MISMATCH"
	VerdictLocalProxyOrVPN          VerdictCode = "LOCAL_PROXY_OR_VPN"
	VerdictHostsHijack              VerdictCode = "LOCAL_HOSTS_HIJACK"
	VerdictUnknownFailure           VerdictCode = "UNKNOWN_NETWORK_FAILURE"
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
	CheckUDP           bool     `json:"check_udp,omitempty" yaml:"check_udp,omitempty"`
	UDPPort            int      `json:"udp_port,omitempty" yaml:"udp_port,omitempty"`
	UDPPayloadHex      string   `json:"udp_payload_hex,omitempty" yaml:"udp_payload_hex,omitempty"`
	UDPExpectPrefixHex string   `json:"udp_expect_prefix_hex,omitempty" yaml:"udp_expect_prefix_hex,omitempty"`
	CheckQUIC          bool     `json:"check_quic,omitempty" yaml:"check_quic,omitempty"`
	QUICPort           int      `json:"quic_port,omitempty" yaml:"quic_port,omitempty"`
	CheckMTR           bool     `json:"check_mtr,omitempty" yaml:"check_mtr,omitempty"`
	CheckPMTU          bool     `json:"check_pmtu,omitempty" yaml:"check_pmtu,omitempty"`
	CheckPing          bool     `json:"check_ping,omitempty" yaml:"check_ping,omitempty"`
	PMTUPort           int      `json:"pmtu_port,omitempty" yaml:"pmtu_port,omitempty"`
	PMTUExpectReply    bool     `json:"pmtu_expect_reply,omitempty" yaml:"pmtu_expect_reply,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	Tags               []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// ClientContext captures privacy-safe execution environment and user-network metadata.
type ClientContext struct {
	Source             string   `json:"source,omitempty"` // "cli", "web", "sdk", "auto-diag"
	OS                 string   `json:"os"`
	Arch               string   `json:"arch"`
	HasIPv4            bool     `json:"has_ipv4"`
	HasIPv6            bool     `json:"has_ipv6"`
	LocalResolver      string   `json:"local_resolver,omitempty"`
	LocalResolvers     []string `json:"local_resolvers,omitempty"`
	PublicIPv4         string   `json:"public_ipv4,omitempty"`
	PublicIPv6         string   `json:"public_ipv6,omitempty"`
	PreferredIPVersion string   `json:"preferred_ip_version,omitempty"` // "ipv4" or "ipv6"
	LDNSEgressIP       string   `json:"ldns_egress_ip,omitempty"`
	LDNSCountry        string   `json:"ldns_country,omitempty"`
	LDNSASN            uint     `json:"ldns_asn,omitempty"`
	LDNSISP            string   `json:"ldns_isp,omitempty"`
	ClockOffsetMS      int64    `json:"clock_offset_ms,omitempty"`
	Timezone           string   `json:"timezone,omitempty"`
	NetworkType        string   `json:"network_type,omitempty"` // "wifi", "cellular", "ethernet", "4g", etc.
	ProxyDetected      bool     `json:"proxy_detected,omitempty"`
	VPNDetected        bool     `json:"vpn_detected,omitempty"`
	ProxyHints         []string `json:"proxy_hints,omitempty"`
	UserAgent          string   `json:"user_agent,omitempty"`
	TicketID           string   `json:"ticket_id,omitempty"`
	WSRTTMinMS         float64  `json:"ws_rtt_min_ms,omitempty"`
	WSRTTP50MS         float64  `json:"ws_rtt_p50_ms,omitempty"`
	WSRTTP95MS         float64  `json:"ws_rtt_p95_ms,omitempty"`
	WSJitterMS         float64  `json:"ws_jitter_ms,omitempty"`
	WSLossPercent      float64  `json:"ws_loss_percent,omitempty"`
}

// TargetDiagResult groups all layered probe outputs and verdicts for a single DiagTarget.
type TargetDiagResult struct {
	Target   DiagTarget     `json:"target"`
	DNS      *ProbeResult   `json:"dns,omitempty"`
	TCPv4    *ProbeResult   `json:"tcp_v4,omitempty"`
	TCPv6    *ProbeResult   `json:"tcp_v6,omitempty"`
	TLS      *ProbeResult   `json:"tls,omitempty"`
	HTTP     *ProbeResult   `json:"http,omitempty"`
	UDP      *ProbeResult   `json:"udp,omitempty"`
	QUIC     *ProbeResult   `json:"quic,omitempty"`
	MTR      *ProbeResult   `json:"mtr,omitempty"`
	PMTU     *ProbeResult   `json:"pmtu,omitempty"`
	Ping     *ProbeResult   `json:"ping,omitempty"`
	Verdicts []Verdict      `json:"verdicts"`
	Healthy  bool           `json:"healthy"`
}

// NetworkInterfaceInfo describes one active non-loopback local network interface (privacy-safe: no MAC/SSID).
type NetworkInterfaceInfo struct {
	Name   string   `json:"name"`
	Type   string   `json:"type,omitempty"` // "wifi", "cellular", "ethernet", "vpn", "virtual", "unknown"
	MTU    int      `json:"mtu,omitempty"`
	Flags  string   `json:"flags,omitempty"`
	IPv4s  []string `json:"ipv4s,omitempty"`
	IPv6s  []string `json:"ipv6s,omitempty"`
	IsUp   bool     `json:"is_up"`
	IsVPN  bool     `json:"is_vpn,omitempty"`
}

// SystemProxyInfo summarizes OS-level proxy settings, env proxy vars, PAC URL, and VPN tunnel state.
type SystemProxyInfo struct {
	Enabled       bool     `json:"enabled"`
	HTTPProxy     string   `json:"http_proxy,omitempty"`
	HTTPSProxy    string   `json:"https_proxy,omitempty"`
	SOCKSProxy    string   `json:"socks_proxy,omitempty"`
	PACURL        string   `json:"pac_url,omitempty"`
	BypassList    []string `json:"bypass_list,omitempty"`
	EnvProxies    []string `json:"env_proxies,omitempty"`
	VPNActive     bool     `json:"vpn_active,omitempty"`
	VPNInterfaces []string `json:"vpn_interfaces,omitempty"`
	Source        string   `json:"source,omitempty"` // "windows-registry", "macos-scutil", "android-linkprops", "ios-cfnetwork", "env"
}

// HostsEntryMatch records a static hosts-file override strictly matching one of the diagnostic profile targets.
type HostsEntryMatch struct {
	Host     string `json:"host"`
	MappedIP string `json:"mapped_ip"`
}

// EnvCheckItem is a single pass/warn/fail line item in the comprehensive client network environment audit.
type EnvCheckItem struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Status  string `json:"status"` // "ok", "warn", "fail", "na"
	Details string `json:"details,omitempty"`
}

// ClientNetEnv captures the comprehensive host/mobile network environment audit (NICs, gateway, proxy, hosts, checks).
type ClientNetEnv struct {
	Platform          string                 `json:"platform,omitempty"` // "android", "ios", "windows", "darwin", "linux", "web"
	DeviceModel       string                 `json:"device_model,omitempty"`
	OSVersion         string                 `json:"os_version,omitempty"`
	ActiveNetworkType string                 `json:"active_network_type,omitempty"` // "wifi", "cellular", "ethernet", "vpn", "unknown"
	DefaultGateway    string                 `json:"default_gateway,omitempty"`
	DefaultInterface  string                 `json:"default_interface,omitempty"`
	GatewayReachable  *bool                  `json:"gateway_reachable,omitempty"`
	LocalDNSReachable *bool                  `json:"local_dns_reachable,omitempty"`
	DNSServers        []string               `json:"dns_servers,omitempty"`
	Interfaces        []NetworkInterfaceInfo `json:"interfaces,omitempty"`
	SystemProxy       *SystemProxyInfo       `json:"system_proxy,omitempty"`
	HostsMatches      []HostsEntryMatch      `json:"hosts_matches,omitempty"`
	Checks            []EnvCheckItem         `json:"checks,omitempty"`
}

// DiagReport is the complete, portable diagnostic bundle produced by `vantaprobe diag`, mobile SDK, or Web self-check.
type DiagReport struct {
	SchemaVersion  string             `json:"schema_version"`
	ReportID       string             `json:"report_id"`
	ProfileName    string             `json:"profile_name"`
	Region         string             `json:"region,omitempty"`
	StartedAt      time.Time          `json:"started_at"`
	CompletedAt    time.Time          `json:"completed_at"`
	DurationMS     float64            `json:"duration_ms"`
	HealthScore    int                `json:"health_score,omitempty"`
	Client         ClientContext      `json:"client"`
	NetEnv         *ClientNetEnv      `json:"net_env,omitempty"`
	ClientVerdicts []Verdict          `json:"client_verdicts,omitempty"`
	Results        []TargetDiagResult `json:"results"`
	OverallStatus  string             `json:"overall_status"`
}
