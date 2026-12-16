package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

// DefaultTimeout is used when a ProbeRequest does not specify a timeout.
const DefaultTimeout = 5 * time.Second

// Prober is the unified interface implemented by every protocol prober in pkg/probe/*.
type Prober interface {
	// Name returns the canonical protocol identifier ("dns", "tcp", "tls", "http", ...).
	Name() string
	// Probe executes a single diagnostic probe and returns a structured ProbeResult.
	// Network/target failures are encoded in ProbeResult.Success=false and ProbeResult.ErrorCode;
	// a non-nil error is returned only for invalid inputs or local runtime failures.
	Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error)
}

// Registry stores registered probers by canonical protocol name.
type Registry struct {
	mu      sync.RWMutex
	probers map[string]Prober
}

// NewRegistry returns an empty prober registry.
func NewRegistry() *Registry {
	return &Registry{
		probers: make(map[string]Prober),
	}
}

// Register adds or replaces a prober in the registry.
func (r *Registry) Register(p Prober) {
	if p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probers[strings.ToLower(p.Name())] = p
}

// Get retrieves a prober by protocol name (accepts "https" as an alias for "http").
func (r *Registry) Get(name string) (Prober, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "https" {
		key = "http"
	}
	p, ok := r.probers[key]
	return p, ok
}

// Names returns all registered protocol names sorted alphabetically.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.probers))
	for name := range r.probers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// EffectiveTimeout returns reqTimeout if positive, otherwise DefaultTimeout.
func EffectiveTimeout(reqTimeout time.Duration) time.Duration {
	if reqTimeout > 0 {
		return reqTimeout
	}
	return DefaultTimeout
}

// WithTimeout derives a child context bounded by EffectiveTimeout(reqTimeout).
func WithTimeout(ctx context.Context, reqTimeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, EffectiveTimeout(reqTimeout))
}

// DurationMS converts a time.Duration to milliseconds rounded to 2 decimal places.
func DurationMS(d time.Duration) float64 {
	ms := float64(d.Microseconds()) / 1000.0
	if ms < 0 {
		return 0
	}
	return ms
}

// NormalizeHostPort parses target (host, host:port, or URL) into host and port.
func NormalizeHostPort(target string, defaultPort int) (string, int, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", 0, fmt.Errorf("empty target")
	}

	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", 0, fmt.Errorf("parse target url: %w", err)
		}
		host := u.Hostname()
		if host == "" {
			return "", 0, fmt.Errorf("target url missing host")
		}
		if p := u.Port(); p != "" {
			portNum, err := strconv.Atoi(p)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", p)
			}
			return host, portNum, nil
		}
		if defaultPort > 0 {
			return host, defaultPort, nil
		}
		if strings.EqualFold(u.Scheme, "https") {
			return host, 443, nil
		}
		return host, 80, nil
	}

	// Handle bare IPv6 literals like "::1" without port.
	if ip := net.ParseIP(t); ip != nil {
		return t, defaultPort, nil
	}

	host, portStr, err := net.SplitHostPort(t)
	if err == nil {
		portNum, convErr := strconv.Atoi(portStr)
		if convErr != nil || portNum <= 0 || portNum > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		return host, portNum, nil
	}

	return t, defaultPort, nil
}

// DetectIPVersion inspects an IP literal and returns IPVersion4 or IPVersion6.
func DetectIPVersion(ipStr string) model.IPVersion {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return model.IPVersionAuto
	}
	if ip.To4() != nil {
		return model.IPVersion4
	}
	return model.IPVersion6
}

// ResolveOneIP resolves host honoring explicit ResolveIP and IPVersion constraints.
func ResolveOneIP(ctx context.Context, host, resolveIP string, ipVer model.IPVersion) (string, model.IPVersion, error) {
	if resolveIP != "" {
		ip := net.ParseIP(strings.TrimSpace(resolveIP))
		if ip == nil {
			return "", model.IPVersionAuto, fmt.Errorf("invalid resolve_ip %q", resolveIP)
		}
		v := DetectIPVersion(ip.String())
		if ipVer != model.IPVersionAuto && v != ipVer {
			return "", v, fmt.Errorf("resolve_ip %q does not match requested ip_version %q", resolveIP, ipVer)
		}
		return ip.String(), v, nil
	}

	if ip := net.ParseIP(host); ip != nil {
		v := DetectIPVersion(ip.String())
		if ipVer != model.IPVersionAuto && v != ipVer {
			return "", v, fmt.Errorf("target IP %q does not match requested ip_version %q", host, ipVer)
		}
		return ip.String(), v, nil
	}

	network := "ip"
	switch ipVer {
	case model.IPVersion4:
		network = "ip4"
	case model.IPVersion6:
		network = "ip6"
	}

	ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil {
		return "", ipVer, err
	}
	if len(ips) == 0 {
		return "", ipVer, fmt.Errorf("no %s addresses found for %s", network, host)
	}
	chosen := ips[0]
	return chosen.String(), DetectIPVersion(chosen.String()), nil
}

// FormatTLSVersion returns a human-readable TLS version label.
func FormatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// CertSPKISHA256 computes the standard base64-encoded SHA-256 hash of a certificate's SubjectPublicKeyInfo.
func CertSPKISHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}
