package storage

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParseCanonicalTarget extracts canonical lowercase host (without trailing dot or IPv6 brackets,
// with IPv6 canonicalized via net.IP.String()), effective port, and normalized URL path.
func ParseCanonicalTarget(raw, proto string) (host string, port int, path string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "/"
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0, "/"
		}
		host = NormalizeHost(u.Hostname())
		if pStr := u.Port(); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		} else if strings.EqualFold(u.Scheme, "http") {
			port = 80
		} else if strings.EqualFold(u.Scheme, "https") {
			port = 443
		}
		return host, port, NormalizePath(u.Path)
	}

	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), DefaultPortForProto(proto), "/"
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		p, _ := strconv.Atoi(pStr)
		return NormalizeHost(h), p, "/"
	}
	return NormalizeHost(s), DefaultPortForProto(proto), "/"
}

// NormalizeHost canonicalizes hostnames and IPv4/IPv6 literals.
func NormalizeHost(h string) string {
	s := strings.TrimSpace(h)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSuffix(s, ".")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return strings.ToLower(s)
}

// NormalizePath canonicalizes URL paths (empty becomes "/").
func NormalizePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return trimmed
}

// DefaultPortForProto returns the default transport port for port-scoped protocols.
func DefaultPortForProto(proto string) int {
	switch normalizeProtocol(proto) {
	case "tcp", "tls", "http", "quic":
		return 443
	case "udp":
		return 9000
	case "pmtu":
		return 33434
	default:
		return 0
	}
}

func normalizeProtocol(proto string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "https" {
		return "http"
	}
	return p
}

func fillCanonicalTarget(rec *ProbeRunRecord) {
	rec.Protocol = normalizeProtocol(rec.Protocol)
	rec.Region = strings.ToUpper(strings.TrimSpace(rec.Region))
	rec.Country = strings.ToUpper(strings.TrimSpace(rec.Country))

	h, p, pa := ParseCanonicalTarget(rec.Target, rec.Protocol)
	if rec.TargetHost == "" {
		rec.TargetHost = h
	} else {
		rec.TargetHost = NormalizeHost(rec.TargetHost)
	}
	if rec.TargetPort == 0 {
		rec.TargetPort = p
	}
	if rec.TargetPath == "" {
		rec.TargetPath = pa
	} else {
		rec.TargetPath = NormalizePath(rec.TargetPath)
	}
}
