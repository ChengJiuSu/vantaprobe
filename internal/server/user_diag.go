package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

const (
	maxProbePayloadBytes = 256 * 1024 // 256 KiB cap for /api/v1/probe/payload
	maxWSPingMessages    = 30
)

// EchoResponse is returned by GET /api/v1/echo so Web/Native clients can inspect
// their real public egress IP, IPv4/IPv6 version, GeoIP/ASN, and server clock skew.
type EchoResponse struct {
	ClientIP     string `json:"client_ip"`
	ClientIPAnon string `json:"client_ip_anon"`
	IPVersion    string `json:"ip_version"` // "ipv4", "ipv6", or "unknown"
	IsPrivateIP  bool   `json:"is_private_ip,omitempty"`
	Country      string `json:"country,omitempty"`
	ASN          uint   `json:"asn,omitempty"`
	ISP          string `json:"isp,omitempty"`
	ServerTimeMS int64  `json:"server_time_ms"`
	ServerTime   string `json:"server_time"`
	Protocol     string `json:"protocol"`
}

// WebDiagConfigResponse provides safe, whitelisted targets and endpoints to /diag.
// Clients NEVER supply arbitrary target URLs; all targets come strictly from server configuration.
type WebDiagConfigResponse struct {
	Enabled            bool                   `json:"enabled"`
	RequireTicket      bool                   `json:"require_ticket"`
	ProfileName        string                 `json:"profile_name"`
	Region             string                 `json:"region,omitempty"`
	IPv4EchoURL        string                 `json:"ipv4_echo_url,omitempty"`
	IPv6EchoURL        string                 `json:"ipv6_echo_url,omitempty"`
	DNSEchoDomain      string                 `json:"dns_echo_domain,omitempty"`
	FallbackUploadURLs []string               `json:"fallback_upload_urls,omitempty"`
	AvailableProfiles  []profileMetadata      `json:"available_profiles,omitempty"`
	Targets            []config.WebDiagTarget `json:"targets"`
	Ticket             *DiagTicket            `json:"ticket,omitempty"`
}

func setPublicProbeCORS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-VantaProbe-Ticket")
	w.Header().Set("Timing-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
}

func (s *Server) isUserDiagEnabled() bool {
	if s.cfg == nil || s.cfg.UserDiag.Enabled == nil {
		return true
	}
	return *s.cfg.UserDiag.Enabled
}

// handleEcho returns the caller's public egress IP, GeoIP/ASN metadata, negotiated protocol, and server UTC timestamp.
func (s *Server) handleEcho(w http.ResponseWriter, r *http.Request) {
	setPublicProbeCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	clientIP := s.extractClientIP(r)
	if !s.probeLimiter.Allow("echo:" + clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}

	ipVer := "unknown"
	var country, isp string
	var asn uint
	if parsed := net.ParseIP(strings.TrimSpace(clientIP)); parsed != nil {
		if parsed.To4() != nil {
			ipVer = "ipv4"
		} else {
			ipVer = "ipv6"
		}
		if info, ok := s.geo.LookupIP(parsed); ok {
			country = info.Country
			asn = info.ASN
			isp = info.ISP
		}
	}

	now := time.Now().UTC()
	writeJSON(w, http.StatusOK, EchoResponse{
		ClientIP:     clientIP,
		ClientIPAnon: AnonymizeIP(clientIP),
		IPVersion:    ipVer,
		IsPrivateIP:  isPrivateOrLocalIP(clientIP),
		Country:      country,
		ASN:          asn,
		ISP:          isp,
		ServerTimeMS: now.UnixMilli(),
		ServerTime:   now.Format(time.RFC3339Nano),
		Protocol:     r.Proto,
	})
}

// handleProbePayload serves deterministic payload bytes (4KB..256KB) with Timing-Allow-Origin: *
// so browsers can reliably measure DNS/TCP/TLS/TTFB, 16KB stall behavior, and download throughput.
func (s *Server) handleProbePayload(w http.ResponseWriter, r *http.Request) {
	setPublicProbeCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	clientIP := s.extractClientIP(r)
	if !s.probeLimiter.Allow("payload:" + clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}

	size := 4096
	if raw := strings.TrimSpace(r.URL.Query().Get("bytes")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			size = v
		}
	}
	if size > maxProbePayloadBytes {
		size = maxProbePayloadBytes
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.Header().Set("X-VantaProbe-Bytes", strconv.Itoa(size))
	w.WriteHeader(http.StatusOK)
	if size > 0 {
		_, _ = w.Write(bytes.Repeat([]byte("V"), size))
	}
}

// handleProbeWS is a lightweight WebSocket ping/echo endpoint used by /diag to measure
// continuous RTT (min/P50/P95), jitter, and loss directly from a user's browser.
func (s *Server) handleProbeWS(w http.ResponseWriter, r *http.Request) {
	clientIP := s.extractClientIP(r)
	if !s.probeLimiter.Allow("ws:" + clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		s.logger.Warn("probe websocket accept failed",
			"component", "user_diag",
			"proto", r.Proto,
			"upgrade", r.Header.Get("Upgrade"),
			"connection", r.Header.Get("Connection"),
			"err", err,
		)
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1024)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	for i := 0; i < maxWSPingMessages; i++ {
		msgType, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if err := conn.Write(ctx, msgType, data); err != nil {
			return
		}
	}
	_ = conn.Close(websocket.StatusNormalClosure, "probe complete")
}

// handleDNSEchoLookup returns the recursive DNS resolver (LDNS) IP recorded by the built-in DNS Echo responder.
func (s *Server) handleDNSEchoLookup(w http.ResponseWriter, r *http.Request) {
	setPublicProbeCORS(w, r)
	token := strings.ToLower(strings.TrimSpace(r.PathValue("token")))
	if !safeDNSEchoTokenPattern.MatchString(token) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid dns echo token"})
		return
	}
	if s.dnsEcho == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "dns echo not enabled"})
		return
	}
	obs, ok := s.dnsEcho.Lookup(token)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no dns observation found yet for token"})
		return
	}
	writeJSON(w, http.StatusOK, obs)
}

// handleWebDiagConfig returns the whitelisted target list and configuration for the /diag self-check page.
func (s *Server) handleWebDiagConfig(w http.ResponseWriter, r *http.Request) {
	setPublicProbeCORS(w, r)
	if !s.isUserDiagEnabled() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user self-check is disabled"})
		return
	}

	reqProfile := strings.TrimSpace(r.URL.Query().Get("profile"))
	reqTicket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	var activeTicket *DiagTicket
	if reqTicket != "" {
		t, err := s.tickets.Get(reqTicket)
		if err != nil {
			status := http.StatusNotFound
			if errors.Is(err, errTicketExpired) || errors.Is(err, errTicketExhausted) {
				status = http.StatusGone
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		activeTicket = t
		if t.Profile != "" && reqProfile == "" {
			reqProfile = t.Profile
		}
	}

	if reqProfile == "" && s.cfg != nil {
		reqProfile = strings.TrimSpace(s.cfg.UserDiag.DefaultProfile)
	}

	profiles := s.listAvailableProfiles()
	targets := make([]config.WebDiagTarget, 0)
	profileName := "web-self-check"
	region := ""

	// 1. If a whitelisted profile name is specified or available, extract its HTTP(S) targets.
	if reqProfile != "" {
		if prof, err := s.loadWhitelistedProfile(reqProfile); err == nil && prof != nil {
			profileName = prof.Name
			region = prof.Region
			for _, t := range prof.Targets {
				u := strings.TrimSpace(t.URL)
				if u == "" && t.Host != "" {
					scheme := "https"
					if t.Port == 80 {
						scheme = "http"
					}
					u = scheme + "://" + t.Host
				}
				if parsed, pErr := url.Parse(u); pErr == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
					expStatus := 200
					if len(t.ExpectedStatuses) > 0 {
						expStatus = t.ExpectedStatuses[0]
					}
					targets = append(targets, config.WebDiagTarget{
						Name:           t.Name,
						URL:            u,
						Region:         prof.Region,
						Check16KBStall: t.Check16KBStall,
						ExpectedStatus: expStatus,
					})
				}
			}
		}
	}

	// 2. Include explicitly configured user_diag.targets (whitelisted by operator).
	if s.cfg != nil && len(s.cfg.UserDiag.Targets) > 0 {
		for _, wt := range s.cfg.UserDiag.Targets {
			if parsed, pErr := url.Parse(strings.TrimSpace(wt.URL)); pErr == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
				targets = append(targets, wt)
			}
		}
	}

	// 3. Always include the built-in self-hosted VantaProbe payload probes so /diag works out-of-the-box.
	if len(targets) == 0 {
		targets = append(targets,
			config.WebDiagTarget{
				Name:           "VantaProbe Edge (4KB Quick Check)",
				URL:            "/api/v1/probe/payload?bytes=4096",
				ExpectedStatus: 200,
			},
			config.WebDiagTarget{
				Name:           "VantaProbe Edge (64KB / 16KB-Stall Check)",
				URL:            "/api/v1/probe/payload?bytes=65536",
				Check16KBStall: true,
				ExpectedStatus: 200,
			},
		)
	}

	if activeTicket != nil && activeTicket.Region != "" {
		region = activeTicket.Region
	}

	var ucfg config.UserDiagConfig
	if s.cfg != nil {
		ucfg = s.cfg.UserDiag
	}

	writeJSON(w, http.StatusOK, WebDiagConfigResponse{
		Enabled:            true,
		RequireTicket:      ucfg.RequireTicket,
		ProfileName:        profileName,
		Region:             region,
		IPv4EchoURL:        ucfg.IPv4EchoURL,
		IPv6EchoURL:        ucfg.IPv6EchoURL,
		DNSEchoDomain:      ucfg.DNSEchoDomain,
		FallbackUploadURLs: ucfg.FallbackUploadURLs,
		AvailableProfiles:  profiles,
		Targets:            targets,
		Ticket:             activeTicket,
	})
}

// handleCreateTicket issues a new support diagnostic ticket (admin-authenticated).
func (s *Server) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.authenticateAdmin(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	var req struct {
		Profile  string `json:"profile"`
		Region   string `json:"region"`
		Note     string `json:"note"`
		TTLHours int    `json:"ttl_hours"`
		MaxUses  int    `json:"max_uses"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ticket request JSON"})
		return
	}
	if req.Profile != "" && !safeProfileNamePattern.MatchString(req.Profile) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile name"})
		return
	}
	ttl := 24 * time.Hour
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	t := s.tickets.Create(req.Profile, req.Region, req.Note, user, ttl, req.MaxUses)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ticket":     t,
		"share_path": "/t/" + t.ID,
	})
}

// handleListTickets lists active support diagnostic tickets (admin-authenticated).
func (s *Server) handleListTickets(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tickets": s.tickets.List(),
	})
}

// handleImportOfflineReport allows ops/support to import an offline JSON DiagReport collected
// from a dead-network player who could not reach the server directly.
func (s *Server) handleImportOfflineReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminAuth(w, r) {
		return
	}
	s.ingestDiagReport(w, r, true)
}

func (s *Server) listAvailableProfiles() []profileMetadata {
	if s.cfg == nil || strings.TrimSpace(s.cfg.ProfilesDir) == "" {
		return nil
	}
	dir := strings.TrimSpace(s.cfg.ProfilesDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]profileMetadata, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		prof, err := diagnose.LoadProfile(fullPath)
		if err != nil {
			continue
		}
		baseName := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		out = append(out, profileMetadata{
			Name:        baseName,
			Description: prof.Description,
			Region:      prof.Region,
			Targets:     len(prof.Targets),
		})
	}
	return out
}

func (s *Server) loadWhitelistedProfile(name string) (*model.DiagProfile, error) {
	if s.cfg == nil || strings.TrimSpace(s.cfg.ProfilesDir) == "" {
		return nil, os.ErrNotExist
	}
	if !safeProfileNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return nil, errors.New("invalid profile name")
	}
	absDir, err := filepath.Abs(strings.TrimSpace(s.cfg.ProfilesDir))
	if err != nil {
		return nil, err
	}
	candidates := []string{name}
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".json") {
		candidates = []string{name + ".yaml", name + ".yml", name + ".json"}
	}
	for _, cand := range candidates {
		p := filepath.Join(absDir, cand)
		rel, rErr := filepath.Rel(absDir, p)
		if rErr != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if st, sErr := os.Stat(p); sErr == nil && !st.IsDir() {
			return diagnose.LoadProfile(p)
		}
	}
	return nil, os.ErrNotExist
}
