package geoip

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

const DefaultFallbackGeoEndpoint = "https://ipwho.is/%s"

type cachedGeoEntry struct {
	info      probe.GeoInfo
	found     bool
	expiresAt time.Time
}

// CachedFallbackLookup wraps a primary offline MMDB lookup with an optional bounded-cache
// HTTPS GeoIP API fallback for public IPs when MaxMind MMDB files are not configured.
type CachedFallbackLookup struct {
	primary          probe.GeoLookup
	endpointTemplate string
	client           *http.Client
	ttl              time.Duration
	maxEntries       int

	mu    sync.RWMutex
	cache map[string]cachedGeoEntry
}

// NewCachedFallbackLookup constructs a fallback GeoLookup using endpointTemplate (defaults to ipwho.is).
func NewCachedFallbackLookup(primary probe.GeoLookup, endpointTemplate string) *CachedFallbackLookup {
	if primary == nil {
		primary = probe.NoopGeoLookup{}
	}
	ep := strings.TrimSpace(endpointTemplate)
	if ep == "" {
		ep = DefaultFallbackGeoEndpoint
	}
	return &CachedFallbackLookup{
		primary:          primary,
		endpointTemplate: ep,
		client:           &http.Client{Timeout: 2 * time.Second},
		ttl:              24 * time.Hour,
		maxEntries:       8192,
		cache:            make(map[string]cachedGeoEntry),
	}
}

// LookupIP tries the primary offline lookup first, then checks the cache / fallback endpoint for public IPs.
func (f *CachedFallbackLookup) LookupIP(ip net.IP) (probe.GeoInfo, bool) {
	if ip == nil {
		return probe.GeoInfo{}, false
	}
	if info, ok := f.primary.LookupIP(ip); ok && (info.Country != "" || info.ASN > 0) {
		return info, true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return probe.GeoInfo{}, false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return probe.GeoInfo{}, false
	}

	key := addr.String()
	now := time.Now()
	f.mu.RLock()
	ent, hit := f.cache[key]
	f.mu.RUnlock()
	if hit && now.Before(ent.expiresAt) {
		return ent.info, ent.found
	}

	info, found := f.queryRemote(key)
	f.mu.Lock()
	if len(f.cache) >= f.maxEntries {
		for k, v := range f.cache {
			if now.After(v.expiresAt) {
				delete(f.cache, k)
			}
		}
		if len(f.cache) >= f.maxEntries {
			// Evict one arbitrary entry to keep cache strictly bounded.
			for k := range f.cache {
				delete(f.cache, k)
				break
			}
		}
	}
	ttl := f.ttl
	if !found {
		ttl = 5 * time.Minute
	}
	f.cache[key] = cachedGeoEntry{info: info, found: found, expiresAt: now.Add(ttl)}
	f.mu.Unlock()

	return info, found
}

func (f *CachedFallbackLookup) queryRemote(ipStr string) (probe.GeoInfo, bool) {
	target := f.endpointTemplate
	if strings.Contains(target, "%s") {
		target = fmt.Sprintf(target, url.PathEscape(ipStr))
	} else {
		target = strings.TrimRight(target, "/") + "/" + url.PathEscape(ipStr)
	}
	resp, err := f.client.Get(target)
	if err != nil {
		return probe.GeoInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return probe.GeoInfo{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return probe.GeoInfo{}, false
	}

	// Support both ipwho.is schema and ip-api.com / ipinfo-style JSON schemas.
	var payload struct {
		Success     *bool  `json:"success"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Connection  *struct {
			ASN uint   `json:"asn"`
			ISP string `json:"isp"`
			Org string `json:"org"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return probe.GeoInfo{}, false
	}
	if payload.Success != nil && !*payload.Success {
		return probe.GeoInfo{}, false
	}

	var info probe.GeoInfo
	if len(payload.CountryCode) == 2 {
		info.Country = strings.ToUpper(payload.CountryCode)
	} else if len(payload.Country) == 2 {
		info.Country = strings.ToUpper(payload.Country)
	}
	info.City = strings.TrimSpace(payload.City)

	if payload.Connection != nil {
		info.ASN = payload.Connection.ASN
		info.ISP = strings.TrimSpace(payload.Connection.ISP)
		if info.ISP == "" {
			info.ISP = strings.TrimSpace(payload.Connection.Org)
		}
	}
	if info.ISP == "" {
		info.ISP = strings.TrimSpace(payload.ISP)
		if info.ISP == "" {
			info.ISP = strings.TrimSpace(payload.Org)
		}
	}
	if info.ASN == 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(payload.AS)), "AS") {
		fields := strings.Fields(payload.AS)
		if len(fields) > 0 {
			numStr := strings.TrimPrefix(strings.ToUpper(fields[0]), "AS")
			if v, pErr := strconv.ParseUint(numStr, 10, 64); pErr == nil {
				info.ASN = uint(v)
			}
		}
	}

	if info.Country == "" && info.ASN == 0 && info.ISP == "" {
		return probe.GeoInfo{}, false
	}
	return info, true
}
