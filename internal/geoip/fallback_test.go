package geoip

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCachedFallbackLookup_PublicCachedAndPrivateSkipped(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":      true,
			"country_code": "SG",
			"city":         "Singapore",
			"connection": map[string]any{
				"asn": 7473,
				"isp": "Singapore Telecommunications",
			},
		})
	}))
	defer ts.Close()

	fb := NewCachedFallbackLookup(nil, ts.URL+"/%s")

	// Private IP must never trigger remote API call.
	if _, ok := fb.LookupIP(net.ParseIP("172.22.0.1")); ok {
		t.Fatalf("expected private IP skipped")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("expected 0 remote hits for private IP, got %d", hits)
	}

	// First public IP call queries remote endpoint; second hits cache.
	info, ok := fb.LookupIP(net.ParseIP("198.51.100.42"))
	if !ok || info.Country != "SG" || info.ASN != 7473 || info.City != "Singapore" {
		t.Fatalf("unexpected fallback geo result: %+v ok=%v", info, ok)
	}
	info2, ok2 := fb.LookupIP(net.ParseIP("198.51.100.42"))
	if !ok2 || info2.ASN != 7473 {
		t.Fatalf("unexpected cached geo result: %+v", info2)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected exactly 1 remote call (2nd cached), got %d", hits)
	}
}
