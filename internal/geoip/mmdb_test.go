package geoip_test

import (
	"net"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/internal/geoip"
)

func TestOpen_EmptyPathsNoopFallback(t *testing.T) {
	r, err := geoip.Open("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer r.Close()

	info, ok := r.LookupIP(net.ParseIP("1.1.1.1"))
	if ok || info.ASN != 0 || info.Country != "" {
		t.Fatalf("expected noop lookup, got ok=%v info=%+v", ok, info)
	}
}

func TestOpen_InvalidPathReturnsError(t *testing.T) {
	_, err := geoip.Open("/nonexistent/path/GeoLite2-ASN.mmdb", "")
	if err == nil {
		t.Fatalf("expected error for missing mmdb file")
	}
}
