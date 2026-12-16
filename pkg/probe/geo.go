package probe

import "net"

// GeoInfo contains offline ASN/ISP/Geography metadata for an IP address.
type GeoInfo struct {
	ASN     uint
	ISP     string
	Country string
	City    string
}

// GeoLookup resolves IP addresses to GeoInfo without coupling pkg/probe to internal/geoip.
type GeoLookup interface {
	LookupIP(ip net.IP) (GeoInfo, bool)
}

// NoopGeoLookup is a safe default GeoLookup used when no offline MMDB databases are configured.
type NoopGeoLookup struct{}

// LookupIP always returns false.
func (NoopGeoLookup) LookupIP(net.IP) (GeoInfo, bool) {
	return GeoInfo{}, false
}
