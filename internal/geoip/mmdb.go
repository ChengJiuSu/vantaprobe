package geoip

import (
	"fmt"
	"net"

	"github.com/oschwald/maxminddb-golang"

	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Reader provides offline GeoLite2-ASN and GeoLite2-City lookups satisfying probe.GeoLookup.
type Reader struct {
	asnDB  *maxminddb.Reader
	cityDB *maxminddb.Reader
}

// Open opens optional MaxMind MMDB database files. Empty paths are skipped gracefully;
// if neither path is provided, Open returns a safe no-op Reader.
func Open(asnPath, cityPath string) (*Reader, error) {
	r := &Reader{}
	if asnPath != "" {
		db, err := maxminddb.Open(asnPath)
		if err != nil {
			return nil, fmt.Errorf("open ASN mmdb %q: %w", asnPath, err)
		}
		r.asnDB = db
	}
	if cityPath != "" {
		db, err := maxminddb.Open(cityPath)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("open City mmdb %q: %w", cityPath, err)
		}
		r.cityDB = db
	}
	return r, nil
}

// Close releases open MMDB handles.
func (r *Reader) Close() error {
	if r == nil {
		return nil
	}
	var firstErr error
	if r.asnDB != nil {
		if err := r.asnDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.asnDB = nil
	}
	if r.cityDB != nil {
		if err := r.cityDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.cityDB = nil
	}
	return firstErr
}

// LookupIP resolves ASN, ISP, Country ISO code, and City name for ip.
func (r *Reader) LookupIP(ip net.IP) (probe.GeoInfo, bool) {
	if r == nil || ip == nil {
		return probe.GeoInfo{}, false
	}
	var info probe.GeoInfo
	var found bool

	if r.asnDB != nil {
		var asnRec struct {
			Number uint   `maxminddb:"autonomous_system_number"`
			Org    string `maxminddb:"autonomous_system_organization"`
		}
		if err := r.asnDB.Lookup(ip, &asnRec); err == nil && (asnRec.Number != 0 || asnRec.Org != "") {
			info.ASN = asnRec.Number
			info.ISP = asnRec.Org
			found = true
		}
	}

	if r.cityDB != nil {
		var cityRec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
			City struct {
				Names map[string]string `maxminddb:"names"`
			} `maxminddb:"city"`
		}
		if err := r.cityDB.Lookup(ip, &cityRec); err == nil {
			if cityRec.Country.ISOCode != "" {
				info.Country = cityRec.Country.ISOCode
				found = true
			}
			if en := cityRec.City.Names["en"]; en != "" {
				info.City = en
				found = true
			}
		}
	}

	return info, found
}
