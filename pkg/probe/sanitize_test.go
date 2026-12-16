package probe_test

import (
	"strings"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

func TestSanitizeURL_MalformedAndDoHSecrets(t *testing.T) {
	// Malformed URL that fails url.Parse (unclosed IPv6 bracket) must still scrub credentials & tokens!
	malformed := "https://alice:badpass99@[::1/login?access_token=tok_malformed_1&region=eu#token=frag_1"
	got := probe.SanitizeURL(malformed)
	for _, secret := range []string{"badpass99", "alice:", "tok_malformed_1", "frag_1"} {
		if strings.Contains(got, secret) {
			t.Fatalf("malformed URL leaked secret %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "region=eu") {
		t.Fatalf("expected benign param preserved in malformed URL: %s", got)
	}

	// DoH URL with secret API key query param
	doh := "https://user:dohpass@doh.example.com/dns-query?api_key=doh_key_secret&ct=dns"
	gotDoH := probe.SanitizeURL(doh)
	for _, secret := range []string{"dohpass", "user:", "doh_key_secret"} {
		if strings.Contains(gotDoH, secret) {
			t.Fatalf("DoH URL leaked secret %q: %s", secret, gotDoH)
		}
	}
	if !strings.Contains(gotDoH, "ct=dns") {
		t.Fatalf("expected benign DoH param preserved: %s", gotDoH)
	}
}
