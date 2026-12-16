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

func TestSanitizeURL_InvalidPercentEscapesInQuery(t *testing.T) {
	cases := []struct {
		raw     string
		secrets []string
		keep    []string
	}{
		{
			raw:     "https://cb.game.test/oauth?bad=%ZZ&code=secret_auth_999&access%5Ftoken=tok_enc_888&ok=1",
			secrets: []string{"secret_auth_999", "tok_enc_888"},
			keep:    []string{"ok=1"},
		},
		{
			raw:     "https://cb.game.test/oauth?code=%ZZsecret_val_777&region=eu",
			secrets: []string{"secret_val_777"},
			keep:    []string{"region=eu"},
		},
		{
			raw:     "https://cb.game.test/oauth?region=ru;access_token=%GGsemi_secret_555",
			secrets: []string{"semi_secret_555"},
			keep:    []string{"region=ru"},
		},
	}

	for _, tc := range cases {
		got := probe.SanitizeURL(tc.raw)
		for _, secret := range tc.secrets {
			if strings.Contains(got, secret) {
				t.Errorf("raw=%q leaked secret %q -> %q", tc.raw, secret, got)
			}
		}
		for _, k := range tc.keep {
			if !strings.Contains(got, k) {
				t.Errorf("raw=%q dropped benign param %q -> %q", tc.raw, k, got)
			}
		}
	}
}
