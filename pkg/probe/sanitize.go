package probe

import (
	"net/url"
	"regexp"
	"strings"
)

var sensitiveParamSubstrings = []string{
	"token",
	"pass",
	"pwd",
	"secret",
	"key",
	"auth",
	"code",
	"sig",
	"session",
	"ticket",
	"cookie",
	"jwt",
	"cred",
	"oauth",
	"bearer",
	"grant",
	"state",
	"nonce",
}

var (
	embeddedURLRegex       = regexp.MustCompile(`https?://[^\s"'<>]+`)
	fallbackUserinfoRegex  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	fallbackSensitiveKVReg = regexp.MustCompile(`(?i)([?&#][^=&#\s]*(?:token|pass|pwd|secret|key|auth|code|sig|session|ticket|cookie|jwt|cred|oauth|bearer|grant|state|nonce)[^=&#\s]*=)[^&#\s]*`)
	fallbackFragmentKVReg  = regexp.MustCompile(`#[^#\s]*=[^#\s]*`)
)

// SanitizeURL removes URL credentials (userinfo/password) and redacts sensitive query parameters
// or OAuth fragments before storing or displaying URLs in probe results and diagnostic reports.
// Even if url.Parse fails on a malformed URL, fallback regex redaction ensures raw secrets are never returned.
func SanitizeURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return sanitizeMalformedURL(trimmed)
	}

	// Strip username/password completely.
	u.User = nil

	// Redact sensitive query parameter values while preserving parameter names and benign params.
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k, vals := range q {
			if isSensitiveParam(k) {
				redacted := make([]string, len(vals))
				for i := range redacted {
					redacted[i] = "REDACTED"
				}
				q[k] = redacted
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}

	// Redact fragments that carry key=value pairs (e.g., OAuth #access_token=...).
	if u.Fragment != "" && (strings.Contains(u.Fragment, "=") || isSensitiveParam(u.Fragment)) {
		u.Fragment = "REDACTED"
	}

	return u.String()
}

func sanitizeMalformedURL(s string) string {
	out := fallbackUserinfoRegex.ReplaceAllString(s, "$1")
	out = fallbackSensitiveKVReg.ReplaceAllString(out, "${1}REDACTED")
	out = fallbackFragmentKVReg.ReplaceAllString(out, "#REDACTED")
	// Final defense: if a malformed string still contains unparsed userinfo before a host/path delimiter, strip it.
	if idx := strings.Index(out, "://"); idx >= 0 {
		rest := out[idx+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			slash := strings.IndexAny(rest, "/?#")
			if slash == -1 || at < slash {
				out = out[:idx+3] + rest[at+1:]
			}
		}
	}
	return out
}

// SanitizeTextURLs scrubs any http:// or https:// URLs embedded inside error strings.
func SanitizeTextURLs(text string) string {
	if text == "" || !strings.Contains(text, "://") {
		return text
	}
	return embeddedURLRegex.ReplaceAllStringFunc(text, func(match string) string {
		// Preserve trailing punctuation commonly appended by fmt/net/http errors.
		suffix := ""
		for len(match) > 0 {
			last := match[len(match)-1]
			if last == ':' || last == ',' || last == ')' || last == ']' {
				suffix = string(last) + suffix
				match = match[:len(match)-1]
			} else {
				break
			}
		}
		return SanitizeURL(match) + suffix
	})
}

func isSensitiveParam(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	for _, sub := range sensitiveParamSubstrings {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}
