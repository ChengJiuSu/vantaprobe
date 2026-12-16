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
	fallbackSensitiveKVReg = regexp.MustCompile(`(?i)([?&#;][^=&#;\s]*(?:token|pass|pwd|secret|key|auth|code|sig|session|ticket|cookie|jwt|cred|oauth|bearer|grant|state|nonce)[^=&#;\s]*=)[^&#;\s]*`)
	fallbackFragmentKVReg  = regexp.MustCompile(`#[^#\s]*=[^#\s]*`)
)

// SanitizeURL removes URL credentials (userinfo/password) and redacts sensitive query parameters
// or OAuth fragments before storing or displaying URLs in probe results and diagnostic reports.
// Handles both valid URLs and malformed URLs / invalid percent-escapes without leaking secrets.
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

	// Explicitly check url.ParseQuery error because u.Query() silently discards malformed escape errors
	// and can skip redacting sensitive keys (e.g., ?bad=%ZZ&code=%ZZsecret).
	if u.RawQuery != "" {
		q, qErr := url.ParseQuery(u.RawQuery)
		if qErr != nil {
			u.RawQuery = sanitizeRawQuery(u.RawQuery)
		} else {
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
	}

	// Redact fragments that carry key=value pairs (e.g., OAuth #access_token=...).
	if u.Fragment != "" && (strings.Contains(u.Fragment, "=") || isSensitiveParam(u.Fragment)) {
		u.Fragment = "REDACTED"
	}

	return u.String()
}

// sanitizeRawQuery redacts sensitive query segments even when RawQuery contains invalid percent escapes.
func sanitizeRawQuery(rawQuery string) string {
	// Preserve original separator style (& vs ;) by splitting on & first, then ; within each part.
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		subParts := strings.Split(part, ";")
		for j, seg := range subParts {
			k, _, hasEq := strings.Cut(seg, "=")
			if !hasEq {
				continue
			}
			if isSensitiveRawKey(k) {
				subParts[j] = k + "=REDACTED"
			}
		}
		parts[i] = strings.Join(subParts, ";")
	}
	return strings.Join(parts, "&")
}

func isSensitiveRawKey(rawKey string) bool {
	if isSensitiveParam(rawKey) {
		return true
	}
	if decoded, err := url.QueryUnescape(rawKey); err == nil && isSensitiveParam(decoded) {
		return true
	}
	// Strip percent-escape sequences like %5F or invalid %ZZ to detect obfuscated keys such as access%5Ftoken.
	cleaned := regexp.MustCompile(`%[0-9a-zA-Z]{0,2}`).ReplaceAllString(rawKey, "_")
	return isSensitiveParam(cleaned)
}

func sanitizeMalformedURL(s string) string {
	out := fallbackUserinfoRegex.ReplaceAllString(s, "$1")
	if qIdx := strings.Index(out, "?"); qIdx >= 0 {
		prefix := out[:qIdx+1]
		rest := out[qIdx+1:]
		if fIdx := strings.Index(rest, "#"); fIdx >= 0 {
			out = prefix + sanitizeRawQuery(rest[:fIdx]) + rest[fIdx:]
		} else {
			out = prefix + sanitizeRawQuery(rest)
		}
	}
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
