package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	privateKeyRe  = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	awsKeyRe      = regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`)
	githubTokenRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b`)
	googleKeyRe   = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	slackTokenRe  = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	stripeKeyRe   = regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)
	azureKeyRe    = regexp.MustCompile(`(?i)AccountKey=[A-Za-z0-9+/]{40,}={0,2}`)
	jwtRe         = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`)
	bearerRe      = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-_\.]{16,}`)
	dbURLRe       = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:'"<>]+:[^\s@'"<>]+@[^\s'"<>]+`)
	envSecretRe   = regexp.MustCompile(`(?i)(\b[A-Z0-9_\-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|APP[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_\-]*\s*[:=]\s*["']?)([^\s"',;]{6,})(["']?)`)
	assignRe      = regexp.MustCompile(`(?i)(\b(?:api[_-]?key|secret[_-]?key|app[_-]?secret|access[_-]?token|auth[_-]?token|jwt[_-]?secret|client[_-]?secret|password|passwd|secret)\s*[:=]\s*["']?)([^\s"',;]{6,})(["']?)`)
	emailRe       = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)
	phoneRe       = regexp.MustCompile(`(?:\+234|0)[789][01][0-9]{8}\b`)
	tinRe         = regexp.MustCompile(`\b\d{8}-\d{4}\b`)
	longNumberRe  = regexp.MustCompile(`\b\d{10,}\b`)
)

// String masks secrets, personal data and long identifiers in text intended
// for reports, logs, annotations or comments. It is a safety net: findings
// also mask the exact matched value before this runs.
func String(s string) string {
	if s == "" {
		return s
	}
	s = privateKeyRe.ReplaceAllString(s, "[REDACTED:PRIVATE_KEY]")
	s = dbURLRe.ReplaceAllString(s, "[REDACTED:DB_URL]")
	s = awsKeyRe.ReplaceAllString(s, "[REDACTED:AWS_KEY]")
	s = githubTokenRe.ReplaceAllString(s, "[REDACTED:GITHUB_TOKEN]")
	s = googleKeyRe.ReplaceAllString(s, "[REDACTED:GOOGLE_KEY]")
	s = slackTokenRe.ReplaceAllString(s, "[REDACTED:SLACK_TOKEN]")
	s = stripeKeyRe.ReplaceAllString(s, "[REDACTED:PAYMENT_KEY]")
	s = azureKeyRe.ReplaceAllString(s, "[REDACTED:AZURE_KEY]")
	s = jwtRe.ReplaceAllString(s, "[REDACTED:JWT]")
	s = bearerRe.ReplaceAllString(s, "Bearer [REDACTED:TOKEN]")
	s = envSecretRe.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = assignRe.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = emailRe.ReplaceAllString(s, "[REDACTED:EMAIL]")
	s = phoneRe.ReplaceAllString(s, "[REDACTED:PHONE]")
	s = tinRe.ReplaceAllString(s, "[REDACTED:TIN]")
	s = longNumberRe.ReplaceAllString(s, "[REDACTED:NUMBER]")
	return s
}

// MaskMatch replaces the byte range of a matched value with a redaction
// marker, then applies the generic redaction pass to the rest of the line.
func MaskMatch(line string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(line) {
		end = len(line)
	}
	if start > end {
		start = end
	}
	masked := line[:start] + "[REDACTED]" + line[end:]
	masked = String(masked)
	return truncate(strings.TrimSpace(masked), 200)
}

// Snippet trims a long line and masks secrets and personal data.
func Snippet(line string) string {
	line = strings.TrimSpace(line)
	line = truncate(line, 200)
	return String(line)
}

// Hash returns a short stable fingerprint for evidence references.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}

// MaskNumber keeps a short hint so an investigator can correlate a finding
// without exposing the full identifier.
func MaskNumber(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= 4 {
		return "[REDACTED]"
	}
	return string(runes[:2]) + strings.Repeat("*", len(runes)-4) + string(runes[len(runes)-2:])
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}
