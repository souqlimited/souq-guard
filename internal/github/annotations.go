package github

import (
	"fmt"
	"strings"

	"github.com/souqlimited/souq-guard/internal/model"
	"github.com/souqlimited/souq-guard/internal/redact"
)

// MaxAnnotations caps how many workflow command annotations are emitted, to
// stay within the GitHub Actions annotation limits.
const MaxAnnotations = 50

// EscapeProperty escapes a workflow command property value.
func EscapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C").Replace(s)
}

// EscapeMessage escapes a workflow command message.
func EscapeMessage(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// AnnotationLevel returns error, warning or notice for a finding. A finding is
// only an error when the gate is enforced, that is mode block or fix.
func AnnotationLevel(f model.Finding, enforced bool) string {
	if enforced && f.Blocking {
		return "error"
	}
	if f.Severity.Rank() <= model.SeverityLow.Rank() {
		return "notice"
	}
	return "warning"
}

// Annotation renders a GitHub Actions workflow command for a finding. Message
// and properties are redacted before escaping.
func Annotation(f model.Finding, enforced bool) string {
	msg := fmt.Sprintf("%s (%s, confidence %s): %s", f.Title, f.Severity.Label(), f.Confidence.Label(), f.Remediation)
	msg = redact.String(strings.TrimSpace(msg))
	props := []string{
		"title=" + EscapeProperty("Souq Guard "+f.RuleID),
		"file=" + EscapeProperty(f.File),
	}
	if f.Line > 0 {
		props = append(props, fmt.Sprintf("line=%d", f.Line))
	}
	if f.Column > 0 {
		props = append(props, fmt.Sprintf("col=%d", f.Column))
	}
	return fmt.Sprintf("::%s %s::%s", AnnotationLevel(f, enforced), strings.Join(props, ","), EscapeMessage(msg))
}

// Annotations renders workflow commands for a list of findings, capped at
// MaxAnnotations.
func Annotations(findings []model.Finding, enforced bool) []string {
	out := make([]string, 0, len(findings))
	for i, f := range findings {
		if i >= MaxAnnotations {
			break
		}
		out = append(out, Annotation(f, enforced))
	}
	return out
}
