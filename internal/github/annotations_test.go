package github

import (
	"strings"
	"testing"

	"github.com/souqlimited/souq-guard/internal/model"
)

func TestEscape(t *testing.T) {
	if got := EscapeProperty("a:b,c%d"); got != "a%3Ab%2Cc%25d" {
		t.Errorf("unexpected property escape: %q", got)
	}
	if got := EscapeMessage("line1\nline2 50%"); got != "line1%0Aline2 50%25" {
		t.Errorf("unexpected message escape: %q", got)
	}
}

func TestAnnotation(t *testing.T) {
	f := model.Finding{
		RuleID:      "SEC-STRIPE-KEY",
		Title:       "Live payment secret key exposed",
		Severity:    model.SeverityCritical,
		Confidence:  model.ConfidenceHigh,
		File:        "src/keys.ts",
		Line:        4,
		Column:      7,
		Remediation: "Roll the key now.",
		Blocking:    true,
	}
	warn := Annotation(f, false)
	if !strings.HasPrefix(warn, "::warning ") {
		t.Errorf("warn mode should emit warning: %s", warn)
	}
	enforced := Annotation(f, true)
	if !strings.HasPrefix(enforced, "::error ") {
		t.Errorf("block mode should emit error: %s", enforced)
	}
	for _, want := range []string{"title=Souq Guard SEC-STRIPE-KEY", "file=src/keys.ts", "line=4", "col=7", "Roll the key now."} {
		if !strings.Contains(enforced, want) {
			t.Errorf("annotation missing %q: %s", want, enforced)
		}
	}
	low := f
	low.Severity = model.SeverityLow
	low.Blocking = false
	if got := Annotation(low, true); !strings.HasPrefix(got, "::notice ") {
		t.Errorf("low severity should be notice: %s", got)
	}
}
