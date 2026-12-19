package rules_test

import (
	"testing"

	"github.com/souqlimited/souq-guard/internal/rules"
)

func TestLoadCatalog(t *testing.T) {
	cat, err := rules.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	if cat.Version != "2026.12.1" {
		t.Fatalf("unexpected ruleset version %q", cat.Version)
	}
	want := []string{
		"NG-PII-BVN", "NG-PII-NIN", "NG-PII-TIN", "NG-PII-ACCOUNT", "NG-PII-PHONE",
		"SEC-AWS-ACCESS-KEY", "SEC-PRIVATE-KEY", "SEC-DB-URL", "SEC-GITHUB-TOKEN", "SEC-STRIPE-KEY",
		"IAC-TF-PUBLIC-STORAGE", "IAC-K8S-PRIVILEGED", "IAC-COMPOSE-DOCKER-SOCKET",
		"GH-WF-PULL-REQUEST-TARGET", "GH-WF-UNPINNED-ACTION", "GH-WF-WRITE-ALL-PERMISSIONS",
		"GH-WF-OIDC-PR-TARGET", "GH-WF-OIDC-WORKFLOW-SCOPE", "GH-WF-MISSING-ENVIRONMENT",
		"NG-PII-LOGGED", "NG-PII-ERROR-DETAIL", "NG-PII-UNMASKED-RESPONSE",
		"NG-PII-CONSENT-MISSING", "NG-PRIVACY-NOTICE-MISSING", "NG-PII-RETENTION-MISSING",
	}
	for _, id := range want {
		r, ok := cat.Lookup(id)
		if !ok {
			t.Errorf("missing rule %s", id)
			continue
		}
		if r.Detection.Type == rules.TypeWorkflowAnalyzer {
			continue
		}
		if cat.Regex(id) == nil {
			t.Errorf("rule %s has no compiled regex", id)
		}
	}
	if len(cat.Order) != len(cat.Rules) {
		t.Errorf("order length %d does not match rules %d", len(cat.Order), len(cat.Rules))
	}
}

func TestPathFilters(t *testing.T) {
	cat, err := rules.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	cases := []struct {
		rule string
		path string
		want bool
	}{
		{"GH-WF-PULL-REQUEST-TARGET", ".github/workflows/deploy.yml", true},
		{"GH-WF-PULL-REQUEST-TARGET", ".github/workflows/nested/deploy.yml", false},
		{"GH-WF-PULL-REQUEST-TARGET", "deploy.yml", false},
		{"IAC-TF-PUBLIC-STORAGE", "infra/main.tf", true},
		{"IAC-TF-PUBLIC-STORAGE", "infra/main.yaml", false},
		{"NG-PII-BVN", "src/customer.ts", true},
	}
	for _, tc := range cases {
		if got := cat.PathAllowed(tc.rule, tc.path); got != tc.want {
			t.Errorf("PathAllowed(%s, %s) = %v, want %v", tc.rule, tc.path, got, tc.want)
		}
	}
}

func TestUnlessAndContextHelpers(t *testing.T) {
	cat, err := rules.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	if !cat.UnlessMatches("NG-PII-LOGGED", `console.log("bvn", maskBvn(customer.bvn));`) {
		t.Error("masked log line should suppress the rule")
	}
	if cat.UnlessMatches("NG-PII-LOGGED", `console.log("bvn", customer.bvn);`) {
		t.Error("unmasked log line must not be suppressed")
	}
	if !cat.ContextAbsentHolds("NG-PII-CONSENT-MISSING", `<input name="bvn" />`) {
		t.Error("expected consent to be reported as missing")
	}
	if cat.ContextAbsentHolds("NG-PII-CONSENT-MISSING", `<input name="bvn" /><label>I consent</label>`) {
		t.Error("expected a consent marker in the file to satisfy the context rule")
	}
	if !cat.ContextAbsentHolds("NG-PII-RETENTION-MISSING", "bvn: string;") {
		t.Error("expected retention to be reported as missing")
	}
	if cat.ContextAbsentHolds("NG-PII-RETENTION-MISSING", "bvn: string;\nretentionDays: number;") {
		t.Error("expected a retention marker in the file to satisfy the context rule")
	}
}

func TestApplyFix(t *testing.T) {
	cat, err := rules.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	cases := []struct {
		rule string
		line string
		want string
	}{
		{"IAC-TF-PUBLIC-STORAGE", `  acl = "public-read"`, `  acl = "private"`},
		{"IAC-TF-PUBLIC-DB", `  publicly_accessible = true`, `  publicly_accessible = false`},
		{"IAC-TF-ENCRYPTION-OFF", `  storage_encrypted = false`, `  storage_encrypted = true`},
		{"IAC-K8S-PRIVILEGED", `        privileged: true`, `        privileged: false`},
		{"IAC-K8S-HOST-NAMESPACE", `      hostNetwork: true`, `      hostNetwork: false`},
		{"GH-WF-WRITE-ALL-PERMISSIONS", `permissions: write-all`, `permissions: read-all`},
	}
	for _, tc := range cases {
		got, ok := cat.ApplyFix(tc.rule, tc.line)
		if !ok || got != tc.want {
			t.Errorf("ApplyFix(%s, %q) = %q, %v; want %q", tc.rule, tc.line, got, ok, tc.want)
		}
	}
	if _, ok := cat.ApplyFix("IAC-TF-PUBLIC-STORAGE", `  acl = "private"`); ok {
		t.Error("expected no fix when line already complies")
	}
	if _, ok := cat.ApplyFix("NG-PII-BVN", "bvn = 23456789012"); ok {
		t.Error("PII rule must not define an autofix")
	}
}
