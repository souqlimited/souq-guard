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
	}
	for _, id := range want {
		if _, ok := cat.Lookup(id); !ok {
			t.Errorf("missing rule %s", id)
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
