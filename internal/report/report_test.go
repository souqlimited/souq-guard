package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/souqlimited/souq-guard/internal/model"
)

func sampleReport(mode string) *model.Report {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	r := &model.Report{
		Meta: model.Meta{
			Tool:           "souqguard",
			Version:        "0.1.0",
			RulesetVersion: "2026.12.1",
			RunID:          "run-abc123",
			Mode:           mode,
			Base:           "main",
			Head:           "HEAD",
			StartedAt:      now,
			FinishedAt:     now,
			ChangedFiles:   2,
			ScannedFiles:   2,
			Offline:        true,
		},
		Findings: []model.Finding{
			{
				RuleID:          "NG-PII-BVN",
				Title:           "Possible BVN exposed",
				Category:        "PII",
				Severity:        model.SeverityHigh,
				Confidence:      model.ConfidenceHigh,
				File:            "src/customer.ts",
				Line:            3,
				Column:          13,
				EndColumn:       24,
				Snippet:         `const bvn = "[REDACTED]";`,
				Description:     "An 11-digit number appears next to a BVN keyword.",
				WhyItMatters:    "BVN exposure can enable identity fraud.",
				Remediation:     "Remove the value and use synthetic test data.",
				ControlMappings: []string{"CBN CSF - CBN-CSF-4.1: Cyber risk identification", "NDPA - s.24 security of processing"},
				Tags:            []string{"souqguard", "pii", "nigeria"},
				Fingerprint:     "abcdef0123456789",
				Blocking:        true,
			},
			{
				RuleID:      "IAC-TF-PUBLIC-STORAGE",
				Title:       "Public storage ACL in Terraform",
				Category:    "IaC",
				Severity:    model.SeverityHigh,
				Confidence:  model.ConfidenceHigh,
				File:        "infra/main.tf",
				Line:        2,
				Column:      3,
				EndColumn:   21,
				Snippet:     `acl = "public-read"`,
				Remediation: "Use private ACLs.",
				Fingerprint: "1234567890abcdef",
				Blocking:    true,
				Suggestion:  `  acl = "private"`,
			},
		},
	}
	r.Summarize()
	return r
}

func TestRenderSARIF(t *testing.T) {
	r := sampleReport(model.ModeBlock)
	data, err := RenderSARIF(r)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("unexpected version %v", doc["version"])
	}
	runs := doc["runs"].([]any)
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "souqguard" {
		t.Fatalf("unexpected driver name %v", driver["name"])
	}
	rules := driver["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
	rule := rules[0].(map[string]any)
	props := rule["properties"].(map[string]any)
	if props["security-severity"] != "8.0" || props["severity"] != "high" {
		t.Fatalf("unexpected rule properties: %v", props)
	}
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	var res map[string]any
	for _, item := range results {
		if m := item.(map[string]any); m["ruleId"] == "NG-PII-BVN" {
			res = m
		}
	}
	if res == nil || res["level"] != "error" {
		t.Fatalf("unexpected result: %v", results)
	}
	loc := res["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	region := loc["region"].(map[string]any)
	if region["startLine"].(float64) != 3 || region["startColumn"].(float64) != 13 {
		t.Fatalf("unexpected region: %v", region)
	}
	snippet := region["snippet"].(map[string]any)["text"].(string)
	if !strings.Contains(snippet, "[REDACTED]") {
		t.Fatalf("snippet was not redacted: %q", snippet)
	}
	fp := res["partialFingerprints"].(map[string]any)
	if fp["souqGuard/v1"] != "abcdef0123456789" {
		t.Fatalf("unexpected fingerprint: %v", fp)
	}
}

func TestGateLogic(t *testing.T) {
	cases := []struct {
		mode string
		want bool
	}{
		{model.ModeWarn, false},
		{model.ModeBlock, true},
		{model.ModeFix, true},
	}
	for _, tc := range cases {
		r := sampleReport(tc.mode)
		if got := GateFailed(r); got != tc.want {
			t.Errorf("GateFailed(%s) = %v, want %v", tc.mode, got, tc.want)
		}
	}
	passing := sampleReport(model.ModeBlock)
	passing.Findings = nil
	passing.Summarize()
	if GateFailed(passing) {
		t.Error("empty report should pass")
	}
}

func TestWriteAllAndMarkdown(t *testing.T) {
	dir := t.TempDir()
	paths, err := WriteAll(dir, sampleReport(model.ModeBlock), ParseFormats("json,md,sarif"))
	if err != nil {
		t.Fatalf("WriteAll: %v", err)
	}
	for _, f := range []string{"findings.json", "summary.md", "report.sarif"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
	if len(paths) != 3 {
		t.Fatalf("expected 3 paths, got %d", len(paths))
	}
	md, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(md)
	for _, want := range []string{
		"# Souq Guard PR security scan",
		"Possible BVN exposed",
		"Incident reporting checklist",
		"CBN within 24 hours",
		"NDPC within 72 hours of awareness",
		"CBN CSF - CBN-CSF-4.1",
		"not an audit, certification or legal opinion",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestRenderInlineCommentAndReview(t *testing.T) {
	r := sampleReport(model.ModeFix)
	byRule := func(id string) model.Finding {
		for _, f := range r.Findings {
			if f.RuleID == id {
				return f
			}
		}
		t.Fatalf("missing rule %s", id)
		return model.Finding{}
	}
	withSuggestion := byRule("IAC-TF-PUBLIC-STORAGE")
	body := RenderInlineComment(withSuggestion)
	if !strings.Contains(body, "<!-- souqguard:fp:1234567890abcdef -->") {
		t.Errorf("comment missing fingerprint marker:\n%s", body)
	}
	if !strings.Contains(body, "```suggestion\n  acl = \"private\"\n```") {
		t.Errorf("comment missing suggestion block:\n%s", body)
	}
	piiBody := RenderInlineComment(byRule("NG-PII-BVN"))
	if strings.Contains(piiBody, "```suggestion") {
		t.Error("PII finding must not contain a suggestion block")
	}
	if !strings.Contains(piiBody, "Treat this as personal data") {
		t.Errorf("PII comment missing guidance:\n%s", piiBody)
	}
	review := RenderReviewBody(r, "deadbeef")
	if !strings.Contains(review, "<!-- souqguard:summary:deadbeef -->") || !strings.Contains(review, "CBN within 24 hours") {
		t.Errorf("unexpected review body:\n%s", review)
	}
	issue := RenderIssueBody(byRule("NG-PII-BVN"))
	if !strings.Contains(issue, "<!-- souqguard:issue:abcdef0123456789 -->") || !strings.Contains(issue, "Rotate or revoke") {
		t.Errorf("unexpected issue body:\n%s", issue)
	}
}

func TestParseFormats(t *testing.T) {
	got := ParseFormats("JSON, sarif, markdown, bogus")
	if strings.Join(got, ",") != "json,sarif,md" {
		t.Fatalf("unexpected formats: %v", got)
	}
}
