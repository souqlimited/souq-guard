package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-guard/internal/mappings"
	"github.com/souqlimited/souq-guard/internal/model"
	"github.com/souqlimited/souq-guard/internal/rules"
)

type fixture struct {
	dir    string
	aws    string
	stripe string
	bvn    string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	fx := fixture{
		dir:    t.TempDir(),
		aws:    "AKIA" + "Z7Q2LMN4PQRSTUVW",
		stripe: "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv",
		bvn:    "27150938462",
	}
	git(t, fx.dir, "init", "-b", "main")
	git(t, fx.dir, "config", "user.email", "dev@example.com")
	git(t, fx.dir, "config", "user.name", "Dev")

	// A pre-existing secret on an unchanged line must not be reported.
	write(t, fx.dir, "src/customer.ts", fmt.Sprintf("export const legacyKey = %q;\nexport const keep = 1;\n", fx.aws))
	write(t, fx.dir, "README.md", "# Demo\n")
	git(t, fx.dir, "add", ".")
	git(t, fx.dir, "commit", "-m", "base")

	git(t, fx.dir, "checkout", "-b", "feature")
	customer := fmt.Sprintf("export const legacyKey = %q;\nexport const keep = 1;\n", fx.aws) +
		fmt.Sprintf("const bvn = %q;\n", fx.bvn) +
		"const fakeBvn = \"12345678901\";\n" +
		"const taxId = \"12345678-0001\";\n" +
		"const accountNumber = \"4092837465\";\n" +
		"const contactPhone = \"08031234567\";\n"
	write(t, fx.dir, "src/customer.ts", customer)
	write(t, fx.dir, "src/keys.ts", fmt.Sprintf("const stripeKey = %q;\nconst secret_key = \"Zx9Qw8Er7Ty6Ui5Op4\";\nconst api_key = \"your_api_key_here_123456\";\nconst safe = 1;\n", fx.stripe))
	write(t, fx.dir, "deploy/private.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeymaterialtestkeymaterial\n-----END RSA PRIVATE KEY-----\n")
	write(t, fx.dir, "infra/main.tf", `resource "aws_s3_bucket" "data" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted = false
}
`)
	write(t, fx.dir, "k8s/deployment.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: registry.example.com/api:1.2.3
          securityContext:
            privileged: true
`)
	write(t, fx.dir, "docker-compose.yml", `services:
  api:
    image: registry.example.com/api:1.2.3
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`)
	write(t, fx.dir, ".github/workflows/deploy.yml", `name: Deploy
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: some-org/some-action@main
      - run: echo "${{ github.event.pull_request.title }}"
`)
	write(t, fx.dir, "generated/bundle.js", fmt.Sprintf("const awsKey = %q;\n", fx.aws))
	write(t, fx.dir, "package-lock.json", fmt.Sprintf("{\"key\": %q}\n", fx.aws))
	if err := os.MkdirAll(filepath.Join(fx.dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.dir, "assets/logo.png"), []byte{0x89, 'P', 'N', 'G', 0, 1, 2}, 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, fx.dir, "add", ".")
	git(t, fx.dir, "commit", "-m", "feature changes")
	return fx
}

func scanFixture(t *testing.T, fx fixture, mutate func(*Options)) *model.Report {
	t.Helper()
	cat, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	mp, err := mappings.Load()
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Repo:          fx.dir,
		Base:          "main",
		Head:          "HEAD",
		Mode:          model.ModeBlock,
		BlockOn:       model.SeverityHigh,
		MinConfidence: model.ConfidenceHigh,
		Rules:         cat,
		Mapper:        mp,
		Excludes:      []string{"generated/**"},
	}
	if mutate != nil {
		mutate(&opts)
	}
	res, err := Run(opts)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return res.Report
}

func byRule(fs []model.Finding, id string) []model.Finding {
	out := []model.Finding{}
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestRunScansOnlyChangedLines(t *testing.T) {
	fx := newFixture(t)
	rep := scanFixture(t, fx, nil)

	if rep.Summary.Total != 20 {
		ids := map[string]int{}
		for _, f := range rep.Findings {
			ids[f.RuleID]++
		}
		t.Fatalf("expected 20 findings, got %d: %v", rep.Summary.Total, ids)
	}
	if rep.Summary.Blocking == 0 {
		t.Fatal("expected blocking findings")
	}

	// Pre-existing secret, excluded path, lockfile and placeholder are not reported.
	for _, id := range []string{"SEC-AWS-ACCESS-KEY"} {
		if got := byRule(rep.Findings, id); len(got) != 0 {
			t.Errorf("%s should not be reported, got %+v", id, got)
		}
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.File, "generated/") || f.File == "package-lock.json" || f.File == "assets/logo.png" {
			t.Errorf("skipped file reported: %+v", f)
		}
	}

	check := func(rule, file string, line int, blocking bool) model.Finding {
		t.Helper()
		found := byRule(rep.Findings, rule)
		for _, f := range found {
			if f.File == file && f.Line == line {
				if f.Blocking != blocking {
					t.Errorf("%s at %s:%d blocking=%v, want %v", rule, file, line, f.Blocking, blocking)
				}
				if len(f.ControlMappings) == 0 {
					t.Errorf("%s at %s:%d has no control mappings", rule, file, line)
				}
				return f
			}
		}
		t.Errorf("missing %s at %s:%d; found on %v", rule, file, line, locations(found))
		return model.Finding{}
	}

	check("NG-PII-BVN", "src/customer.ts", 3, true)
	check("NG-PII-TIN", "src/customer.ts", 5, false)
	check("NG-PII-ACCOUNT", "src/customer.ts", 6, false)
	check("NG-PII-PHONE", "src/customer.ts", 7, false)
	check("SEC-STRIPE-KEY", "src/keys.ts", 1, true)
	check("SEC-GENERIC-API-KEY", "src/keys.ts", 2, false)
	check("SEC-PRIVATE-KEY", "deploy/private.pem", 1, true)
	check("IAC-TF-PUBLIC-STORAGE", "infra/main.tf", 2, true)
	check("IAC-TF-PUBLIC-DB", "infra/main.tf", 5, true)
	check("IAC-TF-ENCRYPTION-OFF", "infra/main.tf", 6, false)
	check("IAC-K8S-HOST-NAMESPACE", "k8s/deployment.yaml", 8, true)
	check("IAC-K8S-PRIVILEGED", "k8s/deployment.yaml", 13, true)
	check("IAC-COMPOSE-PRIVILEGED", "docker-compose.yml", 4, true)
	check("IAC-COMPOSE-HOST-NETWORK", "docker-compose.yml", 5, true)
	check("IAC-COMPOSE-DOCKER-SOCKET", "docker-compose.yml", 7, true)
	check("GH-WF-PULL-REQUEST-TARGET", ".github/workflows/deploy.yml", 3, true)
	check("GH-WF-WRITE-ALL-PERMISSIONS", ".github/workflows/deploy.yml", 5, true)
	check("GH-WF-SCRIPT-INJECTION", ".github/workflows/deploy.yml", 12, false)
	if got := byRule(rep.Findings, "GH-WF-UNPINNED-ACTION"); len(got) != 2 {
		t.Errorf("expected 2 unpinned action findings, got %d", len(got))
	}

	// Secrets and PII must never reach the report in clear text.
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, leak := range []string{fx.aws, fx.stripe, fx.bvn, "12345678-0001", "4092837465", "08031234567", "MIIEowIBAAKCAQEAtestkeymaterial"} {
		if strings.Contains(text, leak) {
			t.Errorf("report JSON leaked %q", leak)
		}
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Snippet, "Zx9Qw8Er7Ty6Ui5Op4") {
			t.Errorf("snippet leaked generic secret: %s", f.Snippet)
		}
	}
	if got := byRule(rep.Findings, "SEC-PRIVATE-KEY")[0].Snippet; got != "[REDACTED:SEC-PRIVATE-KEY]" {
		t.Errorf("unexpected private key snippet %q", got)
	}
}

func TestModesAndOverrides(t *testing.T) {
	fx := newFixture(t)

	warn := scanFixture(t, fx, func(o *Options) { o.Mode = model.ModeWarn })
	if warn.Meta.Mode != model.ModeWarn || warn.Summary.Blocking == 0 {
		t.Fatalf("warn mode should still report blocking findings")
	}

	fix := scanFixture(t, fx, func(o *Options) { o.Mode = model.ModeFix })
	store := byRule(fix.Findings, "IAC-TF-PUBLIC-STORAGE")
	if len(store) != 1 || store[0].Suggestion != `  acl = "private"` {
		t.Fatalf("expected terraform suggestion, got %+v", store)
	}
	db := byRule(fix.Findings, "IAC-TF-PUBLIC-DB")
	if len(db) != 1 || db[0].Suggestion != `  publicly_accessible = false` {
		t.Fatalf("expected database suggestion, got %+v", db)
	}
	if len(byRule(fix.Findings, "SEC-STRIPE-KEY")) != 0 && byRule(fix.Findings, "SEC-STRIPE-KEY")[0].Suggestion != "" {
		t.Error("secrets must never get a suggestion")
	}

	block := scanFixture(t, fx, nil)
	if byRule(block.Findings, "IAC-TF-PUBLIC-STORAGE")[0].Suggestion != "" {
		t.Error("block mode should not include suggestions")
	}

	disabled := scanFixture(t, fx, func(o *Options) { o.DisableRules = []string{"IAC-COMPOSE-PRIVILEGED"} })
	if len(byRule(disabled.Findings, "IAC-COMPOSE-PRIVILEGED")) != 0 {
		t.Error("disabled rule was reported")
	}

	overridden := scanFixture(t, fx, func(o *Options) {
		o.SeverityOverrides = map[string]string{"NG-PII-BVN": "low"}
	})
	bvn := byRule(overridden.Findings, "NG-PII-BVN")
	if len(bvn) != 1 || bvn[0].Severity != model.SeverityLow || bvn[0].Blocking {
		t.Errorf("severity override was not applied: %+v", bvn)
	}

	lowerConfidence := scanFixture(t, fx, func(o *Options) { o.MinConfidence = model.ConfidenceMedium })
	if !byRule(lowerConfidence.Findings, "SEC-GENERIC-API-KEY")[0].Blocking {
		t.Error("generic API key should block when min confidence is medium")
	}
}

func TestWorktreeScan(t *testing.T) {
	fx := newFixture(t)
	write(t, fx.dir, "local.env", fmt.Sprintf("AWS_KEY=%s\n", fx.aws))
	rep := scanFixture(t, fx, func(o *Options) { o.Base = ""; o.Head = "" })
	if rep.Summary.Total != 1 {
		t.Fatalf("expected 1 finding in worktree scan, got %d: %+v", rep.Summary.Total, rep.Findings)
	}
	f := rep.Findings[0]
	if f.RuleID != "SEC-AWS-ACCESS-KEY" || f.File != "local.env" || f.Line != 1 || !f.Blocking {
		t.Fatalf("unexpected worktree finding: %+v", f)
	}
}

func TestInvalidOptions(t *testing.T) {
	fx := newFixture(t)
	cat, _ := rules.Load()
	mp, _ := mappings.Load()
	base := Options{Repo: fx.dir, Base: "main", Rules: cat, Mapper: mp}
	bad := []Options{
		func() Options { o := base; o.Mode = "yolo"; return o }(),
		func() Options { o := base; o.DisableRules = []string{"NOPE"}; return o }(),
		func() Options { o := base; o.SeverityOverrides = map[string]string{"NG-PII-BVN": "urgent"}; return o }(),
	}
	for i, o := range bad {
		if _, err := Run(o); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestHelpers(t *testing.T) {
	for _, v := range []string{"12345678901", "00000000000", "your_api_key_here", "AKIAIOSFODNN7EXAMPLE", "change_me_please"} {
		if !isPlaceholder(v) {
			t.Errorf("%q should be treated as a placeholder", v)
		}
	}
	for _, v := range []string{"27150938462", "Zx9Qw8Er7Ty6Ui5Op4", "AKIAZ7Q2LMN4PQRSTUVW"} {
		if isPlaceholder(v) {
			t.Errorf("%q should not be treated as a placeholder", v)
		}
	}
	if !containsKeyword("const bvnNumber = 1;", "bvn") {
		t.Error("camelCase bvnNumber should match bvn")
	}
	if !containsKeyword("const contactPhone = 1;", "phone") {
		t.Error("camelCase contactPhone should match phone")
	}
	if containsKeyword("const testing = 1;", "tin") {
		t.Error("testing should not match tin")
	}
	if !containsKeyword("account_number = 1", "account_number") {
		t.Error("snake_case keyword should match")
	}
}

func locations(fs []model.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s:%d", f.File, f.Line))
	}
	return out
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
