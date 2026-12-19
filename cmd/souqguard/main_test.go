package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-guard/internal/model"
)

func testRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	bvn := "27150938462"
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	writeTestFile(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")

	gitRun(t, dir, "checkout", "-b", "feature")
	writeTestFile(t, dir, "infra/main.tf", "resource \"aws_s3_bucket\" \"data\" {\n  acl = \"public-read\"\n}\n")
	writeTestFile(t, dir, "src/app.ts", fmt.Sprintf("const bvn = %q;\n", bvn))
	writeTestFile(t, dir, ".github/workflows/deploy.yml", "name: Deploy\non:\n  pull_request_target:\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")
	return dir, bvn
}

func TestScanCommand(t *testing.T) {
	dir, bvn := testRepo(t)

	outWarn := filepath.Join(t.TempDir(), "warn")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--repo", dir, "--base", "main", "--mode", "warn", "--out", outWarn, "--quiet"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("warn mode exit = %d, stderr: %s", code, stderr.String())
	}
	for _, name := range []string{"findings.json", "summary.md", "report.sarif", "audit.jsonl"} {
		data, err := os.ReadFile(filepath.Join(outWarn, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if strings.Contains(string(data), bvn) {
			t.Errorf("%s leaked the BVN value", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(outWarn, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep model.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("parse findings.json: %v", err)
	}
	if rep.Summary.Total != 4 || rep.Summary.Blocking != 4 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if rep.Meta.Mode != "warn" || !rep.Meta.Offline {
		t.Fatalf("unexpected meta: %+v", rep.Meta)
	}
	md, _ := os.ReadFile(filepath.Join(outWarn, "summary.md"))
	if !strings.Contains(string(md), "Possible BVN exposed") || !strings.Contains(string(md), "Incident reporting checklist") {
		t.Errorf("unexpected markdown summary:\n%s", string(md))
	}

	// Block mode fails the step.
	outBlock := filepath.Join(t.TempDir(), "block")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", "--repo", dir, "--base", "main", "--mode", "block", "--annotations", "--out", outBlock, "--quiet"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("block mode exit = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "::error ") || !strings.Contains(stdout.String(), "file=src/app.ts") {
		t.Errorf("missing error annotation:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), bvn) {
		t.Error("annotations leaked the BVN value")
	}

	// Fix mode adds deterministic suggestions.
	outFix := filepath.Join(t.TempDir(), "fix")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", "--repo", dir, "--base", "main", "--mode", "fix", "--out", outFix, "--quiet"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("fix mode exit = %d, stderr: %s", code, stderr.String())
	}
	raw, _ = os.ReadFile(filepath.Join(outFix, "findings.json"))
	var fixed model.Report
	if err := json.Unmarshal(raw, &fixed); err != nil {
		t.Fatal(err)
	}
	foundSuggestion := false
	for _, f := range fixed.Findings {
		if f.RuleID == "IAC-TF-PUBLIC-STORAGE" {
			if f.Suggestion != `  acl = "private"` {
				t.Errorf("unexpected suggestion %q", f.Suggestion)
			}
			foundSuggestion = true
		}
	}
	if !foundSuggestion {
		t.Error("terraform finding missing in fix mode")
	}
	patch, err := os.ReadFile(filepath.Join(outFix, "fixes.patch"))
	if err != nil {
		t.Fatalf("missing fixes.patch: %v", err)
	}
	for _, want := range []string{
		"diff --git a/infra/main.tf b/infra/main.tf",
		`-  acl = "public-read"`,
		`+  acl = "private"`,
		"-permissions: write-all",
		"+permissions: read-all",
	} {
		if !strings.Contains(string(patch), want) {
			t.Errorf("fixes.patch missing %q:\n%s", want, string(patch))
		}
	}

	// Warn mode annotations are warnings, not errors.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", "--repo", dir, "--base", "main", "--mode", "warn", "--annotations", "--out", filepath.Join(t.TempDir(), "warn2"), "--quiet"}, &stdout, &stderr)
	if code != 0 || strings.Contains(stdout.String(), "::error ") || !strings.Contains(stdout.String(), "::warning ") {
		t.Errorf("unexpected warn annotations (code %d):\n%s", code, stdout.String())
	}
}

func TestPRDryRun(t *testing.T) {
	dir, bvn := testRepo(t)
	out := filepath.Join(t.TempDir(), "pr")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"pr", "--repo", dir, "--base", "main", "--pr", "7", "--repo-slug", "acme/app",
		"--token", "dummy", "--event", "", "--mode", "block", "--out", out,
		"--dry-run", "--quiet", "--no-summary",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("pr dry-run exit = %d, stderr: %s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{
		"::error ", "planned inline review comments", "--- src/app.ts:1 ---",
		"<!-- souqguard:fp:", "planned review summary", "planned SARIF upload",
		"Possible BVN exposed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, bvn) {
		t.Error("dry-run output leaked the BVN value")
	}
	auditRaw, err := os.ReadFile(filepath.Join(out, "audit.jsonl"))
	if err != nil {
		t.Fatalf("missing audit log: %v", err)
	}
	for _, want := range []string{`"action":"scan"`, `"action":"comment_planned"`, `"action":"sarif_planned"`} {
		if !strings.Contains(string(auditRaw), want) {
			t.Errorf("audit log missing %s:\n%s", want, string(auditRaw))
		}
	}

	// Warn mode never fails the gate.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"pr", "--repo", dir, "--base", "main", "--pr", "7", "--repo-slug", "acme/app",
		"--token", "dummy", "--event", "", "--mode", "warn", "--out", filepath.Join(t.TempDir(), "pr-warn"),
		"--dry-run", "--quiet", "--no-summary", "--no-comment", "--no-upload-sarif",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("warn pr dry-run exit = %d, stderr: %s", code, stderr.String())
	}
}

func TestConfigFileAndCommands(t *testing.T) {
	dir, _ := testRepo(t)
	cfgPath := filepath.Join(t.TempDir(), "guard.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: block\noutput: ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--repo", dir, "--base", "main", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "cfg"), "--quiet"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("config block mode exit = %d, stderr: %s", code, stderr.String())
	}

	badPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPath, []byte("mode: yolo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", "--repo", dir, "--base", "main", "--config", badPath}, &stdout, &stderr); code != 2 {
		t.Fatalf("invalid config exit = %d", code)
	}

	t.Chdir(t.TempDir())
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init exit = %d", code)
	}
	if _, err := os.Stat(".souqguard.yaml"); err != nil {
		t.Fatalf("init did not write config: %v", err)
	}
	stdout.Reset()
	if code := run([]string{"init"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "already exists") {
		t.Fatalf("second init: code %d, out %s", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"init", "--force"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init --force exit = %d", code)
	}

	stdout.Reset()
	if code := run([]string{"rules"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "NG-PII-BVN") {
		t.Fatalf("rules command: code %d", code)
	}
	stdout.Reset()
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "souqguard ") {
		t.Fatalf("version command: code %d", code)
	}
	if code := run([]string{"nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown command exit = %d", code)
	}
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestApplyFixes(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	writeTestFile(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	writeTestFile(t, dir, "infra/main.tf", "resource \"aws_s3_bucket\" \"data\" {\n  acl = \"public-read\"\n}\n")

	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--repo", dir, "--mode", "fix", "--apply-fixes", "--out", out, "--quiet"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("apply-fixes exit = %d, stderr: %s", code, stderr.String())
	}
	data, err := os.ReadFile(filepath.Join(dir, "infra/main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `acl = "private"`) || strings.Contains(string(data), "public-read") {
		t.Fatalf("file was not fixed:\n%s", string(data))
	}
	if _, err := os.Stat(filepath.Join(out, "fixes.patch")); err != nil {
		t.Fatalf("missing fixes.patch: %v", err)
	}

	// A second scan sees the fixed file and passes.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", "--repo", dir, "--mode", "fix", "--out", filepath.Join(t.TempDir(), "out2"), "--quiet"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("rescan exit = %d, stderr: %s", code, stderr.String())
	}

	// --apply-fixes is only valid with fix mode.
	code = run([]string{"scan", "--repo", dir, "--mode", "warn", "--apply-fixes"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("warn apply-fixes exit = %d, want 2", code)
	}
}

func TestPRCommitFixes(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	writeTestFile(t, dir, "README.md", "# Demo\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")
	baseSHA := gitOutput(t, dir, "rev-parse", "main")
	gitRun(t, dir, "checkout", "-b", "feature")
	writeTestFile(t, dir, "infra/main.tf", "resource \"aws_s3_bucket\" \"data\" {\n  acl = \"public-read\"\n}\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "feature")
	headSHA := gitOutput(t, dir, "rev-parse", "HEAD")

	event := fmt.Sprintf(`{"pull_request":{"number":7,"base":{"sha":%q},"head":{"sha":%q,"ref":"feature","repo":{"full_name":"acme/app"}}},"repository":{"full_name":"acme/app"}}`, baseSHA, headSHA)
	eventPath := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(eventPath, []byte(event), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		blobContent   string
		treePayload   map[string]any
		commitPayload map[string]any
		refPayload    map[string]any
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/app/git/commits/"+headSHA:
			_, _ = fmt.Fprintf(w, `{"sha":%q,"tree":{"sha":"basetree"}}`, headSHA)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/blobs":
			var payload map[string]string
			_ = json.NewDecoder(r.Body).Decode(&payload)
			raw, _ := base64.StdEncoding.DecodeString(payload["content"])
			blobContent = string(raw)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sha":"blob1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/trees":
			_ = json.NewDecoder(r.Body).Decode(&treePayload)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sha":"tree1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/app/git/commits":
			_ = json.NewDecoder(r.Body).Decode(&commitPayload)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sha":"newcommit"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/app/git/refs/heads/feature":
			_ = json.NewDecoder(r.Body).Decode(&refPayload)
			_, _ = w.Write([]byte(`{"ref":"refs/heads/feature"}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"pr", "--repo", dir, "--event", eventPath, "--pr", "7", "--repo-slug", "acme/app",
		"--token", "test-token", "--api-url", server.URL, "--mode", "fix", "--commit-fixes",
		"--no-comment", "--no-upload-sarif", "--no-summary", "--out", out, "--quiet",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("pr commit-fixes exit = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "pushed autofix commit newcommit to feature") {
		t.Errorf("missing commit confirmation:\n%s", stdout.String())
	}
	if !strings.Contains(blobContent, `acl = "private"`) || strings.Contains(blobContent, "public-read") {
		t.Errorf("unexpected blob content:\n%s", blobContent)
	}
	if treePayload["base_tree"] != "basetree" {
		t.Errorf("unexpected tree payload: %+v", treePayload)
	}
	msg, _ := commitPayload["message"].(string)
	if !strings.Contains(msg, "chore(security): apply Souq Guard safe fixes") || !strings.Contains(msg, "IAC-TF-PUBLIC-STORAGE") {
		t.Errorf("unexpected commit message: %q", msg)
	}
	if refPayload["sha"] != "newcommit" || refPayload["force"] != false {
		t.Errorf("unexpected ref payload: %+v", refPayload)
	}
	auditRaw, err := os.ReadFile(filepath.Join(out, "audit.jsonl"))
	if err != nil {
		t.Fatalf("missing audit log: %v", err)
	}
	for _, want := range []string{`"action":"patch"`, `"action":"fix_commit"`, `"action":"fix_batch"`} {
		if !strings.Contains(string(auditRaw), want) {
			t.Errorf("audit log missing %s:\n%s", want, string(auditRaw))
		}
	}
}

func writeTestFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
