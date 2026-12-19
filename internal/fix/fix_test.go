package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/souqlimited/souq-guard/internal/model"
)

func finding(file string, line int, oldLine, newLine, rule, category string) model.Finding {
	return model.Finding{
		RuleID:      rule,
		Category:    category,
		File:        file,
		Line:        line,
		RawLine:     oldLine,
		Suggestion:  newLine,
		Fingerprint: "fp-" + rule,
	}
}

func TestEditsFromFindings(t *testing.T) {
	fs := []model.Finding{
		finding("infra/main.tf", 3, `  acl = "public-read"`, `  acl = "private"`, "IAC-TF-PUBLIC-STORAGE", "IaC"),
		finding("src/app.ts", 1, `const bvn = "123"`, `const bvn = "***"`, "NG-PII-BVN", "PII"),
		finding("x.yml", 2, "permissions: write-all", "permissions: read-all", "GH-WF-WRITE-ALL-PERMISSIONS", "Workflows"),
		{RuleID: "NO-SUGGESTION", Category: "IaC", File: "a.tf", Line: 1, RawLine: "acl = \"public-read\""},
		finding("a.tf", 1, "old", "new\nmultiline", "MULTI", "IaC"),
	}
	edits := EditsFromFindings(fs)
	if len(edits) != 2 {
		t.Fatalf("expected 2 edits, got %+v", edits)
	}
	if edits[0].File != "infra/main.tf" || edits[1].File != "x.yml" {
		t.Fatalf("unexpected edit order: %+v", edits)
	}
}

func TestChangesAndPatch(t *testing.T) {
	dir := t.TempDir()
	mainTF := "resource \"aws_s3_bucket\" \"data\" {\n  bucket = \"demo\"\n  acl = \"public-read\"\n}\n"
	k8s := "apiVersion: apps/v1\nkind: Deployment\nspec:\n  hostNetwork: true\n  privileged: true\n"
	if err := os.MkdirAll(filepath.Join(dir, "infra"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "infra/main.tf"), []byte(mainTF), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "k8s.yaml"), []byte(k8s), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := []model.Finding{
		finding("infra/main.tf", 3, `  acl = "public-read"`, `  acl = "private"`, "IAC-TF-PUBLIC-STORAGE", "IaC"),
		finding("k8s.yaml", 4, "  hostNetwork: true", "  hostNetwork: false", "IAC-K8S-HOST-NAMESPACE", "IaC"),
		finding("k8s.yaml", 5, "  privileged: true", "  privileged: false", "IAC-K8S-PRIVILEGED", "IaC"),
		// A stale line number must be skipped rather than corrupting another line.
		finding("infra/main.tf", 1, `  acl = "public-read"`, `  acl = "private"`, "STALE", "IaC"),
	}
	changes, err := Changes(dir, "", fs)
	if err != nil {
		t.Fatalf("Changes: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 file changes, got %d", len(changes))
	}
	if changes[0].Path != "infra/main.tf" {
		t.Fatalf("unexpected path order: %+v", changes)
	}
	if !strings.Contains(changes[0].NewContent, `  acl = "private"`) || strings.Contains(changes[0].NewContent, `public-read`) {
		t.Fatalf("unexpected fixed terraform content:\n%s", changes[0].NewContent)
	}
	if len(changes[0].Skipped) != 1 || changes[0].Skipped[0].RuleID != "STALE" {
		t.Fatalf("stale edit should be skipped: %+v", changes[0].Skipped)
	}
	if !strings.Contains(changes[1].NewContent, "hostNetwork: false") || !strings.Contains(changes[1].NewContent, "privileged: false") {
		t.Fatalf("unexpected fixed kubernetes content:\n%s", changes[1].NewContent)
	}

	patch := string(Patch(changes))
	for _, want := range []string{
		"diff --git a/infra/main.tf b/infra/main.tf",
		"--- a/infra/main.tf",
		"+++ b/infra/main.tf",
		"@@ -1,5 +1,5 @@",
		`-  acl = "public-read"`,
		`+  acl = "private"`,
		"diff --git a/k8s.yaml b/k8s.yaml",
		"-  hostNetwork: true",
		"+  hostNetwork: false",
		"-  privileged: true",
		"+  privileged: false",
	} {
		if !strings.Contains(patch, want) {
			t.Errorf("patch missing %q:\n%s", want, patch)
		}
	}

	if _, err := ApplyToWorkingTree(dir, fs); err != nil {
		t.Fatalf("ApplyToWorkingTree: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "infra/main.tf"))
	if !strings.Contains(string(got), `acl = "private"`) {
		t.Fatalf("terraform file was not updated:\n%s", string(got))
	}
	gotK8s, _ := os.ReadFile(filepath.Join(dir, "k8s.yaml"))
	if !strings.Contains(string(gotK8s), "hostNetwork: false") || !strings.Contains(string(gotK8s), "privileged: false") {
		t.Fatalf("kubernetes file was not updated:\n%s", string(gotK8s))
	}
}

func TestChangesSkipsMissingAndUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	fs := []model.Finding{
		finding("../outside.txt", 1, "old", "new", "R1", "IaC"),
		finding("missing.txt", 1, "old", "new", "R2", "IaC"),
	}
	changes, err := Changes(dir, "", fs)
	if err != nil {
		t.Fatalf("Changes: %v", err)
	}
	if len(changes) != 0 {
		t.Fatalf("expected no changes, got %+v", changes)
	}
}
