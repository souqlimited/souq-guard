package diff

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMultiHunk(t *testing.T) {
	patch := strings.Join([]string{
		"diff --git a/app/config.ts b/app/config.ts",
		"index 1111111..2222222 100644",
		"--- a/app/config.ts",
		"+++ b/app/config.ts",
		"@@ -10,0 +11,2 @@",
		`+const bvn = "23456789012";`,
		`+const key = "demo";`,
		"@@ -20 +23 @@",
		"-old line",
		"+new line",
	}, "\n") + "\n"
	files := Parse(patch)
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(files))
	}
	if files[0].Path != "app/config.ts" {
		t.Fatalf("unexpected path %q", files[0].Path)
	}
	if len(files[0].Hunks) != 2 {
		t.Fatalf("expected 2 hunks, got %d", len(files[0].Hunks))
	}
	h := files[0].Hunks[0]
	if len(h.Added) != 2 || h.Added[0].Number != 11 || h.Added[1].Number != 12 {
		t.Fatalf("unexpected first hunk: %+v", h)
	}
	if h.Added[0].Text != `const bvn = "23456789012";` {
		t.Fatalf("unexpected line text %q", h.Added[0].Text)
	}
	h2 := files[0].Hunks[1]
	if len(h2.Added) != 1 || h2.Added[0].Number != 23 || h2.Added[0].Text != "new line" {
		t.Fatalf("unexpected second hunk: %+v", h2)
	}
}

func TestParseSkipsDeletedAndBinary(t *testing.T) {
	patch := strings.Join([]string{
		"diff --git a/old.txt b/old.txt",
		"deleted file mode 100644",
		"--- a/old.txt",
		"+++ /dev/null",
		"@@ -1 +0,0 @@",
		"-bye",
		"diff --git a/logo.png b/logo.png",
		"new file mode 100644",
		"Binary files /dev/null and b/logo.png differ",
		"diff --git a/new.txt b/new.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/new.txt",
		"@@ -0,0 +1,2 @@",
		"+hello",
		"+world",
	}, "\n") + "\n"
	files := Parse(patch)
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(files))
	}
	if files[0].Path != "new.txt" || len(files[0].Hunks) != 1 || len(files[0].Hunks[0].Added) != 2 {
		t.Fatalf("unexpected parse result: %+v", files)
	}
}

func TestParseLineStartingWithPlusPlus(t *testing.T) {
	patch := strings.Join([]string{
		"diff --git a/notes.txt b/notes.txt",
		"--- a/notes.txt",
		"+++ b/notes.txt",
		"@@ -0,0 +1,2 @@",
		"+++ not a header",
		"+normal",
	}, "\n") + "\n"
	files := Parse(patch)
	if len(files) != 1 || len(files[0].Hunks) != 1 {
		t.Fatalf("unexpected parse result: %+v", files)
	}
	added := files[0].Hunks[0].Added
	if len(added) != 2 || added[0].Text != "++ not a header" || added[1].Text != "normal" {
		t.Fatalf("unexpected added lines: %+v", added)
	}
}

func TestParsePathWithSpaces(t *testing.T) {
	patch := "diff --git a/dir/file name.txt b/dir/file name.txt\n--- a/dir/file name.txt\t\n+++ b/dir/file name.txt\t\n@@ -0,0 +1 @@\n+x\n"
	files := Parse(patch)
	if len(files) != 1 || files[0].Path != "dir/file name.txt" {
		t.Fatalf("unexpected path: %+v", files)
	}
}

func TestChangedAndWorktree(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-b", "main")
	gitRun(t, dir, "config", "user.email", "dev@example.com")
	gitRun(t, dir, "config", "user.name", "Dev")
	writeFile(t, dir, "app.txt", "secret=old\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "base")

	gitRun(t, dir, "checkout", "-b", "feature")
	writeFile(t, dir, "app.txt", "secret=old\nsecret=new\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "change")

	files, err := Changed(dir, "main", "feature")
	if err != nil {
		t.Fatalf("Changed: %v", err)
	}
	if len(files) != 1 || files[0].Path != "app.txt" {
		t.Fatalf("unexpected files: %+v", files)
	}
	added := files[0].Hunks[0].Added
	if len(added) != 1 || added[0].Number != 2 || added[0].Text != "secret=new" {
		t.Fatalf("unexpected added lines: %+v", added)
	}

	// Uncommitted edit plus an untracked file.
	writeFile(t, dir, "app.txt", "secret=old\nsecret=new\nsecret=worktree\n")
	writeFile(t, dir, "new.txt", "line1\nline2\n")
	wt, err := Changed(dir, "", "")
	if err != nil {
		t.Fatalf("Changed worktree: %v", err)
	}
	byPath := map[string][]Line{}
	for _, f := range wt {
		for _, h := range f.Hunks {
			byPath[f.Path] = append(byPath[f.Path], h.Added...)
		}
	}
	if got := byPath["app.txt"]; len(got) != 1 || got[0].Text != "secret=worktree" || got[0].Number != 3 {
		t.Fatalf("unexpected worktree change: %+v", got)
	}
	if got := byPath["new.txt"]; len(got) != 2 || got[1].Number != 2 || got[1].Text != "line2" {
		t.Fatalf("unexpected untracked file: %+v", got)
	}

	sha, err := Resolve(dir, "feature")
	if err != nil || len(sha) != 40 {
		t.Fatalf("Resolve: %q, %v", sha, err)
	}
	content, err := FileContent(dir, "feature", "app.txt")
	if err != nil || !strings.Contains(string(content), "secret=new") {
		t.Fatalf("FileContent: %q, %v", string(content), err)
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

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
