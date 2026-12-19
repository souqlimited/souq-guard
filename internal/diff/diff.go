package diff

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxUntrackedBytes = 1 << 20

// Line is a line added by the change under review.
type Line struct {
	Number int
	Text   string
}

// Hunk is a contiguous group of added lines within a file.
type Hunk struct {
	NewStart int
	Added    []Line
}

// FileDiff holds the added lines for one changed file.
type FileDiff struct {
	Path  string
	Hunks []Hunk
}

// Changed returns the added lines for a pull request style diff.
//
// When base is set, the diff compares the merge base of base and head with
// head (git base...head). When base is empty, the diff covers uncommitted
// changes against HEAD plus untracked files.
func Changed(repo, base, head string) ([]FileDiff, error) {
	if strings.TrimSpace(base) == "" {
		return worktree(repo)
	}
	if strings.TrimSpace(head) == "" {
		head = "HEAD"
	}
	out, err := git(repo, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-renames", "--diff-filter=AMCR", base+"..."+head)
	if err != nil {
		// A shallow clone may not contain the merge base; fall back to a direct comparison.
		out2, err2 := git(repo, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-renames", "--diff-filter=AMCR", base, head)
		if err2 != nil {
			return nil, err
		}
		out = out2
	}
	return Parse(out), nil
}

// FileContent returns the content of a file at a git revision. It is used to
// classify changed files without assuming the head revision is checked out.
func FileContent(repo, ref, rel string) ([]byte, error) {
	if strings.TrimSpace(ref) == "" {
		ref = "HEAD"
	}
	cmd := exec.Command("git", "-C", repo, "show", ref+":"+filepath.ToSlash(rel))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git show %s:%s: %s", ref, rel, msg)
	}
	return stdout.Bytes(), nil
}

// Resolve returns the full commit SHA for a git revision.
func Resolve(repo, ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		ref = "HEAD"
	}
	out, err := git(repo, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func worktree(repo string) ([]FileDiff, error) {
	out, err := git(repo, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-renames", "--diff-filter=AMCR", "HEAD")
	if err != nil {
		return nil, err
	}
	files := Parse(out)
	seen := map[string]bool{}
	for _, f := range files {
		seen[f.Path] = true
	}
	untracked, err := git(repo, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return files, nil
	}
	paths := []string{}
	for _, p := range strings.Split(untracked, "\x00") {
		if p != "" && !seen[p] {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, rel := range paths {
		abs := filepath.Join(repo, filepath.FromSlash(rel))
		data, err := os.ReadFile(abs)
		if err != nil || len(data) == 0 || len(data) > maxUntrackedBytes || bytes.IndexByte(data, 0) >= 0 {
			continue
		}
		lines := strings.Split(string(data), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		h := Hunk{NewStart: 1}
		for idx, l := range lines {
			h.Added = append(h.Added, Line{Number: idx + 1, Text: strings.TrimSuffix(l, "\r")})
		}
		files = append(files, FileDiff{Path: rel, Hunks: []Hunk{h}})
	}
	return files, nil
}

// Parse reads unified diff output with zero context lines and returns the
// added lines grouped per file and hunk.
func Parse(patch string) []FileDiff {
	files := []FileDiff{}
	var current *FileDiff

	flushFile := func() {
		if current != nil && current.Path != "" && len(current.Hunks) > 0 {
			files = append(files, *current)
		}
		current = nil
	}

	lines := strings.Split(patch, "\n")
	i := 0
	for i < len(lines) {
		line := strings.TrimSuffix(lines[i], "\r")
		i++
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushFile()
			current = &FileDiff{}
		case strings.HasPrefix(line, "+++ "):
			if current == nil {
				current = &FileDiff{}
			}
			p := unquotePath(strings.TrimSpace(strings.TrimPrefix(line, "+++ ")))
			if p == "/dev/null" || p == "" {
				current.Path = ""
				continue
			}
			current.Path = strings.TrimPrefix(p, "b/")
		case strings.HasPrefix(line, "--- "):
			continue
		case strings.HasPrefix(line, "@@ "):
			oldCount, newStart, newCount, ok := parseHunkHeader(line)
			if !ok || current == nil || current.Path == "" {
				continue
			}
			h := Hunk{NewStart: newStart}
			next := newStart
			oldLeft, newLeft := oldCount, newCount
			for i < len(lines) && (oldLeft > 0 || newLeft > 0) {
				l := strings.TrimSuffix(lines[i], "\r")
				i++
				if strings.HasPrefix(l, "\\") {
					continue
				}
				if l == "" {
					// A zero-context hunk should not contain blank content lines
					// without a prefix; stop consuming on malformed input.
					break
				}
				switch l[0] {
				case '+':
					h.Added = append(h.Added, Line{Number: next, Text: l[1:]})
					next++
					newLeft--
				case '-':
					oldLeft--
				case ' ':
					next++
					oldLeft--
					newLeft--
				default:
					i--
					oldLeft, newLeft = 0, 0
				}
			}
			if len(h.Added) > 0 {
				current.Hunks = append(current.Hunks, h)
			}
		}
	}
	flushFile()
	return files
}

// parseHunkHeader parses "@@ -a,b +c,d @@". Counts default to one when omitted.
func parseHunkHeader(header string) (oldCount, newStart, newCount int, ok bool) {
	fields := strings.Fields(header)
	if len(fields) < 3 || !strings.HasPrefix(fields[1], "-") || !strings.HasPrefix(fields[2], "+") {
		return 0, 0, 0, false
	}
	oldParts := strings.SplitN(strings.TrimPrefix(fields[1], "-"), ",", 2)
	newParts := strings.SplitN(strings.TrimPrefix(fields[2], "+"), ",", 2)
	oldCount = 1
	if len(oldParts) == 2 {
		n, err := strconv.Atoi(oldParts[1])
		if err != nil {
			return 0, 0, 0, false
		}
		oldCount = n
	}
	newStart, err := strconv.Atoi(newParts[0])
	if err != nil {
		return 0, 0, 0, false
	}
	newCount = 1
	if len(newParts) == 2 {
		n, err := strconv.Atoi(newParts[1])
		if err != nil {
			return 0, 0, 0, false
		}
		newCount = n
	}
	return oldCount, newStart, newCount, true
}

func unquotePath(p string) string {
	if strings.HasPrefix(p, `"`) {
		if unquoted, err := strconv.Unquote(p); err == nil {
			return unquoted
		}
		return strings.Trim(p, `"`)
	}
	// Git appends a tab to unquoted names containing spaces in ---/+++ lines.
	return strings.TrimSuffix(p, "\t")
}

func git(repo string, args ...string) (string, error) {
	full := append([]string{"-C", repo, "-c", "core.quotepath=false"}, args...)
	cmd := exec.Command("git", full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}
