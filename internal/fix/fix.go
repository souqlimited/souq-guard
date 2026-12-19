// Package fix turns findings with deterministic suggestions into file edits,
// a unified patch and, when requested, committed changes.
package fix

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/souqlimited/souq-guard/internal/diff"
	"github.com/souqlimited/souq-guard/internal/model"
)

// Edit is a single-line replacement proposed by a finding.
type Edit struct {
	File        string
	Line        int
	OldLine     string
	NewLine     string
	RuleID      string
	Fingerprint string
}

// FileChange is the result of applying edits to one file.
type FileChange struct {
	Path       string
	OldContent string
	NewContent string
	Applied    []Edit
	Skipped    []Edit
}

// EditsFromFindings extracts safe single-line edits from findings that carry
// both the raw source line and a suggestion.
func EditsFromFindings(findings []model.Finding) []Edit {
	out := []Edit{}
	for _, f := range findings {
		if f.Suggestion == "" || f.RawLine == "" || f.File == "" || f.Line <= 0 {
			continue
		}
		if f.Category == "Secrets" || f.Category == "PII" {
			continue
		}
		if f.Suggestion == f.RawLine || strings.ContainsAny(f.Suggestion, "\r\n") {
			continue
		}
		out = append(out, Edit{
			File:        filepath.ToSlash(f.File),
			Line:        f.Line,
			OldLine:     f.RawLine,
			NewLine:     f.Suggestion,
			RuleID:      f.RuleID,
			Fingerprint: f.Fingerprint,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// Changes computes file edits and their new content for all safe suggestions.
// When ref is empty, files are read from the working tree; otherwise from git.
func Changes(repo, ref string, findings []model.Finding) ([]FileChange, error) {
	edits := EditsFromFindings(findings)
	if len(edits) == 0 {
		return nil, nil
	}
	byFile := map[string][]Edit{}
	order := []string{}
	for _, e := range edits {
		if _, ok := byFile[e.File]; !ok {
			order = append(order, e.File)
		}
		byFile[e.File] = append(byFile[e.File], e)
	}
	sort.Strings(order)
	changes := []FileChange{}
	for _, rel := range order {
		if !safeRel(rel) {
			continue
		}
		oldContent, ok := readContent(repo, ref, rel)
		if !ok {
			continue
		}
		newContent, applied, skipped := applyEdits(oldContent, byFile[rel])
		if len(applied) == 0 {
			continue
		}
		changes = append(changes, FileChange{
			Path:       rel,
			OldContent: oldContent,
			NewContent: newContent,
			Applied:    applied,
			Skipped:    skipped,
		})
	}
	return changes, nil
}

// ApplyToWorkingTree writes the fixed content into the working tree and
// returns the changes that were applied.
func ApplyToWorkingTree(repo string, findings []model.Finding) ([]FileChange, error) {
	changes, err := Changes(repo, "", findings)
	if err != nil {
		return nil, err
	}
	for _, c := range changes {
		p := filepath.Join(repo, filepath.FromSlash(c.Path))
		mode := os.FileMode(0o644)
		if st, err := os.Stat(p); err == nil {
			mode = st.Mode().Perm()
		}
		if err := os.WriteFile(p, []byte(c.NewContent), mode); err != nil {
			return changes, fmt.Errorf("write %s: %w", c.Path, err)
		}
	}
	return changes, nil
}

// Patch renders the changes as a unified diff that can be applied with
// git apply.
func Patch(changes []FileChange) []byte {
	var b strings.Builder
	for _, c := range changes {
		oldLines := splitLines(c.OldContent)
		repl := map[int]string{}
		for _, e := range c.Applied {
			idx := e.Line - 1
			if idx >= 0 && idx < len(oldLines) {
				repl[idx] = e.NewLine
			}
		}
		if len(repl) == 0 {
			continue
		}
		indexes := make([]int, 0, len(repl))
		for idx := range repl {
			indexes = append(indexes, idx)
		}
		sort.Ints(indexes)

		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", c.Path, c.Path)
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", c.Path, c.Path)
		type hunkRange struct{ start, end int }
		ranges := []hunkRange{}
		for _, idx := range indexes {
			start := idx - 3
			if start < 0 {
				start = 0
			}
			end := idx + 3
			if end > len(oldLines)-1 {
				end = len(oldLines) - 1
			}
			if len(ranges) > 0 && start <= ranges[len(ranges)-1].end+1 {
				if end > ranges[len(ranges)-1].end {
					ranges[len(ranges)-1].end = end
				}
				continue
			}
			ranges = append(ranges, hunkRange{start: start, end: end})
		}
		for _, r := range ranges {
			count := r.end - r.start + 1
			fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", r.start+1, count, r.start+1, count)
			for i := r.start; i <= r.end; i++ {
				if newLine, ok := repl[i]; ok {
					fmt.Fprintf(&b, "-%s\n+%s\n", oldLines[i], newLine)
				} else if i < len(oldLines) {
					fmt.Fprintf(&b, " %s\n", oldLines[i])
				}
			}
		}
	}
	return []byte(b.String())
}

func applyEdits(oldContent string, edits []Edit) (string, []Edit, []Edit) {
	trailingNewline := strings.HasSuffix(oldContent, "\n")
	body := oldContent
	if trailingNewline {
		body = strings.TrimSuffix(body, "\n")
	}
	var lines []string
	if body != "" {
		lines = strings.Split(body, "\n")
	}
	applied := []Edit{}
	skipped := []Edit{}
	for _, e := range edits {
		idx := e.Line - 1
		if idx < 0 || idx >= len(lines) {
			skipped = append(skipped, e)
			continue
		}
		line := lines[idx]
		suffix := ""
		plain := line
		if strings.HasSuffix(plain, "\r") {
			suffix = "\r"
			plain = strings.TrimSuffix(plain, "\r")
		}
		if plain != e.OldLine {
			skipped = append(skipped, e)
			continue
		}
		lines[idx] = e.NewLine + suffix
		applied = append(applied, e)
	}
	if len(applied) == 0 {
		return oldContent, nil, skipped
	}
	out := strings.Join(lines, "\n")
	if trailingNewline {
		out += "\n"
	}
	return out, applied, skipped
}

func splitLines(content string) []string {
	content = strings.TrimSuffix(content, "\n")
	if content == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func readContent(repo, ref, rel string) (string, bool) {
	if strings.TrimSpace(ref) == "" {
		abs := filepath.Join(repo, filepath.FromSlash(rel))
		st, err := os.Stat(abs)
		if err != nil || st.IsDir() || st.Size() > 1<<20 {
			return "", false
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return "", false
		}
		return string(data), true
	}
	data, err := diff.FileContent(repo, ref, rel)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func safeRel(rel string) bool {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\x00") {
		return false
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	return true
}
