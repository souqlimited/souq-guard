package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/souqlimited/souq-guard/internal/model"
)

// ParseFormats normalises a comma-separated list of output formats.
func ParseFormats(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{"json", "md", "sarif"}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		switch f {
		case "json", "md", "markdown", "sarif":
			if f == "markdown" {
				f = "md"
			}
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return []string{"json", "md", "sarif"}
	}
	return out
}

// WriteAll writes the selected report formats into outDir.
func WriteAll(outDir string, r *model.Report, formats []string) (map[string]string, error) {
	if strings.TrimSpace(outDir) == "" {
		outDir = "souqguard-report"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	r.Summarize()
	written := map[string]string{}
	for _, f := range formats {
		var (
			name string
			data []byte
			err  error
		)
		switch f {
		case "json":
			name = "findings.json"
			data, err = RenderJSON(r)
		case "md":
			name = "summary.md"
			data = RenderMarkdown(r)
		case "sarif":
			name = "report.sarif"
			data, err = RenderSARIF(r)
		default:
			return written, fmt.Errorf("unsupported format %q", f)
		}
		if err != nil {
			return written, fmt.Errorf("render %s: %w", f, err)
		}
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return written, fmt.Errorf("write %s: %w", p, err)
		}
		written[f] = p
	}
	return written, nil
}

func RenderJSON(r *model.Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// GateLabel describes the gate outcome in plain English.
func GateLabel(r *model.Report) string {
	blocking := r.Summary.Blocking
	switch r.Meta.Mode {
	case model.ModeWarn:
		if blocking > 0 {
			return fmt.Sprintf("Warn only — %d finding(s) would block in block mode", blocking)
		}
		return "Warn only — no findings would block"
	case model.ModeFix:
		if blocking > 0 {
			return fmt.Sprintf("Blocked — %d blocking finding(s); safe suggestions are shown inline", blocking)
		}
		return "Passed — no blocking findings"
	default:
		if blocking > 0 {
			return fmt.Sprintf("Blocked — %d blocking finding(s)", blocking)
		}
		return "Passed — no blocking findings"
	}
}

// GateFailed reports whether the run should exit with a failure code.
func GateFailed(r *model.Report) bool {
	if r.Meta.Mode == model.ModeWarn {
		return false
	}
	return r.Summary.Blocking > 0
}

// NeedsIncidentChecklist reports whether the findings may involve an exposed
// secret or personal data breach.
func NeedsIncidentChecklist(findings []model.Finding) bool {
	for _, f := range findings {
		if (f.Category == "Secrets" || f.Category == "PII") && f.Severity.Rank() >= model.SeverityHigh.Rank() {
			return true
		}
	}
	return false
}

// IncidentChecklist returns the CBN and NDPC reporting checklist shown when a
// secret or high-risk personal data is exposed.
func IncidentChecklist() string {
	return strings.Join([]string{
		"### Incident reporting checklist",
		"",
		"- [ ] Treat any exposed credential as compromised. Rotate or revoke it in the provider console; Souq Guard never rotates secrets automatically.",
		"- [ ] Remove the value from source, logs and artefacts, and purge it from git history if it was pushed.",
		"- [ ] Preserve evidence (commit hash, access logs, who could read it) before rotating.",
		"- [ ] Assess whether customer data was accessed; if a personal data breach is likely, notify NDPC within 72 hours of awareness (NDPA section 40).",
		"- [ ] Report qualifying incidents to CBN within 24 hours where your organisation is in scope of the CBN framework.",
		"- [ ] Record the incident and remediation in your change or risk register.",
	}, "\n")
}

func findingLocation(f model.Finding) string {
	if f.Line > 0 {
		return fmt.Sprintf("`%s`: %d", f.File, f.Line)
	}
	return fmt.Sprintf("`%s`", f.File)
}

func controlCounts(findings []model.Finding) []struct {
	Control string
	Count   int
} {
	m := map[string]int{}
	for _, f := range findings {
		for _, c := range f.ControlMappings {
			m[c]++
		}
	}
	out := make([]struct {
		Control string
		Count   int
	}, 0, len(m))
	for c, n := range m {
		out = append(out, struct {
			Control string
			Count   int
		}{c, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Control < out[j].Control
	})
	return out
}

// RenderMarkdown renders the full scan summary as Markdown.
func RenderMarkdown(r *model.Report) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Souq Guard PR security scan\n\n")
	fmt.Fprintf(&b, "**Mode:** `%s` · **Result:** %s\n\n", r.Meta.Mode, GateLabel(r))
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Tool | %s %s |\n", r.Meta.Tool, r.Meta.Version)
	fmt.Fprintf(&b, "| Run ID | `%s` |\n", r.Meta.RunID)
	fmt.Fprintf(&b, "| Base | `%s` |\n", r.Meta.Base)
	fmt.Fprintf(&b, "| Head | `%s` |\n", r.Meta.Head)
	fmt.Fprintf(&b, "| Changed files | %d |\n", r.Meta.ChangedFiles)
	fmt.Fprintf(&b, "| Scanned files | %d |\n", r.Meta.ScannedFiles)
	fmt.Fprintf(&b, "| Ruleset | %s |\n", r.Meta.RulesetVersion)
	fmt.Fprintf(&b, "| Finished | %s |\n\n", r.Meta.FinishedAt.Format(time.RFC3339))

	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | Info | Total | Blocking |\n|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n",
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Total, r.Summary.Blocking)

	fmt.Fprintf(&b, "## Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintln(&b, "No findings were recorded for the lines added in this change.")
		fmt.Fprintln(&b)
	} else {
		fmt.Fprintf(&b, "| Severity | Rule | Location | Finding | Confidence |\n|---|---|---|---|---|\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", f.Severity.Label(), f.RuleID, findingLocation(f), escapePipe(f.Title), f.Confidence.Label())
		}
		fmt.Fprintln(&b)
		fmt.Fprintf(&b, "### Finding details\n\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "#### %s — %s\n\n", f.Severity.Label(), f.Title)
			fmt.Fprintf(&b, "- **Rule:** `%s`\n- **Location:** %s\n- **Category:** %s\n- **Confidence:** %s\n- **Evidence (redacted):** `%s`\n",
				f.RuleID, findingLocation(f), f.Category, f.Confidence.Label(), strings.ReplaceAll(f.Snippet, "`", "'"))
			if f.WhyItMatters != "" {
				fmt.Fprintf(&b, "- **Why it matters:** %s\n", f.WhyItMatters)
			}
			fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
			if len(f.ControlMappings) > 0 {
				fmt.Fprintf(&b, "- **Controls:** %s\n", strings.Join(f.ControlMappings, "; "))
			}
			if len(f.References) > 0 {
				fmt.Fprintf(&b, "- **References:** %s\n", strings.Join(f.References, "; "))
			}
			fmt.Fprintln(&b)
		}
	}

	if controls := controlCounts(r.Findings); len(controls) > 0 {
		fmt.Fprintf(&b, "## Compliance mapping\n\n| Control | Findings mapped |\n|---|---:|\n")
		for _, c := range controls {
			fmt.Fprintf(&b, "| %s | %d |\n", escapePipe(c.Control), c.Count)
		}
		fmt.Fprintf(&b, "\nThis is a mapping to recognised control language, not an audit, certification or legal opinion.\n\n")
	}

	if NeedsIncidentChecklist(r.Findings) {
		fmt.Fprintf(&b, "%s\n\n", IncidentChecklist())
	}

	fmt.Fprintf(&b, "## Notes\n\n")
	fmt.Fprintln(&b, "- Only lines added or changed in the diff were scanned; unchanged files and untouched lines were not assessed.")
	fmt.Fprintln(&b, "- Binary files, lockfiles, dependency directories and configured exclusions were skipped.")
	fmt.Fprintln(&b, "- Souq Guard runs offline. In PR mode it calls the GitHub API only to post comments, create requested issues and upload SARIF; it sends no code or telemetry anywhere else.")
	fmt.Fprintln(&b, "- Secret and personal data values are masked in every output, even when the gate fails.")
	return b.Bytes()
}

// RenderInlineComment renders one finding as a pull request review comment.
func RenderInlineComment(f model.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Souq Guard — %s · %s · confidence %s**\n\n", f.Severity.Label(), f.Category, f.Confidence.Label())
	if f.Description != "" {
		fmt.Fprintf(&b, "%s\n\n", f.Description)
	}
	fmt.Fprintf(&b, "**Fix:** %s\n", f.Remediation)
	if len(f.ControlMappings) > 0 {
		fmt.Fprintf(&b, "\n**Controls:** %s\n", strings.Join(f.ControlMappings, "; "))
	}
	if f.Severity.Rank() >= model.SeverityHigh.Rank() {
		switch f.Category {
		case "Secrets":
			fmt.Fprintf(&b, "\n**Treat this as an exposed credential.** Do not paste the value into this pull request. Rotate it through the provider, purge it from history and follow the reporting checklist in the Souq Guard summary (CBN 24 hours; NDPC 72 hours where a personal data breach is likely).\n")
		case "PII":
			fmt.Fprintf(&b, "\n**Treat this as personal data.** Replace the value with synthetic data, review who can access logs or history, and tell your data protection officer.\n")
		}
	}
	if f.Suggestion != "" {
		fmt.Fprintf(&b, "\n**Suggested fix (fix mode):**\n\n```suggestion\n%s\n```\n", f.Suggestion)
	}
	fmt.Fprintf(&b, "\n<!-- souqguard:fp:%s -->\n", f.Fingerprint)
	return b.String()
}

// RenderReviewBody renders the summary that accompanies inline comments.
func RenderReviewBody(r *model.Report, marker string) string {
	var b strings.Builder
	b.WriteString("## Souq Guard — PR security gate\n\n")
	fmt.Fprintf(&b, "**Mode:** `%s` · **Result:** %s\n\n", r.Meta.Mode, GateLabel(r))
	fmt.Fprintf(&b, "| Critical | High | Medium | Low | Info | Total | Blocking |\n|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n",
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Total, r.Summary.Blocking)

	if len(r.Findings) > 0 {
		fmt.Fprintf(&b, "### Findings in this change\n\n")
		limit := len(r.Findings)
		if limit > 10 {
			limit = 10
		}
		for _, f := range r.Findings[:limit] {
			fmt.Fprintf(&b, "- **%s** `%s` — %s (%s, confidence %s)\n", f.Severity.Label(), f.RuleID, escapePipe(f.Title), findingLocation(f), f.Confidence.Label())
		}
		if len(r.Findings) > limit {
			fmt.Fprintf(&b, "- …and %d more; see the Souq Guard report artefact.\n", len(r.Findings)-limit)
		}
		fmt.Fprintln(&b)
	}

	if NeedsIncidentChecklist(r.Findings) {
		fmt.Fprintf(&b, "%s\n\n", IncidentChecklist())
	}

	if controls := controlCounts(r.Findings); len(controls) > 0 {
		fmt.Fprintf(&b, "### Controls touched\n\n")
		for i, c := range controls {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&b, "- %s (%d)\n", c.Control, c.Count)
		}
		fmt.Fprintln(&b)
	}

	b.WriteString("Souq Guard scanned only the lines added in this pull request. Findings come from deterministic rules and control mappings provide context; this is not an audit or certification. Secret and personal data values are masked.\n")
	if marker != "" {
		fmt.Fprintf(&b, "\n<!-- souqguard:summary:%s -->\n", marker)
	}
	return b.String()
}

// RenderIssueBody renders an issue that asks for secret rotation.
func RenderIssueBody(f model.Finding) string {
	var b strings.Builder
	b.WriteString("Souq Guard found an exposed credential in a pull request. Treat it as compromised.\n\n")
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Rule | `%s` — %s |\n", f.RuleID, escapePipe(f.Title))
	fmt.Fprintf(&b, "| Severity | %s |\n", f.Severity.Label())
	fmt.Fprintf(&b, "| Confidence | %s |\n", f.Confidence.Label())
	fmt.Fprintf(&b, "| Location | %s |\n", findingLocation(f))
	fmt.Fprintf(&b, "| Evidence (redacted) | `%s` |\n\n", strings.ReplaceAll(f.Snippet, "`", "'"))
	fmt.Fprintf(&b, "**Remediation:** %s\n\n", f.Remediation)
	if len(f.ControlMappings) > 0 {
		fmt.Fprintf(&b, "**Controls:** %s\n\n", strings.Join(f.ControlMappings, "; "))
	}
	fmt.Fprintf(&b, "%s\n\n", IncidentChecklist())
	fmt.Fprintf(&b, "<!-- souqguard:issue:%s -->\n", f.Fingerprint)
	return b.String()
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
