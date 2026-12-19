package scan

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/souqlimited/souq-guard/internal/diff"
	"github.com/souqlimited/souq-guard/internal/mappings"
	"github.com/souqlimited/souq-guard/internal/model"
	"github.com/souqlimited/souq-guard/internal/redact"
	"github.com/souqlimited/souq-guard/internal/rules"
	"github.com/souqlimited/souq-guard/internal/workflow"
)

const (
	ToolName    = "souqguard"
	ToolVersion = "0.1.0"
)

// Options controls a diff scan.
type Options struct {
	Repo              string
	Base              string
	Head              string
	Mode              string
	BlockOn           model.Severity
	MinConfidence     model.Confidence
	Rules             *rules.Catalog
	Mapper            *mappings.Mapper
	Excludes          []string
	DisableRules      []string
	EnableRules       []string
	SeverityOverrides map[string]string
	MaxFileBytes      int64
	Now               func() time.Time
}

// Result holds the scan report.
type Result struct {
	Report *model.Report
}

type activeRule struct {
	rule     rules.Rule
	severity model.Severity
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".idea": true,
	".vscode": true, ".terraform": true, ".jekyll-cache": true, "_site": true,
	"__pycache__": true, ".venv": true, "venv": true,
}

var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".ico": true, ".pdf": true, ".zip": true, ".tar": true, ".gz": true,
	".tgz": true, ".jar": true, ".war": true, ".class": true, ".exe": true,
	".dll": true, ".so": true, ".dylib": true, ".bin": true, ".woff": true,
	".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp4": true,
	".mp3": true, ".mov": true, ".sqlite": true, ".db": true, ".pyc": true,
	".lock": true,
}

var lockFiles = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"npm-shrinkwrap.json": true, "go.sum": true, "Gemfile.lock": true,
	"poetry.lock": true, "Pipfile.lock": true, "composer.lock": true,
	"Cargo.lock": true,
}

// Run scans only the lines added by the change described by the options.
func Run(opts Options) (*Result, error) {
	if strings.TrimSpace(opts.Repo) == "" {
		opts.Repo = "."
	}
	if opts.Mode == "" {
		opts.Mode = model.ModeWarn
	}
	if !model.IsModeName(opts.Mode) {
		return nil, fmt.Errorf("invalid mode %q (use warn, block or fix)", opts.Mode)
	}
	if opts.BlockOn == "" {
		opts.BlockOn = model.SeverityHigh
	}
	if opts.MinConfidence == "" {
		opts.MinConfidence = model.ConfidenceHigh
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 1 << 20
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Rules == nil {
		cat, err := rules.Load()
		if err != nil {
			return nil, err
		}
		opts.Rules = cat
	}
	if opts.Mapper == nil {
		mp, err := mappings.Load()
		if err != nil {
			return nil, err
		}
		opts.Mapper = mp
	}
	active, err := selectRules(opts)
	if err != nil {
		return nil, err
	}
	excludes, err := compileExcludes(opts.Excludes)
	if err != nil {
		return nil, err
	}

	started := opts.Now()
	runID := newRunID()
	files, err := diff.Changed(opts.Repo, opts.Base, opts.Head)
	if err != nil {
		return nil, err
	}
	baseLabel, headLabel := opts.Base, opts.Head
	if strings.TrimSpace(baseLabel) == "" {
		baseLabel = "HEAD (uncommitted)"
		headLabel = "worktree"
	} else if strings.TrimSpace(headLabel) == "" {
		headLabel = "HEAD"
	}
	rep := &model.Report{
		Meta: model.Meta{
			Tool:           ToolName,
			Version:        ToolVersion,
			RulesetVersion: opts.Rules.Version,
			RunID:          runID,
			Mode:           opts.Mode,
			Base:           baseLabel,
			Head:           headLabel,
			StartedAt:      started,
			ChangedFiles:   len(files),
			Offline:        true,
		},
		Findings: []model.Finding{},
	}

	seen := map[string]bool{}
	scannedFiles := 0
	for _, fd := range files {
		rel := filepath.ToSlash(fd.Path)
		if shouldSkipFile(rel, excludes) {
			continue
		}
		content := readFileContent(opts, rel)
		kinds := detectKinds(rel, content)
		applicable := make([]activeRule, 0, len(active))
		byID := map[string]activeRule{}
		for _, ar := range active {
			if !opts.Rules.PathAllowed(ar.rule.ID, rel) {
				continue
			}
			if fk := ar.rule.Detection.FileKind; fk != "" && !kinds[fk] {
				continue
			}
			applicable = append(applicable, ar)
			byID[ar.rule.ID] = ar
		}
		scannedFiles++
		for _, h := range fd.Hunks {
			for _, ln := range h.Added {
				for _, ar := range applicable {
					if ar.rule.Detection.Type == rules.TypeMultilineRegex || ar.rule.Detection.Type == rules.TypeWorkflowAnalyzer {
						continue
					}
					scanLine(&rep.Findings, seen, opts, ar, rel, ln, content)
				}
			}
			for _, ar := range applicable {
				if ar.rule.Detection.Type != rules.TypeMultilineRegex {
					continue
				}
				scanMultiline(&rep.Findings, seen, opts, ar, rel, h)
			}
		}
		if kinds["workflow"] && content != "" {
			added := map[int]string{}
			for _, h := range fd.Hunks {
				for _, ln := range h.Added {
					added[ln.Number] = ln.Text
				}
			}
			for _, cand := range workflow.Analyze(content) {
				ar, ok := byID[cand.RuleID]
				if !ok {
					continue
				}
				text, ok := added[cand.Line]
				if !ok {
					continue
				}
				endCol := cand.EndColumn
				if endCol <= cand.Column {
					endCol = cand.Column
				}
				addFinding(&rep.Findings, seen, opts, ar, rel, cand.Line, cand.Column, endCol, redact.Snippet(text), text)
			}
		}
	}
	rep.Meta.ScannedFiles = scannedFiles
	rep.Meta.FinishedAt = opts.Now()
	rep.Summarize()
	return &Result{Report: rep}, nil
}

func selectRules(opts Options) ([]activeRule, error) {
	disable := map[string]bool{}
	for _, id := range opts.DisableRules {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := opts.Rules.Lookup(id); !ok {
			return nil, fmt.Errorf("unknown rule in disable list: %s", id)
		}
		disable[id] = true
	}
	enable := map[string]bool{}
	for _, id := range opts.EnableRules {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := opts.Rules.Lookup(id); !ok {
			return nil, fmt.Errorf("unknown rule in enable list: %s", id)
		}
		enable[id] = true
	}
	overrides := map[string]model.Severity{}
	for id, sev := range opts.SeverityOverrides {
		if _, ok := opts.Rules.Lookup(id); !ok {
			return nil, fmt.Errorf("unknown rule in severity_overrides: %s", id)
		}
		if !model.IsSeverityName(sev) {
			return nil, fmt.Errorf("invalid severity override %q for %s", sev, id)
		}
		overrides[id] = model.ParseSeverity(sev)
	}
	out := []activeRule{}
	for _, id := range opts.Rules.Order {
		if disable[id] {
			continue
		}
		if len(enable) > 0 && !enable[id] {
			continue
		}
		r := opts.Rules.Rules[id]
		sev := model.ParseSeverity(r.Severity)
		if o, ok := overrides[id]; ok {
			sev = o
		}
		out = append(out, activeRule{rule: r, severity: sev})
	}
	return out, nil
}

func scanLine(out *[]model.Finding, seen map[string]bool, opts Options, ar activeRule, rel string, ln diff.Line, content string) {
	re := opts.Rules.Regex(ar.rule.ID)
	if re == nil {
		return
	}
	if opts.Rules.UnlessMatches(ar.rule.ID, ln.Text) {
		return
	}
	if ar.rule.Detection.Type == rules.TypeContextRegex {
		if content == "" || !opts.Rules.ContextAbsentHolds(ar.rule.ID, content) {
			return
		}
	}
	for _, m := range re.FindAllStringSubmatchIndex(ln.Text, 25) {
		start, end := m[0], m[1]
		if start < 0 || end <= start {
			continue
		}
		if ar.rule.Detection.Type == rules.TypeLabeledRegex && !lineHasKeyword(ln.Text, ar.rule.Detection.Keywords, ar.rule.Detection.RequireKeyword) {
			continue
		}
		matched := ln.Text[start:end]
		if ar.rule.Detection.IgnorePlaceholders && isPlaceholder(matched) {
			continue
		}
		col := utf8.RuneCountInString(ln.Text[:start]) + 1
		endCol := col + utf8.RuneCountInString(matched)
		var snippet string
		if ar.rule.Category == "Secrets" || ar.rule.Category == "PII" {
			snippet = redact.MaskMatch(ln.Text, start, end)
		} else {
			snippet = redact.Snippet(ln.Text)
		}
		addFinding(out, seen, opts, ar, rel, ln.Number, col, endCol, snippet, ln.Text)
		// One finding per rule per line keeps review comments readable.
		break
	}
}

func scanMultiline(out *[]model.Finding, seen map[string]bool, opts Options, ar activeRule, rel string, h diff.Hunk) {
	re := opts.Rules.Regex(ar.rule.ID)
	if re == nil {
		return
	}
	run := []diff.Line{}
	flush := func() {
		if len(run) == 0 {
			return
		}
		var b strings.Builder
		starts := make([]int, len(run))
		for i, l := range run {
			starts[i] = b.Len()
			b.WriteString(l.Text)
			if i < len(run)-1 {
				b.WriteByte('\n')
			}
		}
		text := b.String()
		for _, m := range re.FindAllStringIndex(text, 20) {
			if m[0] >= m[1] {
				continue
			}
			idx := sort.Search(len(starts), func(i int) bool { return starts[i] > m[0] }) - 1
			if idx < 0 {
				continue
			}
			ln := run[idx]
			offset := m[0] - starts[idx]
			if offset < 0 || offset > len(ln.Text) {
				continue
			}
			col := utf8.RuneCountInString(ln.Text[:offset]) + 1
			snippet := "[REDACTED:" + ar.rule.ID + "]"
			addFinding(out, seen, opts, ar, rel, ln.Number, col, col, snippet, ln.Text)
		}
		run = run[:0]
	}
	for _, ln := range h.Added {
		if len(run) > 0 && ln.Number != run[len(run)-1].Number+1 {
			flush()
		}
		run = append(run, ln)
	}
	flush()
}

func addFinding(out *[]model.Finding, seen map[string]bool, opts Options, ar activeRule, rel string, line, col, endCol int, snippet, fullLine string) {
	key := fmt.Sprintf("%s|%s|%d|%d|%s", ar.rule.ID, rel, line, col, snippet)
	if seen[key] {
		return
	}
	seen[key] = true
	r := ar.rule
	f := model.Finding{
		RuleID:       r.ID,
		Title:        r.Title,
		Category:     r.Category,
		Severity:     ar.severity,
		Confidence:   model.ParseConfidence(r.Confidence),
		File:         rel,
		Line:         line,
		Column:       col,
		EndColumn:    endCol,
		Snippet:      snippet,
		Description:  r.Description,
		WhyItMatters: r.WhyItMatters,
		Remediation:  r.Remediation,
		Effort:       defaultString(r.Effort, "low"),
		Owner:        defaultString(r.Owner, "Engineering"),
		References:   append([]string{}, r.References...),
		Fingerprint:  redact.Hash(r.ID + "|" + rel + "|" + snippet),
		RawLine:      fullLine,
	}
	f.ControlMappings = append(f.ControlMappings, mappings.RuleMappings(r.Mappings)...)
	opts.Mapper.Apply(&f)
	f.Tags = uniqueStrings(append([]string{"souqguard"}, r.Tags...))
	f.Blocking = f.IsBlocking(opts.BlockOn, opts.MinConfidence)
	if opts.Mode == model.ModeFix && r.Fix != nil && r.Detection.Type != rules.TypeMultilineRegex {
		if fixed, ok := opts.Rules.ApplyFix(r.ID, fullLine); ok && fixed != fullLine {
			// Never suggest a line that still contains a secret or PII value.
			if redact.String(fixed) == fixed {
				f.Suggestion = fixed
			}
		}
	}
	*out = append(*out, f)
}

func lineHasKeyword(line string, keywords []string, require bool) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, kw := range keywords {
		if containsKeyword(line, kw) {
			return true
		}
	}
	return !require
}

// containsKeyword matches a keyword at word or camelCase boundaries so that
// short labels like "tin" do not match inside words such as "testing", while
// labels like "bvnNumber" and "contactPhone" still match.
func containsKeyword(line, kw string) bool {
	kw = asciiLower(strings.TrimSpace(kw))
	low := asciiLower(line)
	if kw == "" || len(kw) > len(low) {
		return false
	}
	for start := 0; start <= len(low)-len(kw); {
		idx := strings.Index(low[start:], kw)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(kw)
		beforeOK := pos == 0 || !isWordByte(line[pos-1]) ||
			(isLowerByte(line[pos-1]) && isUpperByte(line[pos]))
		afterOK := end >= len(line) || !isWordByte(line[end]) ||
			(isLowerByte(line[end-1]) && isUpperByte(line[end]))
		if beforeOK && afterOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isLowerByte(b byte) bool { return b >= 'a' && b <= 'z' }

func isUpperByte(b byte) bool { return b >= 'A' && b <= 'Z' }

var placeholderRe = regexp.MustCompile(`(?i)^(?:x+|y+|z+|0+|1+|test|fake|dummy|sample|example|none|null|changeme|placeholder|your[_-]?(?:key|secret|token|password))$`)

var placeholderParts = []string{
	"<", "your_", "your-", "placeholder", "changeme", "change_me",
	"dummy", "example", "sample", "xxxx", "redacted", "fake",
	"test123", "test-secret", "test_secret", "test-password", "test_password",
}

func isPlaceholder(v string) bool {
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if v == "" {
		return true
	}
	low := strings.ToLower(v)
	if placeholderRe.MatchString(low) {
		return true
	}
	for _, s := range placeholderParts {
		if strings.Contains(low, s) {
			return true
		}
	}
	if isDigits(v) && (allSameDigit(v) || sequentialDigits(v)) {
		return true
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func allSameDigit(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

func sequentialDigits(s string) bool {
	if len(s) < 4 {
		return false
	}
	asc, desc := true, true
	for i := 1; i < len(s); i++ {
		diff := (int(s[i]-'0') - int(s[i-1]-'0') + 10) % 10
		if diff != 1 {
			asc = false
		}
		if diff != 9 {
			desc = false
		}
	}
	return asc || desc
}

func readFileContent(opts Options, rel string) string {
	var data []byte
	if strings.TrimSpace(opts.Base) != "" {
		ref := strings.TrimSpace(opts.Head)
		if ref == "" {
			ref = "HEAD"
		}
		data, _ = diff.FileContent(opts.Repo, ref, rel)
	} else {
		abs := filepath.Join(opts.Repo, filepath.FromSlash(rel))
		if st, err := os.Stat(abs); err == nil && !st.IsDir() && st.Size() <= opts.MaxFileBytes {
			data, _ = os.ReadFile(abs)
		}
	}
	if len(data) == 0 || int64(len(data)) > opts.MaxFileBytes || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return ""
	}
	return string(data)
}

func detectKinds(rel, content string) map[string]bool {
	kinds := map[string]bool{}
	lowerRel := strings.ToLower(rel)
	ext := strings.ToLower(path.Ext(rel))
	base := strings.ToLower(path.Base(rel))
	isYAML := ext == ".yml" || ext == ".yaml"
	low := strings.ToLower(content)

	if strings.HasPrefix(lowerRel, ".github/workflows/") && isYAML {
		kinds["workflow"] = true
	}
	if isYAML {
		if strings.Contains(content, "apiVersion:") && strings.Contains(content, "kind:") {
			kinds["kubernetes"] = true
		}
		if strings.Contains(low, "services:") && (strings.Contains(low, "image:") || strings.Contains(low, "container_name:") || strings.Contains(low, "ports:")) {
			kinds["compose"] = true
		}
	}
	if strings.Contains(base, "cfn") || strings.Contains(base, "cloudformation") || strings.HasSuffix(base, ".template") ||
		strings.Contains(content, "AWSTemplateFormatVersion") {
		if ext == ".json" || isYAML || strings.HasSuffix(base, ".template") {
			kinds["cloudformation"] = true
		}
	}
	return kinds
}

func compileExcludes(excludes []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(excludes))
	for _, ex := range excludes {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		re, err := globToRegexp(ex)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude pattern %q: %w", ex, err)
		}
		out = append(out, re)
	}
	return out, nil
}

func shouldSkipFile(rel string, excludes []*regexp.Regexp) bool {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if rel == "" {
		return true
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if skipDirs[p] {
			return true
		}
	}
	base := parts[len(parts)-1]
	if lockFiles[base] || skipExt[strings.ToLower(path.Ext(rel))] {
		return true
	}
	for _, re := range excludes {
		if re.MatchString(rel) || re.MatchString(base) {
			return true
		}
	}
	return false
}

func globToRegexp(glob string) (*regexp.Regexp, error) {
	glob = strings.ReplaceAll(strings.TrimSpace(glob), "\\", "/")
	if glob == "" {
		return nil, fmt.Errorf("empty glob")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch glob[i] {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				i++
				if i+1 < len(glob) && glob[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	var last string
	for _, v := range in {
		if v == "" || v == last {
			continue
		}
		out = append(out, v)
		last = v
	}
	return out
}

func newRunID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("run-%d", time.Now().Unix())
	}
	return "run-" + hex.EncodeToString(b)
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
