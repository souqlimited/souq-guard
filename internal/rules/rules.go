package rules

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	rulepacks "github.com/souqlimited/souq-guard/rules"
	"gopkg.in/yaml.v3"

	"github.com/souqlimited/souq-guard/internal/model"
)

const (
	TypeRegex            = "regex"
	TypeLabeledRegex     = "labeled_regex"
	TypeMultilineRegex   = "multiline_regex"
	TypeContextRegex     = "context_regex"
	TypeWorkflowAnalyzer = "workflow_analyzer"
)

type Detection struct {
	Type               string   `yaml:"type"`
	Pattern            string   `yaml:"pattern"`
	Keywords           []string `yaml:"keywords"`
	RequireKeyword     bool     `yaml:"require_keyword"`
	Paths              []string `yaml:"paths"`
	ExcludePaths       []string `yaml:"exclude_paths"`
	FileKind           string   `yaml:"file_kind"`
	IgnorePlaceholders bool     `yaml:"ignore_placeholders"`
	UnlessPattern      string   `yaml:"unless_pattern"`
	ContextAbsent      []string `yaml:"context_absent"`
}

type Fix struct {
	Pattern     string `yaml:"pattern"`
	Replacement string `yaml:"replacement"`
}

type Rule struct {
	ID           string              `yaml:"id"`
	Title        string              `yaml:"title"`
	Category     string              `yaml:"category"`
	Severity     string              `yaml:"severity"`
	Confidence   string              `yaml:"confidence"`
	Description  string              `yaml:"description"`
	WhyItMatters string              `yaml:"why_it_matters"`
	Remediation  string              `yaml:"remediation"`
	Effort       string              `yaml:"effort"`
	Owner        string              `yaml:"owner"`
	References   []string            `yaml:"references"`
	Tags         []string            `yaml:"tags"`
	Mappings     map[string][]string `yaml:"mappings"`
	Detection    Detection           `yaml:"detection"`
	Fix          *Fix                `yaml:"fix"`
}

type Pack struct {
	Version string `yaml:"version"`
	Name    string `yaml:"name"`
	Rules   []Rule `yaml:"rules"`
}

type Catalog struct {
	Rules         map[string]Rule
	Order         []string
	Version       string
	regex         map[string]*regexp.Regexp
	pathRe        map[string][]*regexp.Regexp
	excludeRe     map[string][]*regexp.Regexp
	fixRe         map[string]*regexp.Regexp
	unlessRe      map[string]*regexp.Regexp
	contextAbsent map[string][]*regexp.Regexp
}

var packFiles = []string{"secrets.yaml", "nigerian-pii.yaml", "iac.yaml", "workflows.yaml", "data-guard.yaml"}

func Load() (*Catalog, error) {
	c := &Catalog{
		Rules:         map[string]Rule{},
		regex:         map[string]*regexp.Regexp{},
		pathRe:        map[string][]*regexp.Regexp{},
		excludeRe:     map[string][]*regexp.Regexp{},
		fixRe:         map[string]*regexp.Regexp{},
		unlessRe:      map[string]*regexp.Regexp{},
		contextAbsent: map[string][]*regexp.Regexp{},
	}
	for _, name := range packFiles {
		data, err := rulepacks.FS.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read rule pack %s: %w", name, err)
		}
		var p Pack
		if err := yaml.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parse rule pack %s: %w", name, err)
		}
		if c.Version == "" {
			c.Version = p.Version
		} else if p.Version != "" && p.Version != c.Version {
			return nil, fmt.Errorf("rule pack %s has version %q, expected %q", name, p.Version, c.Version)
		}
		for _, r := range p.Rules {
			if err := c.register(r); err != nil {
				return nil, fmt.Errorf("rule %s: %w", r.ID, err)
			}
		}
	}
	sort.Strings(c.Order)
	if c.Version == "" {
		c.Version = "builtin"
	}
	return c, nil
}

func (c *Catalog) register(r Rule) error {
	if r.ID == "" {
		return fmt.Errorf("rule has no id")
	}
	if _, exists := c.Rules[r.ID]; exists {
		return fmt.Errorf("duplicate rule id %s", r.ID)
	}
	if r.Title == "" {
		return fmt.Errorf("missing title")
	}
	if r.Category == "" {
		return fmt.Errorf("missing category")
	}
	if !model.IsSeverityName(r.Severity) {
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	if !model.IsConfidenceName(r.Confidence) {
		return fmt.Errorf("invalid confidence %q", r.Confidence)
	}
	if r.Remediation == "" {
		return fmt.Errorf("missing remediation")
	}
	switch r.Detection.Type {
	case TypeRegex, TypeLabeledRegex, TypeMultilineRegex, TypeContextRegex:
		if r.Detection.Pattern == "" {
			return fmt.Errorf("regex rule missing pattern")
		}
		re, err := regexp.Compile(r.Detection.Pattern)
		if err != nil {
			return fmt.Errorf("compile pattern: %w", err)
		}
		c.regex[r.ID] = re
	case TypeWorkflowAnalyzer:
		// Findings come from the built-in workflow analyzer; no line pattern is needed.
	default:
		return fmt.Errorf("unsupported detection type %q", r.Detection.Type)
	}
	if r.Detection.UnlessPattern != "" {
		re, err := regexp.Compile(r.Detection.UnlessPattern)
		if err != nil {
			return fmt.Errorf("compile unless_pattern: %w", err)
		}
		c.unlessRe[r.ID] = re
	}
	for _, p := range r.Detection.ContextAbsent {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("compile context_absent pattern: %w", err)
		}
		c.contextAbsent[r.ID] = append(c.contextAbsent[r.ID], re)
	}
	for _, g := range r.Detection.Paths {
		re, err := globToRegexp(g)
		if err != nil {
			return fmt.Errorf("compile path glob %q: %w", g, err)
		}
		c.pathRe[r.ID] = append(c.pathRe[r.ID], re)
	}
	for _, g := range r.Detection.ExcludePaths {
		re, err := globToRegexp(g)
		if err != nil {
			return fmt.Errorf("compile exclude glob %q: %w", g, err)
		}
		c.excludeRe[r.ID] = append(c.excludeRe[r.ID], re)
	}
	if r.Fix != nil {
		if r.Fix.Pattern == "" {
			return fmt.Errorf("fix missing pattern")
		}
		re, err := regexp.Compile(r.Fix.Pattern)
		if err != nil {
			return fmt.Errorf("compile fix pattern: %w", err)
		}
		c.fixRe[r.ID] = re
	}
	c.Rules[r.ID] = r
	c.Order = append(c.Order, r.ID)
	return nil
}

func (c *Catalog) Lookup(id string) (Rule, bool) {
	r, ok := c.Rules[id]
	return r, ok
}

func (c *Catalog) Regex(id string) *regexp.Regexp {
	return c.regex[id]
}

// PathAllowed reports whether a rule's path filters accept the file path.
// Globs without a slash, such as "*.tf", match the file name at any depth.
func (c *Catalog) PathAllowed(id, relPath string) bool {
	relPath = strings.ReplaceAll(relPath, "\\", "/")
	base := path.Base(relPath)
	if paths := c.pathRe[id]; len(paths) > 0 {
		matched := false
		for _, re := range paths {
			if re.MatchString(relPath) || re.MatchString(base) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, re := range c.excludeRe[id] {
		if re.MatchString(relPath) || re.MatchString(base) {
			return false
		}
	}
	return true
}

// UnlessMatches reports whether a line contains a masking or exemption marker
// that suppresses the rule.
func (c *Catalog) UnlessMatches(id, line string) bool {
	re := c.unlessRe[id]
	return re != nil && re.MatchString(line)
}

// ContextAbsentHolds reports whether none of a context rule's required
// markers appear in the file. A context rule fires only while its safeguard
// is absent.
func (c *Catalog) ContextAbsentHolds(id, content string) bool {
	for _, re := range c.contextAbsent[id] {
		if re.MatchString(content) {
			return false
		}
	}
	return true
}

// ApplyFix returns the suggested replacement line when a rule defines a safe,
// deterministic fix.
func (c *Catalog) ApplyFix(id, line string) (string, bool) {
	re := c.fixRe[id]
	if re == nil {
		return "", false
	}
	out := re.ReplaceAllString(line, c.Rules[id].Fix.Replacement)
	if out == line {
		return "", false
	}
	return out, true
}

// globToRegexp converts a path glob with *, ? and ** into an anchored regexp.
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
