package model

import (
	"sort"
	"strings"
	"time"
)

const (
	ModeWarn  = "warn"
	ModeBlock = "block"
	ModeFix   = "fix"
)

func IsModeName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ModeWarn, ModeBlock, ModeFix:
		return true
	}
	return false
}

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func IsSeverityName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return true
	}
	return false
}

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

func (s Severity) Label() string {
	switch s {
	case SeverityCritical:
		return "Critical"
	case SeverityHigh:
		return "High"
	case SeverityMedium:
		return "Medium"
	case SeverityLow:
		return "Low"
	default:
		return "Info"
	}
}

// SecuritySeverity returns the numeric CVSS-style score used by GitHub code
// scanning in SARIF rule properties.
func (s Severity) SecuritySeverity() string {
	switch s {
	case SeverityCritical:
		return "9.5"
	case SeverityHigh:
		return "8.0"
	case SeverityMedium:
		return "5.0"
	case SeverityLow:
		return "2.0"
	default:
		return "0.0"
	}
}

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

func ParseConfidence(s string) Confidence {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "very-high":
		return ConfidenceHigh
	case "medium":
		return ConfidenceMedium
	case "low":
		return ConfidenceLow
	default:
		return ConfidenceMedium
	}
}

func IsConfidenceName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "medium", "low":
		return true
	}
	return false
}

func (c Confidence) Rank() int {
	switch c {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	default:
		return 1
	}
}

func (c Confidence) Label() string {
	switch c {
	case ConfidenceHigh:
		return "high"
	case ConfidenceMedium:
		return "medium"
	default:
		return "low"
	}
}

// Finding is a single issue found on a line added by a pull request.
type Finding struct {
	RuleID          string     `json:"rule_id"`
	Title           string     `json:"title"`
	Category        string     `json:"category"`
	Severity        Severity   `json:"severity"`
	Confidence      Confidence `json:"confidence"`
	File            string     `json:"file"`
	Line            int        `json:"line"`
	Column          int        `json:"column"`
	EndColumn       int        `json:"end_column,omitempty"`
	Snippet         string     `json:"snippet"`
	Description     string     `json:"description,omitempty"`
	WhyItMatters    string     `json:"why_it_matters,omitempty"`
	Remediation     string     `json:"remediation"`
	Effort          string     `json:"effort,omitempty"`
	Owner           string     `json:"owner,omitempty"`
	References      []string   `json:"references,omitempty"`
	ControlMappings []string   `json:"control_mappings,omitempty"`
	Tags            []string   `json:"tags,omitempty"`
	Fingerprint     string     `json:"fingerprint"`
	Blocking        bool       `json:"blocking"`
	Suggestion      string     `json:"suggestion,omitempty"`
	// RawLine is the original added line held in memory so fix mode can verify
	// the line before applying a suggestion. It is never serialised.
	RawLine string `json:"-"`
}

// IsBlocking reports whether a finding meets the configured severity and
// confidence thresholds. Low-confidence findings stay advisory.
func (f Finding) IsBlocking(blockOn Severity, minConfidence Confidence) bool {
	return f.Severity.Rank() >= blockOn.Rank() && f.Confidence.Rank() >= minConfidence.Rank()
}

type Summary struct {
	Total      int            `json:"total"`
	Critical   int            `json:"critical"`
	High       int            `json:"high"`
	Medium     int            `json:"medium"`
	Low        int            `json:"low"`
	Info       int            `json:"info"`
	Blocking   int            `json:"blocking"`
	Categories map[string]int `json:"categories"`
}

type Meta struct {
	Tool           string    `json:"tool"`
	Version        string    `json:"version"`
	RulesetVersion string    `json:"ruleset_version"`
	RunID          string    `json:"run_id"`
	Mode           string    `json:"mode"`
	Base           string    `json:"base"`
	Head           string    `json:"head"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
	ChangedFiles   int       `json:"changed_files"`
	ScannedFiles   int       `json:"scanned_files"`
	Offline        bool      `json:"offline"`
}

type Report struct {
	Meta     Meta      `json:"meta"`
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
}

// Summarize recomputes the summary counts from the findings and sorts them by
// severity, file and line.
func (r *Report) Summarize() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
	s := Summary{Categories: map[string]int{}}
	for _, f := range r.Findings {
		s.Total++
		s.Categories[f.Category]++
		if f.Blocking {
			s.Blocking++
		}
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		default:
			s.Info++
		}
	}
	r.Summary = s
}

// BlockingCount returns the number of findings that meet the gate thresholds.
func (r *Report) BlockingCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.Blocking {
			n++
		}
	}
	return n
}
