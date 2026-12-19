package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/souqlimited/souq-guard/internal/model"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
const toolInformationURI = "https://github.com/souqlimited/souq-guard"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifMessage   `json:"shortDescription"`
	FullDescription      *sarifMessage  `json:"fullDescription,omitempty"`
	Help                 *sarifHelp     `json:"help,omitempty"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int           `json:"startLine"`
	StartColumn int           `json:"startColumn,omitempty"`
	EndColumn   int           `json:"endColumn,omitempty"`
	Snippet     *sarifSnippet `json:"snippet,omitempty"`
}

type sarifSnippet struct {
	Text string `json:"text"`
}

// RenderSARIF renders the report as SARIF 2.1.0 for GitHub code scanning.
func RenderSARIF(r *model.Report) ([]byte, error) {
	rulesByID := map[string]sarifRule{}
	ruleOrder := []string{}
	results := make([]sarifResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		level := sarifLevel(f.Severity)
		idx, ok := indexOf(ruleOrder, f.RuleID)
		if !ok {
			short := f.Title
			full := strings.TrimSpace(f.Description)
			if full == "" {
				full = f.Title
			}
			helpText := f.Remediation
			if f.WhyItMatters != "" {
				helpText = f.WhyItMatters + "\n\n" + f.Remediation
			}
			rule := sarifRule{
				ID:                   f.RuleID,
				Name:                 f.Title,
				ShortDescription:     sarifMessage{Text: short},
				FullDescription:      &sarifMessage{Text: full},
				Help:                 &sarifHelp{Text: helpText, Markdown: helpText},
				DefaultConfiguration: sarifConfig{Level: level},
				Properties: map[string]any{
					"category":          f.Category,
					"severity":          string(f.Severity),
					"confidence":        string(f.Confidence),
					"security-severity": f.Severity.SecuritySeverity(),
					"precision":         sarifPrecision(f.Confidence),
					"tags":              sarifTags(f),
					"remediation":       f.Remediation,
					"controlMappings":   f.ControlMappings,
				},
			}
			if uri := firstURL(f.References); uri != "" {
				rule.HelpURI = uri
			}
			rulesByID[f.RuleID] = rule
			ruleOrder = append(ruleOrder, f.RuleID)
			idx = len(ruleOrder) - 1
		}
		region := sarifRegion{StartLine: f.Line, StartColumn: f.Column}
		if f.EndColumn > f.Column {
			region.EndColumn = f.EndColumn
		}
		if f.Snippet != "" {
			region.Snippet = &sarifSnippet{Text: f.Snippet}
		}
		msg := fmt.Sprintf("%s (%s, confidence %s). %s", f.Title, f.Severity.Label(), f.Confidence.Label(), f.Remediation)
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: idx,
			Level:     level,
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
					Region:           region,
				},
			}},
			PartialFingerprints: map[string]string{"souqGuard/v1": f.Fingerprint},
			Properties: map[string]any{
				"severity":        string(f.Severity),
				"confidence":      string(f.Confidence),
				"category":        f.Category,
				"blocking":        f.Blocking,
				"controlMappings": f.ControlMappings,
			},
		})
	}

	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, rulesByID[id])
	}
	doc := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:            r.Meta.Tool,
				Version:         r.Meta.Version,
				SemanticVersion: r.Meta.Version,
				InformationURI:  toolInformationURI,
				Rules:           rules,
			}},
			Invocations: []sarifInvocation{{ExecutionSuccessful: true}},
			Results:     results,
			Properties: map[string]any{
				"mode":            r.Meta.Mode,
				"rulesetVersion":  r.Meta.RulesetVersion,
				"runId":           r.Meta.RunID,
				"blocking":        r.Summary.Blocking,
				"changedFiles":    r.Meta.ChangedFiles,
				"scannedFiles":    r.Meta.ScannedFiles,
				"toolVersion":     r.Meta.Version,
				"toolDisplayName": "Souq Guard",
			},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func sarifPrecision(c model.Confidence) string {
	switch c {
	case model.ConfidenceHigh:
		return "high"
	case model.ConfidenceMedium:
		return "medium"
	default:
		return "low"
	}
}

func sarifTags(f model.Finding) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range append([]string{"security", "souqguard", strings.ToLower(f.Category)}, f.Tags...) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func firstURL(refs []string) string {
	for _, r := range refs {
		if strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://") {
			return r
		}
	}
	return ""
}

func indexOf(list []string, v string) (int, bool) {
	for i, x := range list {
		if x == v {
			return i, true
		}
	}
	return 0, false
}
