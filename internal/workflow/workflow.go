// Package workflow analyses GitHub Actions workflow files for risky pipeline
// patterns that need file-level context, such as OIDC scope and environment
// protection on cloud authentication jobs.
package workflow

import (
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	RuleOIDCPRTarget       = "GH-WF-OIDC-PR-TARGET"
	RuleOIDCWorkflowScope  = "GH-WF-OIDC-WORKFLOW-SCOPE"
	RuleMissingEnvironment = "GH-WF-MISSING-ENVIRONMENT"
)

// Finding is a workflow risk anchored to a line in the workflow file.
type Finding struct {
	RuleID    string
	Line      int
	Column    int
	EndColumn int
}

var cloudAuthActions = map[string]bool{
	"aws-actions/configure-aws-credentials": true,
	"azure/login":                           true,
	"google-github-actions/auth":            true,
}

type oidcCandidate struct {
	finding       Finding
	workflowScope bool
}

// Analyze inspects a workflow file and returns findings for the rules that
// require cross-line context. Invalid YAML returns no findings.
func Analyze(content string) []Finding {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := deref(doc.Content[0])
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}

	findings := []Finding{}
	triggers := map[string]bool{}
	if _, onNode := mapEntry(root, "on"); onNode != nil {
		collectTriggers(deref(onNode), triggers)
	}
	prTarget := triggers["pull_request_target"]

	oidc := []oidcCandidate{}
	if _, perms := mapEntry(root, "permissions"); perms != nil {
		if key, val := mapEntry(deref(perms), "id-token"); key != nil && scalarValue(val) == "write" {
			oidc = append(oidc, oidcCandidate{finding: lineFinding(key), workflowScope: true})
		}
	}

	if _, jobs := mapEntry(root, "jobs"); jobs != nil {
		jobs = deref(jobs)
		if jobs.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(jobs.Content); i += 2 {
				job := deref(jobs.Content[i+1])
				if job == nil || job.Kind != yaml.MappingNode {
					continue
				}
				if _, perms := mapEntry(job, "permissions"); perms != nil {
					if key, val := mapEntry(deref(perms), "id-token"); key != nil && scalarValue(val) == "write" {
						oidc = append(oidc, oidcCandidate{finding: lineFinding(key)})
					}
				}
				if _, env := mapEntry(job, "environment"); env != nil {
					continue
				}
				findings = append(findings, missingEnvironmentFindings(job)...)
			}
		}
	}

	seen := map[int]bool{}
	for _, c := range oidc {
		if seen[c.finding.Line] {
			continue
		}
		seen[c.finding.Line] = true
		switch {
		case prTarget:
			c.finding.RuleID = RuleOIDCPRTarget
			findings = append(findings, c.finding)
		case c.workflowScope:
			c.finding.RuleID = RuleOIDCWorkflowScope
			findings = append(findings, c.finding)
		}
	}
	return findings
}

func missingEnvironmentFindings(job *yaml.Node) []Finding {
	out := []Finding{}
	_, steps := mapEntry(job, "steps")
	if steps == nil {
		return out
	}
	steps = deref(steps)
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return out
	}
	for _, step := range steps.Content {
		step = deref(step)
		if step == nil || step.Kind != yaml.MappingNode {
			continue
		}
		_, uses := mapEntry(step, "uses")
		if uses == nil {
			continue
		}
		val := scalarValue(uses)
		action := strings.SplitN(val, "@", 2)[0]
		if !cloudAuthActions[action] {
			continue
		}
		out = append(out, Finding{
			RuleID:    RuleMissingEnvironment,
			Line:      uses.Line,
			Column:    uses.Column,
			EndColumn: uses.Column + len(val),
		})
	}
	return out
}

func collectTriggers(node *yaml.Node, out map[string]bool) {
	node = deref(node)
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if v := strings.TrimSpace(node.Value); v != "" {
			out[v] = true
		}
	case yaml.SequenceNode:
		for _, c := range node.Content {
			collectTriggers(c, out)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			out[strings.TrimSpace(node.Content[i].Value)] = true
		}
	}
}

func lineFinding(key *yaml.Node) Finding {
	return Finding{
		Line:      key.Line,
		Column:    key.Column,
		EndColumn: key.Column + len(key.Value),
	}
}

func mapEntry(node *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	node = deref(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := node.Content[i]
		if k.Value == key {
			return k, node.Content[i+1]
		}
	}
	return nil, nil
}

func scalarValue(node *yaml.Node) string {
	node = deref(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.TrimSpace(node.Value)
}

func deref(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}
