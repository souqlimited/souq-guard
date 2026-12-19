package workflow

import (
	"testing"
)

func rules(findings []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range findings {
		out[f.RuleID] = append(out[f.RuleID], f)
	}
	return out
}

func TestOIDCWithPullRequestTarget(t *testing.T) {
	content := `name: Deploy
on:
  pull_request_target:
permissions:
  contents: read
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
`
	got := rules(Analyze(content))
	list := got[RuleOIDCPRTarget]
	if len(list) != 1 {
		t.Fatalf("expected 1 OIDC pull_request_target finding, got %+v", got)
	}
	if list[0].Line != 6 {
		t.Errorf("expected line 6, got %d", list[0].Line)
	}
	if len(got[RuleOIDCWorkflowScope]) != 0 {
		t.Error("pull_request_target finding should replace the workflow-scope finding")
	}
}

func TestOIDCWorkflowScope(t *testing.T) {
	content := `name: Release
on:
  push:
    tags: ["v*"]
permissions:
  id-token: write
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: echo ok
`
	got := rules(Analyze(content))
	scope := got[RuleOIDCWorkflowScope]
	if len(scope) != 1 || scope[0].Line != 6 {
		t.Fatalf("expected one workflow-scope finding on line 6, got %+v", got)
	}
	if len(got[RuleOIDCPRTarget]) != 0 {
		t.Error("did not expect a pull_request_target finding")
	}
}

func TestJobScopedOIDCIsAllowed(t *testing.T) {
	content := `name: Release
on: [push]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: echo ok
`
	if got := Analyze(content); len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}
}

func TestMissingEnvironment(t *testing.T) {
	content := `name: Deploy
on: [push]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
      - uses: azure/login@v2
  release:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: google-github-actions/auth@v2
`
	got := rules(Analyze(content))
	list := got[RuleMissingEnvironment]
	if len(list) != 2 {
		t.Fatalf("expected 2 missing-environment findings, got %+v", got)
	}
	if list[0].Line != 10 || list[1].Line != 13 {
		t.Errorf("unexpected lines: %+v", list)
	}
}

func TestInvalidYAML(t *testing.T) {
	if got := Analyze("name: [unterminated"); len(got) != 0 {
		t.Fatalf("expected no findings for invalid YAML, got %+v", got)
	}
}
