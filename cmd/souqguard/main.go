package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/souqlimited/souq-guard/internal/audit"
	"github.com/souqlimited/souq-guard/internal/config"
	"github.com/souqlimited/souq-guard/internal/diff"
	"github.com/souqlimited/souq-guard/internal/fix"
	"github.com/souqlimited/souq-guard/internal/github"
	"github.com/souqlimited/souq-guard/internal/mappings"
	"github.com/souqlimited/souq-guard/internal/model"
	"github.com/souqlimited/souq-guard/internal/report"
	"github.com/souqlimited/souq-guard/internal/rules"
	"github.com/souqlimited/souq-guard/internal/scan"
)

const configFileName = ".souqguard.yaml"

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*m = append(*m, part)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "pr":
		return cmdPR(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "souqguard %s\n", scan.ToolVersion)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Souq Guard - deterministic PR security gate for secrets, Nigerian PII, IaC and workflows

Usage:
  souqguard init [--force]
  souqguard scan [--repo .] [--base main] [--mode warn|block|fix]
  souqguard pr   [--repo .] [--pr 42] [--mode warn|block|fix]
  souqguard rules
  souqguard version

scan compares a base ref with the working tree (or HEAD when --base is set)
and scans only lines added by the change. pr does the same in a pull request,
posts inline review comments, emits check annotations, uploads SARIF to GitHub
code scanning and can open an issue when an exposed secret needs rotation.

Exit codes: 0 pass, 1 findings at or above the block threshold in block or fix
mode, 2 usage or runtime error. Souq Guard is offline; it sends no telemetry.
`)
}

type baseFlags struct {
	fs            *flag.FlagSet
	repo          string
	base          string
	head          string
	configPath    string
	mode          string
	blockOn       string
	minConfidence string
	out           string
	formats       string
	excludes      multiFlag
	disableRules  multiFlag
	quiet         bool
}

func newBaseFlags(name string, stderr io.Writer) *baseFlags {
	bf := &baseFlags{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	bf.fs.SetOutput(stderr)
	bf.fs.StringVar(&bf.repo, "repo", ".", "path to the local repository")
	bf.fs.StringVar(&bf.base, "base", "", "base git ref (PR mode defaults to the pull request base)")
	bf.fs.StringVar(&bf.head, "head", "", "head git ref (default HEAD)")
	bf.fs.StringVar(&bf.configPath, "config", configFileName, "path to the Souq Guard config file")
	bf.fs.StringVar(&bf.mode, "mode", "", "gate mode: warn, block or fix (overrides config)")
	bf.fs.StringVar(&bf.blockOn, "block-on", "", "minimum severity that can block: critical, high, medium, low")
	bf.fs.StringVar(&bf.minConfidence, "min-confidence", "", "minimum confidence that can block: high, medium, low")
	bf.fs.StringVar(&bf.out, "out", "", "output directory for reports and the audit log")
	bf.fs.StringVar(&bf.formats, "format", "", "comma-separated report formats: json,md,sarif")
	bf.fs.Var(&bf.excludes, "exclude", "extra path glob to exclude (repeatable)")
	bf.fs.Var(&bf.disableRules, "disable-rule", "rule ID to disable (repeatable)")
	bf.fs.BoolVar(&bf.quiet, "quiet", false, "suppress progress output")
	return bf
}

func (bf *baseFlags) parse(args []string) (bool, error) {
	if err := bf.fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func (bf *baseFlags) resolveConfig() (config.Config, error) {
	cfg, err := config.Load(bf.configPath)
	if err != nil {
		return cfg, err
	}
	if strings.TrimSpace(bf.mode) != "" {
		cfg.Mode = bf.mode
	}
	if strings.TrimSpace(bf.blockOn) != "" {
		cfg.BlockOn = bf.blockOn
	}
	if strings.TrimSpace(bf.minConfidence) != "" {
		cfg.MinConfidence = bf.minConfidence
	}
	if strings.TrimSpace(bf.out) != "" {
		cfg.Output = bf.out
	}
	if strings.TrimSpace(bf.formats) != "" {
		cfg.Formats = report.ParseFormats(bf.formats)
	}
	cfg.Exclude = append(cfg.Exclude, bf.excludes...)
	cfg.DisableRules = append(cfg.DisableRules, bf.disableRules...)
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	cfg.BlockOn = strings.ToLower(strings.TrimSpace(cfg.BlockOn))
	cfg.MinConfidence = strings.ToLower(strings.TrimSpace(cfg.MinConfidence))
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func newScanOptions(cfg config.Config, bf *baseFlags) (scan.Options, *rules.Catalog, error) {
	cat, err := rules.Load()
	if err != nil {
		return scan.Options{}, nil, err
	}
	mp, err := mappings.Load()
	if err != nil {
		return scan.Options{}, nil, err
	}
	opts := scan.Options{
		Repo:              bf.repo,
		Base:              bf.base,
		Head:              bf.head,
		Mode:              cfg.Mode,
		BlockOn:           model.ParseSeverity(cfg.BlockOn),
		MinConfidence:     model.ParseConfidence(cfg.MinConfidence),
		Rules:             cat,
		Mapper:            mp,
		Excludes:          cfg.Exclude,
		DisableRules:      cfg.DisableRules,
		EnableRules:       cfg.EnableRules,
		SeverityOverrides: cfg.SeverityOverrides,
	}
	return opts, cat, nil
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "overwrite an existing .souqguard.yaml")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !*force {
		if _, err := os.Stat(configFileName); err == nil {
			fmt.Fprintf(stdout, "%s already exists; use --force to overwrite.\n", configFileName)
			return 0
		}
	}
	if err := os.WriteFile(configFileName, []byte(config.Template), 0o644); err != nil {
		fmt.Fprintln(stderr, "write config:", err)
		return 2
	}
	fmt.Fprintf(stdout, "Created %s\n\nEdit it, then run:\n  souqguard scan --repo .\n", configFileName)
	return 0
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	cat, err := rules.Load()
	if err != nil {
		fmt.Fprintln(stderr, "load rules:", err)
		return 2
	}
	fmt.Fprintf(stdout, "Souq Guard ruleset %s (%d rules)\n\n", cat.Version, len(cat.Order))
	fmt.Fprintf(stdout, "%-30s %-9s %-9s %-12s %s\n", "ID", "SEVERITY", "CONFIDENCE", "CATEGORY", "TITLE")
	for _, id := range cat.Order {
		r := cat.Rules[id]
		fmt.Fprintf(stdout, "%-30s %-9s %-9s %-12s %s\n", r.ID, r.Severity, r.Confidence, r.Category, r.Title)
	}
	return 0
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	bf := newBaseFlags("scan", stderr)
	annotations := bf.fs.Bool("annotations", false, "emit GitHub Actions annotations to stdout")
	summary := bf.fs.Bool("summary", false, "append the Markdown summary to GITHUB_STEP_SUMMARY when set")
	applyFixes := bf.fs.Bool("apply-fixes", false, "apply safe fixes to files in the working tree (mode fix only)")
	help, err := bf.parse(args)
	if help {
		return 0
	}
	if err != nil {
		return 2
	}
	cfg, err := bf.resolveConfig()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}
	if *applyFixes && cfg.Mode != model.ModeFix {
		fmt.Fprintln(stderr, "--apply-fixes requires --mode fix (or mode: fix in config).")
		return 2
	}
	opts, _, err := newScanOptions(cfg, bf)
	if err != nil {
		fmt.Fprintln(stderr, "initialise scanner:", err)
		return 2
	}
	res, err := scan.Run(opts)
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 2
	}
	rep := res.Report
	paths, err := report.WriteAll(cfg.Output, rep, report.ParseFormats(strings.Join(cfg.Formats, ",")))
	if err != nil {
		fmt.Fprintln(stderr, "write report:", err)
		return 2
	}
	logger := logScan(cfg, rep, stderr)
	if rep.Meta.Mode == model.ModeFix {
		var fixChanges []fix.FileChange
		var fixErr error
		if *applyFixes {
			fixChanges, fixErr = fix.ApplyToWorkingTree(bf.repo, rep.Findings)
			for _, c := range fixChanges {
				for _, e := range c.Applied {
					logger.Log(audit.Entry{Action: "fix_apply", Mode: rep.Meta.Mode, RuleID: e.RuleID, File: c.Path, Line: e.Line, Fingerprint: e.Fingerprint, Detail: "applied to working tree"})
				}
			}
			if len(fixChanges) > 0 {
				logger.Log(audit.Entry{Action: "fix_batch", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("applied files=%d fixes=%d", len(fixChanges), appliedCount(fixChanges))})
			}
		} else {
			ref := ""
			if strings.TrimSpace(opts.Base) != "" {
				ref = opts.Head
				if ref == "" {
					ref = "HEAD"
				}
			}
			fixChanges, fixErr = fix.Changes(bf.repo, ref, rep.Findings)
		}
		if fixErr != nil {
			fmt.Fprintf(stderr, "Souq Guard: compute fixes: %v\n", fixErr)
		}
		if p := writePatchFile(cfg.Output, fixChanges, logger, stderr); p != "" {
			paths["patch"] = p
		}
		if *applyFixes && len(fixChanges) > 0 && !bf.quiet {
			fmt.Fprintf(stdout, "Applied %d safe fix(es) to %d file(s).\n", appliedCount(fixChanges), len(fixChanges))
		}
	}
	if *annotations {
		for _, a := range github.Annotations(rep.Findings, rep.Meta.Mode != model.ModeWarn) {
			fmt.Fprintln(stdout, a)
		}
	}
	if *summary {
		appendStepSummary(rep, stderr)
	}
	if !bf.quiet {
		fmt.Fprintf(stdout, "Souq Guard %s — diff scan (offline)\n", scan.ToolVersion)
		fmt.Fprintf(stdout, "Diff: %s...%s (%d changed files, %d scanned)\n", rep.Meta.Base, rep.Meta.Head, rep.Meta.ChangedFiles, rep.Meta.ScannedFiles)
		printSummary(stdout, rep)
		keys := sortedKeys(paths)
		for _, k := range keys {
			fmt.Fprintf(stdout, "Wrote %s: %s\n", k, paths[k])
		}
	}
	if report.GateFailed(rep) {
		return 1
	}
	return 0
}

func cmdPR(args []string, stdout, stderr io.Writer) int {
	bf := newBaseFlags("pr", stderr)
	prNumber := bf.fs.Int("pr", 0, "pull request number (defaults to GITHUB_EVENT_PATH)")
	slug := bf.fs.String("repo-slug", os.Getenv("GITHUB_REPOSITORY"), "GitHub repository as owner/name")
	token := bf.fs.String("token", envToken(), "GitHub token (defaults to GITHUB_TOKEN or GH_TOKEN)")
	apiURL := bf.fs.String("api-url", envDefault("GITHUB_API_URL", "https://api.github.com"), "GitHub API base URL")
	eventPath := bf.fs.String("event", os.Getenv("GITHUB_EVENT_PATH"), "path to the GitHub event payload")
	noComment := bf.fs.Bool("no-comment", false, "do not post inline review comments")
	noAnnotations := bf.fs.Bool("no-annotations", false, "do not emit GitHub Actions annotations")
	noUpload := bf.fs.Bool("no-upload-sarif", false, "do not upload SARIF to GitHub code scanning")
	createIssues := bf.fs.Bool("create-issues", false, "open an issue for high-confidence exposed secrets")
	noCreateIssues := bf.fs.Bool("no-create-issues", false, "do not open issues even when config enables it")
	noSummary := bf.fs.Bool("no-summary", false, "do not append the Markdown summary to the step summary")
	dryRun := bf.fs.Bool("dry-run", false, "print planned annotations and comments without calling the GitHub API")
	commitFixes := bf.fs.Bool("commit-fixes", false, "commit safe fixes to the pull request branch (mode fix only; needs contents write)")
	help, err := bf.parse(args)
	if help {
		return 0
	}
	if err != nil {
		return 2
	}
	cfg, err := bf.resolveConfig()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 2
	}
	if *noComment {
		cfg.Comment = false
	}
	if *noAnnotations {
		cfg.Annotations = false
	}
	if *noUpload {
		cfg.UploadSARIF = false
	}
	if *createIssues {
		cfg.CreateIssues = true
	}
	if *noCreateIssues {
		cfg.CreateIssues = false
	}

	var ev *github.Event
	if strings.TrimSpace(*eventPath) != "" {
		ev, err = github.ReadEvent(*eventPath)
		if err != nil {
			if !os.IsNotExist(err) {
				fmt.Fprintf(stderr, "read event payload: %v\n", err)
				return 2
			}
			ev = nil
		}
	}
	if *prNumber == 0 && ev != nil {
		*prNumber = ev.PullRequest.Number
	}
	if strings.TrimSpace(*slug) == "" && ev != nil {
		*slug = ev.Repository.FullName
	}
	base := strings.TrimSpace(bf.base)
	if base == "" && ev != nil {
		base = ev.PullRequest.Base.SHA
	}
	if base == "" && strings.TrimSpace(os.Getenv("GITHUB_BASE_REF")) != "" {
		base = "origin/" + os.Getenv("GITHUB_BASE_REF")
	}
	if base == "" {
		fmt.Fprintln(stderr, "no base ref. Pass --base, or run from a pull_request event with a readable GITHUB_EVENT_PATH.")
		return 2
	}

	opts, _, err := newScanOptions(cfg, bf)
	if err != nil {
		fmt.Fprintln(stderr, "initialise scanner:", err)
		return 2
	}
	opts.Base = base
	if opts.Head == "" {
		opts.Head = "HEAD"
	}
	headSHA := ""
	if ev != nil && ev.PullRequest.Head.SHA != "" {
		headSHA = ev.PullRequest.Head.SHA
	}
	if headSHA == "" {
		if resolved, err := diff.Resolve(bf.repo, opts.Head); err == nil {
			headSHA = resolved
		} else {
			headSHA = opts.Head
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := scan.Run(opts)
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 2
	}
	rep := res.Report
	paths, err := report.WriteAll(cfg.Output, rep, report.ParseFormats(strings.Join(cfg.Formats, ",")))
	if err != nil {
		fmt.Fprintln(stderr, "write report:", err)
		return 2
	}
	logger := logScan(cfg, rep, stderr)
	enforced := rep.Meta.Mode != model.ModeWarn

	var fixChanges []fix.FileChange
	if rep.Meta.Mode == model.ModeFix {
		ref := headSHA
		if ref == "" {
			ref = "HEAD"
		}
		changes, fixErr := fix.Changes(bf.repo, ref, rep.Findings)
		if fixErr != nil {
			fmt.Fprintf(stderr, "Souq Guard: compute fixes: %v\n", fixErr)
		}
		if len(changes) == 0 && ref != "HEAD" {
			// The head commit may be unavailable in a shallow clone; fall back
			// to the checked out revision for the patch artefact.
			changes, _ = fix.Changes(bf.repo, "HEAD", rep.Findings)
		}
		fixChanges = changes
		if p := writePatchFile(cfg.Output, fixChanges, logger, stderr); p != "" {
			paths["patch"] = p
		}
	}

	if cfg.Annotations {
		for _, a := range github.Annotations(rep.Findings, enforced) {
			fmt.Fprintln(stdout, a)
		}
	}
	if !*noSummary {
		appendStepSummary(rep, stderr)
	}

	owner, repoSlug, slugOK := github.SplitRepo(*slug)
	client := github.NewClient(*token, *apiURL)
	apiReady := slugOK && *token != "" && *prNumber > 0

	// Inline review comments and the summary review.
	if cfg.Comment {
		posted, skipped := 0, 0
		if *dryRun {
			existing := map[string]bool{}
			plans := planInlineComments(rep, existing)
			if len(plans) > 0 {
				fmt.Fprintf(stdout, "--- planned inline review comments (%d) ---\n", len(plans))
				for _, p := range plans {
					fmt.Fprintf(stdout, "--- %s:%d ---\n%s\n", p.Path, p.Line, p.Body)
				}
			}
			fmt.Fprintf(stdout, "--- planned review summary ---\n%s\n", report.RenderReviewBody(rep, headSHA))
			logger.Log(audit.Entry{Action: "comment_planned", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("inline=%d", len(plans))})
		} else if apiReady {
			existingMarkers := map[string]bool{}
			summaryMarker := "<!-- souqguard:summary:" + headSHA + " -->"
			summaryExists := false
			if comments, err := client.ListReviewComments(ctx, owner, repoSlug, *prNumber); err != nil {
				fmt.Fprintf(stderr, "Souq Guard: could not list existing review comments: %v\n", err)
				logger.Log(audit.Entry{Action: "comment_error", Mode: rep.Meta.Mode, Detail: "list review comments failed"})
			} else {
				for _, c := range comments {
					for _, fp := range markerFingerprints(c.Body) {
						existingMarkers[fp] = true
					}
				}
			}
			if reviews, err := client.ListReviews(ctx, owner, repoSlug, *prNumber); err == nil {
				for _, rv := range reviews {
					if strings.Contains(rv.Body, summaryMarker) {
						summaryExists = true
						break
					}
				}
			}
			plans := planInlineComments(rep, existingMarkers)
			for _, f := range rep.Findings {
				if existingMarkers[f.Fingerprint] {
					skipped++
				}
			}
			reviewComments := make([]github.ReviewComment, 0, len(plans))
			for _, p := range plans {
				reviewComments = append(reviewComments, github.ReviewComment{Path: p.Path, Line: p.Line, Side: "RIGHT", Body: p.Body})
			}
			needSummary := !summaryExists && len(rep.Findings) > 0
			if len(reviewComments) > 0 || needSummary || !summaryExists {
				req := github.ReviewRequest{CommitID: headSHA, Event: "COMMENT", Comments: reviewComments}
				if needSummary {
					req.Body = report.RenderReviewBody(rep, headSHA)
				}
				if len(req.Comments) == 0 && req.Body == "" {
					req.Body = report.RenderReviewBody(rep, headSHA)
				}
				if err := client.CreateReview(ctx, owner, repoSlug, *prNumber, req); err != nil {
					fmt.Fprintf(stderr, "Souq Guard: could not post review comments: %v\n", err)
					logger.Log(audit.Entry{Action: "comment_error", Mode: rep.Meta.Mode, Detail: err.Error()})
				} else {
					posted = len(reviewComments)
					for _, p := range plans {
						for _, f := range p.Findings {
							e := audit.Entry{Action: "comment", Mode: rep.Meta.Mode, RuleID: f.RuleID, File: f.File, Line: f.Line, Fingerprint: f.Fingerprint, Detail: "posted inline comment"}
							if f.Suggestion != "" {
								e.Detail = "posted inline comment with suggestion"
							}
							logger.Log(e)
						}
					}
					if needSummary {
						logger.Log(audit.Entry{Action: "summary", Mode: rep.Meta.Mode, Detail: "posted review summary"})
					}
				}
			}
			logger.Log(audit.Entry{Action: "comment_batch", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("posted=%d skipped_duplicates=%d summary_posted=%t", posted, skipped, needSummary)})
		} else {
			fmt.Fprintln(stderr, "Souq Guard: skipping review comments (need --pr, a repository slug and a token)")
			logger.Log(audit.Entry{Action: "comment_skipped", Mode: rep.Meta.Mode, Detail: "missing PR number, repository or token"})
		}
	}

	// Issues for exposed secrets.
	if cfg.CreateIssues {
		targets := secretTargets(rep)
		if len(targets) == 0 {
			// Nothing to open.
		} else if *dryRun {
			for _, f := range targets {
				fmt.Fprintf(stdout, "--- planned issue ---\nTitle: %s\n%s\n", issueTitle(f), report.RenderIssueBody(f))
			}
			logger.Log(audit.Entry{Action: "issue_planned", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("issues=%d", len(targets))})
		} else if apiReady {
			openBodies := []string{}
			if issues, err := client.ListOpenIssues(ctx, owner, repoSlug); err != nil {
				fmt.Fprintf(stderr, "Souq Guard: could not list open issues: %v\n", err)
				logger.Log(audit.Entry{Action: "issue_error", Mode: rep.Meta.Mode, Detail: "list issues failed"})
			} else {
				for _, is := range issues {
					openBodies = append(openBodies, is.Body)
				}
				for _, f := range targets {
					marker := "<!-- souqguard:issue:" + f.Fingerprint + " -->"
					if containsSubstring(openBodies, marker) {
						continue
					}
					number, err := client.CreateIssue(ctx, owner, repoSlug, issueTitle(f), report.RenderIssueBody(f))
					if err != nil {
						fmt.Fprintf(stderr, "Souq Guard: could not open issue: %v\n", err)
						logger.Log(audit.Entry{Action: "issue_error", Mode: rep.Meta.Mode, RuleID: f.RuleID, Detail: err.Error()})
						continue
					}
					fmt.Fprintf(stdout, "Opened issue #%d for %s in %s\n", number, f.RuleID, f.File)
					logger.Log(audit.Entry{Action: "issue", Mode: rep.Meta.Mode, RuleID: f.RuleID, File: f.File, Line: f.Line, Fingerprint: f.Fingerprint, Detail: fmt.Sprintf("created issue #%d", number)})
				}
			}
		} else {
			fmt.Fprintln(stderr, "Souq Guard: skipping issue creation (need --pr, a repository slug and a token)")
			logger.Log(audit.Entry{Action: "issue_skipped", Mode: rep.Meta.Mode, Detail: "missing PR number, repository or token"})
		}
	}

	// SARIF upload to GitHub code scanning.
	if cfg.UploadSARIF {
		if *dryRun {
			fmt.Fprintln(stdout, "--- planned SARIF upload to GitHub code scanning ---")
			logger.Log(audit.Entry{Action: "sarif_planned", Mode: rep.Meta.Mode})
		} else if apiReady {
			sarifBytes, err := report.RenderSARIF(rep)
			if err != nil {
				fmt.Fprintf(stderr, "Souq Guard: render SARIF: %v\n", err)
			} else {
				commitSHA := os.Getenv("GITHUB_SHA")
				if commitSHA == "" {
					commitSHA = headSHA
				}
				ref := os.Getenv("GITHUB_REF")
				if ref == "" && *prNumber > 0 {
					ref = fmt.Sprintf("refs/pull/%d/head", *prNumber)
				}
				if resp, err := client.UploadSARIF(ctx, owner, repoSlug, commitSHA, ref, sarifBytes); err != nil {
					fmt.Fprintf(stderr, "Souq Guard: SARIF upload skipped or failed: %v\n", err)
					logger.Log(audit.Entry{Action: "sarif_error", Mode: rep.Meta.Mode, Detail: err.Error()})
				} else {
					logger.Log(audit.Entry{Action: "sarif_upload", Mode: rep.Meta.Mode, Detail: "accepted " + resp.ID})
				}
			}
		} else {
			fmt.Fprintln(stderr, "Souq Guard: skipping SARIF upload (need --pr, a repository slug and a token)")
			logger.Log(audit.Entry{Action: "sarif_skipped", Mode: rep.Meta.Mode, Detail: "missing PR number, repository or token"})
		}
	}

	// Optional bot commit with safe fixes.
	if *commitFixes {
		switch {
		case rep.Meta.Mode != model.ModeFix:
			fmt.Fprintln(stderr, "Souq Guard: --commit-fixes requires mode fix; skipping.")
			logger.Log(audit.Entry{Action: "fix_skipped", Mode: rep.Meta.Mode, Detail: "commit-fixes requires mode fix"})
		case len(fixChanges) == 0:
			if !bf.quiet {
				fmt.Fprintln(stdout, "Souq Guard: no safe fixes to commit.")
			}
		case *dryRun:
			fmt.Fprintf(stdout, "--- planned autofix commit (%d file(s), %d fix(es)) ---\n", len(fixChanges), appliedCount(fixChanges))
			for _, c := range fixChanges {
				for _, e := range c.Applied {
					fmt.Fprintf(stdout, "  %s:%d %s\n", c.Path, e.Line, e.RuleID)
				}
			}
			logger.Log(audit.Entry{Action: "fix_planned", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("files=%d fixes=%d", len(fixChanges), appliedCount(fixChanges))})
		case apiReady:
			branch := ""
			headRepo := ""
			if ev != nil {
				branch = strings.TrimSpace(ev.PullRequest.Head.Ref)
				headRepo = strings.TrimSpace(ev.PullRequest.Head.Repo.FullName)
			}
			switch {
			case branch == "":
				fmt.Fprintln(stderr, "Souq Guard: could not determine the pull request head branch; skipping autofix commit.")
				logger.Log(audit.Entry{Action: "fix_skipped", Mode: rep.Meta.Mode, Detail: "missing head branch"})
			case ev != nil && headRepo != "" && ev.Repository.FullName != "" && headRepo != ev.Repository.FullName:
				fmt.Fprintln(stderr, "Souq Guard: autofix commits are skipped for forked pull requests.")
				logger.Log(audit.Entry{Action: "fix_skipped", Mode: rep.Meta.Mode, Detail: "forked pull request"})
			default:
				commitChanges, err := fix.Changes(bf.repo, headSHA, rep.Findings)
				if err != nil {
					fmt.Fprintf(stderr, "Souq Guard: compute fixes for commit: %v\n", err)
					logger.Log(audit.Entry{Action: "fix_error", Mode: rep.Meta.Mode, Detail: "compute fixes failed"})
				} else if len(commitChanges) == 0 {
					fmt.Fprintln(stderr, "Souq Guard: pull request head content is unavailable locally; fetch full history (fetch-depth: 0) to commit fixes. Skipping.")
					logger.Log(audit.Entry{Action: "fix_skipped", Mode: rep.Meta.Mode, Detail: "head content unavailable"})
				} else if newSHA, err := pushFixCommit(ctx, client, owner, repoSlug, branch, headSHA, commitChanges, rep.Meta.RunID); err != nil {
					fmt.Fprintf(stderr, "Souq Guard: could not commit fixes: %v\n", err)
					logger.Log(audit.Entry{Action: "fix_error", Mode: rep.Meta.Mode, Detail: err.Error()})
				} else {
					fmt.Fprintf(stdout, "Souq Guard: pushed autofix commit %s to %s\n", newSHA, branch)
					for _, c := range commitChanges {
						for _, e := range c.Applied {
							logger.Log(audit.Entry{Action: "fix_commit", Mode: rep.Meta.Mode, RuleID: e.RuleID, File: c.Path, Line: e.Line, Fingerprint: e.Fingerprint, Detail: "committed in " + newSHA})
						}
					}
					logger.Log(audit.Entry{Action: "fix_batch", Mode: rep.Meta.Mode, Detail: fmt.Sprintf("commit=%s branch=%s files=%d fixes=%d", newSHA, branch, len(commitChanges), appliedCount(commitChanges))})
				}
			}
		default:
			fmt.Fprintln(stderr, "Souq Guard: skipping autofix commit (need --pr, a repository slug and a token)")
			logger.Log(audit.Entry{Action: "fix_skipped", Mode: rep.Meta.Mode, Detail: "missing PR number, repository or token"})
		}
	}

	if !bf.quiet {
		fmt.Fprintf(stdout, "Souq Guard %s — PR security gate\n", scan.ToolVersion)
		fmt.Fprintf(stdout, "Diff: %s...%s (%d changed files, %d scanned)\n", rep.Meta.Base, rep.Meta.Head, rep.Meta.ChangedFiles, rep.Meta.ScannedFiles)
		printSummary(stdout, rep)
		for _, k := range sortedKeys(paths) {
			fmt.Fprintf(stdout, "Wrote %s: %s\n", k, paths[k])
		}
		fmt.Fprintf(stdout, "Audit log: %s\n", logger.Path())
	}
	if report.GateFailed(rep) {
		return 1
	}
	return 0
}

type inlinePlan struct {
	Path     string
	Line     int
	Body     string
	Findings []model.Finding
}

func planInlineComments(rep *model.Report, existing map[string]bool) []inlinePlan {
	plans := []inlinePlan{}
	index := map[string]int{}
	for _, f := range rep.Findings {
		if existing[f.Fingerprint] {
			continue
		}
		if f.File == "" || f.Line <= 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d", f.File, f.Line)
		i, ok := index[key]
		if !ok {
			i = len(plans)
			index[key] = i
			plans = append(plans, inlinePlan{Path: f.File, Line: f.Line})
		}
		plans[i].Findings = append(plans[i].Findings, f)
	}
	for i := range plans {
		bodies := make([]string, 0, len(plans[i].Findings))
		for _, f := range plans[i].Findings {
			bodies = append(bodies, strings.TrimSpace(report.RenderInlineComment(f)))
		}
		plans[i].Body = strings.Join(bodies, "\n\n---\n\n") + "\n"
	}
	return plans
}

func secretTargets(rep *model.Report) []model.Finding {
	out := []model.Finding{}
	for _, f := range rep.Findings {
		if len(out) >= 10 {
			break
		}
		if f.Category == "Secrets" && f.Blocking {
			out = append(out, f)
		}
	}
	return out
}

func issueTitle(f model.Finding) string {
	return fmt.Sprintf("[Souq Guard] Exposed secret needs rotation: %s (%s)", f.Title, f.File)
}

var fpMarkerRe = regexp.MustCompile(`<!--\s*souqguard:fp:([0-9a-f]+)\s*-->`)

func markerFingerprints(body string) []string {
	matches := fpMarkerRe.FindAllStringSubmatch(body, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m[1])
	}
	return out
}

func containsSubstring(list []string, v string) bool {
	for _, s := range list {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func appliedCount(changes []fix.FileChange) int {
	n := 0
	for _, c := range changes {
		n += len(c.Applied)
	}
	return n
}

func writePatchFile(outDir string, changes []fix.FileChange, logger *audit.Logger, stderr io.Writer) string {
	if len(changes) == 0 {
		return ""
	}
	patch := fix.Patch(changes)
	if len(patch) == 0 {
		return ""
	}
	p := filepath.Join(outDir, "fixes.patch")
	if err := os.WriteFile(p, patch, 0o644); err != nil {
		fmt.Fprintf(stderr, "Souq Guard: write fixes.patch: %v\n", err)
		return ""
	}
	logger.Log(audit.Entry{Action: "patch", Detail: fmt.Sprintf("files=%d fixes=%d", len(changes), appliedCount(changes))})
	return p
}

func pushFixCommit(ctx context.Context, client *github.Client, owner, repo, branch, parentSHA string, changes []fix.FileChange, runID string) (string, error) {
	commit, err := client.GetCommit(ctx, owner, repo, parentSHA)
	if err != nil {
		return "", err
	}
	entries := make([]github.TreeEntry, 0, len(changes))
	rules := []string{}
	for _, c := range changes {
		blobSHA, err := client.CreateBlob(ctx, owner, repo, []byte(c.NewContent))
		if err != nil {
			return "", err
		}
		entries = append(entries, github.TreeEntry{Path: c.Path, Mode: "100644", Type: "blob", SHA: blobSHA})
		for _, e := range c.Applied {
			rules = append(rules, e.RuleID)
		}
	}
	rules = uniqueSorted(rules)
	treeSHA, err := client.CreateTree(ctx, owner, repo, commit.Tree.SHA, entries)
	if err != nil {
		return "", err
	}
	msg := "chore(security): apply Souq Guard safe fixes\n\nRules: " + strings.Join(rules, ", ")
	if strings.TrimSpace(runID) != "" {
		msg += "\nRun: " + runID
	}
	newSHA, err := client.CreateCommit(ctx, owner, repo, msg, treeSHA, []string{parentSHA})
	if err != nil {
		return "", err
	}
	if err := client.UpdateRef(ctx, owner, repo, branch, newSHA); err != nil {
		return "", err
	}
	return newSHA, nil
}

func uniqueSorted(in []string) []string {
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

func logScan(cfg config.Config, rep *model.Report, stderr io.Writer) *audit.Logger {
	logger, err := audit.Open(cfg.Output, rep.Meta.RunID)
	if err != nil {
		fmt.Fprintf(stderr, "Souq Guard: audit log unavailable: %v\n", err)
		return nil
	}
	if err := logger.Log(audit.Entry{
		Action: "scan",
		Mode:   rep.Meta.Mode,
		Detail: fmt.Sprintf("findings=%d blocking=%d changed_files=%d scanned_files=%d", rep.Summary.Total, rep.Summary.Blocking, rep.Meta.ChangedFiles, rep.Meta.ScannedFiles),
	}); err != nil {
		fmt.Fprintf(stderr, "Souq Guard: audit log write failed: %v\n", err)
	}
	return logger
}

func printSummary(w io.Writer, rep *model.Report) {
	fmt.Fprintf(w, "Findings: %d (critical %d, high %d, medium %d, low %d, info %d), blocking %d\n",
		rep.Summary.Total, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Info, rep.Summary.Blocking)
	fmt.Fprintf(w, "Result: %s\n", report.GateLabel(rep))
}

func appendStepSummary(rep *model.Report, stderr io.Writer) {
	path := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(stderr, "Souq Guard: could not write step summary: %v\n", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(report.RenderMarkdown(rep), '\n')); err != nil {
		fmt.Fprintf(stderr, "Souq Guard: could not write step summary: %v\n", err)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func envToken() string {
	if v := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("GH_TOKEN"))
}

func envDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
