package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/souqlimited/souq-guard/internal/model"
)

func TestDefaultsAndLoad(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatalf("missing config should not error: %v", err)
	}
	if cfg.Mode != model.ModeWarn || !cfg.Comment || !cfg.Annotations || !cfg.UploadSARIF || cfg.CreateIssues {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}

	path := filepath.Join(t.TempDir(), ".souqguard.yaml")
	if err := os.WriteFile(path, []byte("mode: block\ncomment: false\nblock_on: critical\nmin_confidence: medium\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Mode != model.ModeBlock || cfg.Comment || cfg.BlockOn != "critical" || cfg.MinConfidence != "medium" {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}
	if !cfg.Annotations || !cfg.UploadSARIF || cfg.Output != "souqguard-report" {
		t.Fatalf("unspecified fields should keep defaults: %+v", cfg)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []Config{
		func() Config { c := Defaults(); c.Mode = "yolo"; return c }(),
		func() Config { c := Defaults(); c.BlockOn = "urgent"; return c }(),
		func() Config { c := Defaults(); c.MinConfidence = "certain"; return c }(),
		func() Config { c := Defaults(); c.Output = ""; return c }(),
		func() Config { c := Defaults(); c.Formats = nil; return c }(),
	}
	for i, c := range cases {
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}
