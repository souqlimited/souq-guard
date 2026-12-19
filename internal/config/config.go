package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/souqlimited/souq-guard/internal/model"
)

// Config is the .souqguard.yaml file schema.
type Config struct {
	Mode              string            `yaml:"mode"`
	BlockOn           string            `yaml:"block_on"`
	MinConfidence     string            `yaml:"min_confidence"`
	Comment           bool              `yaml:"comment"`
	Annotations       bool              `yaml:"annotations"`
	UploadSARIF       bool              `yaml:"upload_sarif"`
	CreateIssues      bool              `yaml:"create_issues"`
	Exclude           []string          `yaml:"exclude"`
	DisableRules      []string          `yaml:"disable_rules"`
	EnableRules       []string          `yaml:"enable_rules"`
	SeverityOverrides map[string]string `yaml:"severity_overrides"`
	Output            string            `yaml:"output"`
	Formats           []string          `yaml:"formats"`
}

// Template is written by "souqguard init".
const Template = `# Souq Guard configuration
# Modes: warn (report only), block (fail on high-confidence findings), fix (block plus safe inline suggestions)
mode: warn
block_on: high          # critical | high | medium | low
min_confidence: high    # only findings at or above this confidence block the gate
comment: true           # post inline review comments in PR mode
annotations: true       # emit GitHub Actions annotations
upload_sarif: true      # upload SARIF to GitHub code scanning in PR mode
create_issues: false    # open an issue when an exposed secret needs rotation
exclude: []
# disable_rules: []
# severity_overrides:
#   NG-PII-PHONE: low
output: souqguard-report
formats: ["json", "md", "sarif"]
`

// Defaults returns the safe first-rollout configuration.
func Defaults() Config {
	return Config{
		Mode:          model.ModeWarn,
		BlockOn:       string(model.SeverityHigh),
		MinConfidence: string(model.ConfidenceHigh),
		Comment:       true,
		Annotations:   true,
		UploadSARIF:   true,
		CreateIssues:  false,
		Exclude:       []string{},
		Output:        "souqguard-report",
		Formats:       []string{"json", "md", "sarif"},
	}
}

// Load reads a config file on top of the defaults. A missing file is not an
// error: the defaults are returned.
func Load(path string) (Config, error) {
	cfg := Defaults()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// Validate checks the values that drive the gate.
func (c Config) Validate() error {
	if !model.IsModeName(c.Mode) {
		return fmt.Errorf("invalid mode %q (use warn, block or fix)", c.Mode)
	}
	if !model.IsSeverityName(c.BlockOn) {
		return fmt.Errorf("invalid block_on severity %q", c.BlockOn)
	}
	if !model.IsConfidenceName(c.MinConfidence) {
		return fmt.Errorf("invalid min_confidence %q (use high, medium or low)", c.MinConfidence)
	}
	if strings.TrimSpace(c.Output) == "" {
		return fmt.Errorf("output directory must not be empty")
	}
	if len(c.Formats) == 0 {
		return fmt.Errorf("formats must not be empty")
	}
	return nil
}
