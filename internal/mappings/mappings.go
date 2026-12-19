package mappings

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	rulepacks "github.com/souqlimited/souq-guard/rules"

	"github.com/souqlimited/souq-guard/internal/model"
)

type Control struct {
	ID         string   `yaml:"id"`
	Title      string   `yaml:"title"`
	Categories []string `yaml:"categories"`
}

type Framework struct {
	Name     string    `yaml:"name"`
	FullName string    `yaml:"full_name"`
	Controls []Control `yaml:"controls"`
}

type File struct {
	Version    string      `yaml:"version"`
	Name       string      `yaml:"name"`
	Frameworks []Framework `yaml:"frameworks"`
}

type Mapper struct {
	Version    string
	Frameworks []Framework
	byCategory map[string][]string
}

func Load() (*Mapper, error) {
	data, err := rulepacks.FS.ReadFile("controls.yaml")
	if err != nil {
		return nil, fmt.Errorf("read mappings: %w", err)
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse mappings: %w", err)
	}
	m := &Mapper{Version: f.Version, Frameworks: f.Frameworks, byCategory: map[string][]string{}}
	for _, fw := range f.Frameworks {
		for _, c := range fw.Controls {
			label := fmt.Sprintf("%s - %s: %s", fw.Name, c.ID, c.Title)
			for _, cat := range c.Categories {
				key := strings.ToLower(cat)
				if !contains(m.byCategory[key], label) {
					m.byCategory[key] = append(m.byCategory[key], label)
				}
			}
		}
	}
	for k := range m.byCategory {
		sort.Strings(m.byCategory[k])
	}
	return m, nil
}

// Apply adds category-level control mappings to a finding.
func (m *Mapper) Apply(f *model.Finding) {
	if m == nil {
		return
	}
	existing := map[string]bool{}
	for _, c := range f.ControlMappings {
		existing[c] = true
	}
	for _, c := range m.byCategory[strings.ToLower(f.Category)] {
		if !existing[c] {
			f.ControlMappings = append(f.ControlMappings, c)
			existing[c] = true
		}
	}
	sort.Strings(f.ControlMappings)
}

// RuleMappings renders rule-specific control mappings in a stable order.
func RuleMappings(m map[string][]string) []string {
	if len(m) == 0 {
		return nil
	}
	frameworks := make([]string, 0, len(m))
	for fw := range m {
		frameworks = append(frameworks, fw)
	}
	sort.Strings(frameworks)
	out := []string{}
	for _, fw := range frameworks {
		for _, v := range m[fw] {
			out = append(out, fw+" - "+v)
		}
	}
	return out
}

// FrameworkNames returns the names of the mapped frameworks.
func (m *Mapper) FrameworkNames() []string {
	names := make([]string, 0, len(m.Frameworks))
	for _, fw := range m.Frameworks {
		names = append(names, fw.Name)
	}
	return names
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
