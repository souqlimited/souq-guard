package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one auditable bot action or scan outcome.
type Entry struct {
	Time        string `json:"time"`
	RunID       string `json:"run_id"`
	Action      string `json:"action"`
	Mode        string `json:"mode,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// Logger appends JSON lines to an audit log. Callers must not pass secrets or
// personal data in Detail.
type Logger struct {
	path  string
	runID string
	mu    sync.Mutex
}

// Open prepares dir/audit.jsonl for appending.
func Open(dir, runID string) (*Logger, error) {
	if dir == "" {
		dir = "souqguard-report"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	return &Logger{path: filepath.Join(dir, "audit.jsonl"), runID: runID}, nil
}

// Path returns the audit log file path.
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Log appends an entry, filling in the timestamp and run ID.
func (l *Logger) Log(e Entry) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	if e.RunID == "" {
		e.RunID = l.runID
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return nil
}
