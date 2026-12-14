// Package audit writes the pclited audit log: one JSON object per line.
// Failed or refused operations have severity "security". Records never carry
// keys, passphrases, tokens or data values.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Record is one audited event.
type Record struct {
	Time     string `json:"time"`
	Severity string `json:"severity"`
	Event    string `json:"event"`
	User     string `json:"user,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Log is safe for concurrent use.
type Log struct {
	mu sync.Mutex
	w  io.Writer
	// observe, when set, sees every record after it is stamped (metrics,
	// ARCHITECTURE D49); it must not block.
	observe func(Record)
}

// Observe sets a function that sees every record written from now on.
func (l *Log) Observe(fn func(Record)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.observe = fn
}

// New writes records to w.
func New(w io.Writer) *Log { return &Log{w: w} }

// Write stamps and writes r; severity is "security" when r has an error and
// no severity was set.
func (l *Log) Write(r Record) {
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if r.Severity == "" {
		r.Severity = "info"
		if r.Error != "" {
			r.Severity = "security"
		}
	}
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(line, '\n'))
	if l.observe != nil {
		l.observe(r)
	}
}
