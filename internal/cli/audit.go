package cli

import (
	"encoding/json"
	"io"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// auditLog writes one JSON object per line. Failed and insecure operations
// have severity "security"; the others "info". Records never carry keys,
// passphrases or data.
type auditLog struct {
	w       io.WriteCloser
	command string
}

type record struct {
	Time     string `json:"time"`
	Severity string `json:"severity"`
	Command  string `json:"command"`
	Event    string `json:"event"`
	Purpose  string `json:"purpose,omitempty"`
	KeyID    uint32 `json:"key_id,omitempty"`
	Path     string `json:"path,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (a *auditLog) write(r record) {
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	r.Command = a.command
	r.Severity = "info"
	if r.Error != "" || r.Insecure {
		r.Severity = "security"
	}
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	_, _ = a.w.Write(append(line, '\n'))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// keyring is a keyring.WithObserver callback.
func (a *auditLog) keyring(e keyring.Event) {
	a.write(record{Event: "keyring." + string(e.Kind), Purpose: e.Purpose, KeyID: e.KeyID, Error: errText(e.Err)})
}

// file is an aeadvfs audit callback.
func (a *auditLog) file(e aeadvfs.Event) {
	a.write(record{Event: string(e.Kind), Path: e.Path, Insecure: e.Insecure, Error: errText(e.Err)})
}

// op records an operation the library does not audit itself.
func (a *auditLog) op(event, path string, err error) {
	a.write(record{Event: event, Path: path, Error: errText(err)})
}
