package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/config"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/extract"
)

// extractCmd is "pclited extract --out DIR --insecure-plaintext": every
// value in clear, for recovery and analysis (ARCHITECTURE D46). It asks for
// the administrator's name and passphrase and the server keyring
// passphrase, from the terminal without echo or one per line from
// --passphrase-fd; the server must be stopped.
func extractCmd(cfg config.Config, msg translator, args []string) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	out := fs.String("out", "", "output folder (new or empty)")
	insecure := fs.Bool("insecure-plaintext", false, "confirm that every value is written in clear")
	fd := fs.Int("passphrase-fd", -1, "read the three values from this file descriptor, one per line")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	say := func(key string, a ...any) { _, _ = fmt.Fprintln(os.Stderr, msg.T(key, a...)) }
	if *out == "" || !*insecure {
		say("extract.usage")
		return 2
	}
	if running(cfg.UnsealSocket) {
		say("extract.running")
		return 1
	}
	say("extract.warning")
	read := valueReader(*fd)
	admin, err1 := read(msg.T("extract.prompt_user"))
	adminPass, err2 := read(msg.T("extract.prompt_admin"))
	keyringPass, err3 := read(msg.T("extract.prompt_keyring"))
	defer clear(adminPass)
	defer clear(keyringPass)
	if err := errors.Join(err1, err2, err3); err != nil {
		say("extract.failed", err)
		return 1
	}
	ic, err := instanceConfig(cfg, nil)
	if err != nil {
		say("extract.failed", err)
		return 1
	}
	auditW, err := openAudit(cfg.AuditFile)
	if err != nil {
		say("extract.failed", err)
		return 1
	}
	defer func() { _ = auditW.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()
	rep, err := extract.Run(ctx, ic, cfg.UsersDir, extract.Request{Admin: string(admin), AdminPass: adminPass, KeyringPass: keyringPass, Out: *out}, audit.New(auditW))
	if err != nil {
		say("extract.failed", err)
		return 1
	}
	rows, unreadable := 0, 0
	for _, t := range rep.Tables {
		rows, unreadable = rows+t.Rows, unreadable+t.Unreadable
	}
	say("extract.done", len(rep.Tables), rows, unreadable, *out)
	return 0
}

// running reports whether a pclited answers on the unseal socket.
func running(socket string) bool {
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// valueReader reads from the terminal without echo, or one line at a time
// from fd.
func valueReader(fd int) func(prompt string) ([]byte, error) {
	if fd >= 0 {
		r := bufio.NewReader(os.NewFile(uintptr(fd), "values")) // #nosec G115 -- fd given by the operator
		return func(string) ([]byte, error) {
			line, err := r.ReadString('\n')
			if err != nil && line == "" {
				return nil, err
			}
			return []byte(strings.TrimRight(line, "\r\n")), nil
		}
	}
	return func(prompt string) ([]byte, error) {
		in := int(os.Stdin.Fd()) // #nosec G115 -- file descriptors fit in int
		if !term.IsTerminal(in) {
			return nil, errors.New("no terminal: use --passphrase-fd 0")
		}
		_, _ = fmt.Fprint(os.Stderr, prompt)
		defer func() { _, _ = fmt.Fprintln(os.Stderr) }()
		return term.ReadPassword(in)
	}
}
