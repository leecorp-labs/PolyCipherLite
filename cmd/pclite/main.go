// Command pclite manages PolyCipherLite keyrings and encrypted SQLite
// databases: keyrings, anchors, backup, restore, export and import.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/cli"
	"github.com/leecorp-labs/PolyCipherLite/internal/harden"
	"github.com/leecorp-labs/PolyCipherLite/locales"
	"golang.org/x/term"
)

func main() {
	msg, err := locales.Load(locales.Pick(os.Getenv("PCLITE_LANG"), os.Getenv("LANG")))
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Keys and passphrases must not reach a core dump or another process.
	if err := harden.Process(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, msg.T("err.harden", err))
		os.Exit(1)
	}
	env := cli.Env{
		Out:       os.Stdout,
		Err:       os.Stderr,
		Msg:       msg,
		ReadPass:  passReader(),
		OpenAudit: openAudit,
	}
	os.Exit(cli.Run(context.Background(), os.Args[1:], env))
}

// passReader reads passphrases from the terminal without echo (fd < 0), or
// one line at a time from a file descriptor (0 = stdin).
func passReader() func(prompt string, fd int) ([]byte, error) {
	readers := map[int]*bufio.Reader{}
	return func(prompt string, fd int) ([]byte, error) {
		if fd < 0 {
			in := int(os.Stdin.Fd()) // #nosec G115 -- file descriptors fit in int
			if !term.IsTerminal(in) {
				return nil, cli.ErrNoTerminal
			}
			_, _ = fmt.Fprint(os.Stderr, prompt)
			defer func() { _, _ = fmt.Fprintln(os.Stderr) }()
			return term.ReadPassword(in)
		}
		r, ok := readers[fd]
		if !ok {
			r = bufio.NewReader(os.NewFile(uintptr(fd), "passphrase")) // #nosec G115 -- fd given by the operator
			readers[fd] = r
		}
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			return nil, err
		}
		return []byte(strings.TrimRight(line, "\r\n")), nil
	}
}

// openAudit appends audit records to path, or writes them to stderr.
func openAudit(path string) (io.WriteCloser, error) {
	if path == "" {
		return nopCloser{os.Stderr}, nil
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- audit file chosen by the operator
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
