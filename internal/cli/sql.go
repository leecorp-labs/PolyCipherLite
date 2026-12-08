package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// sqlCmd runs one read-only query on a pclited server: login (through the
// one-time exchange, so the passphrase is not readable inside a
// TLS-terminating proxy), POST /v1/sql, logout. The server enforces the grants and decrypts with the user's keys.
func sqlCmd(ctx context.Context, o *opts) error {
	if err := o.require("server", o.server, "user", o.user, "query", o.query); err != nil {
		return err
	}
	client, err := o.httpClient()
	if err != nil {
		return err
	}
	pass, err := o.passphrase(o.env.Msg.T("prompt.server_passphrase", o.user, o.server))
	if err != nil {
		return err
	}
	api := &apiClient{client: client, base: strings.TrimRight(o.server, "/"), lang: o.env.Msg.T("lang.tag")}
	body, err := api.sealedPassphrase(ctx, "/v1/login/start", unsealx.LoginInfo, o.user, pass)
	clear(pass)
	if err != nil {
		return err
	}
	body["user"] = o.user
	var login struct {
		Token string `json:"token"`
	}
	if err := api.call(ctx, "/v1/login", body, &login); err != nil {
		return err
	}
	api.token = login.Token
	defer func() { _ = api.call(context.WithoutCancel(ctx), "/v1/logout", nil, nil) }()
	var res struct {
		Columns   []string `json:"columns"`
		Rows      [][]any  `json:"rows"`
		Truncated bool     `json:"truncated"`
	}
	path := "/v1/sql"
	if o.database != "" {
		path = "/v1/db/" + url.PathEscape(o.database) + "/sql"
	}
	err = api.call(ctx, path, map[string]any{"query": o.query, "limit": o.limit}, &res)
	o.audit.op("sql", o.server, err)
	if err != nil {
		return err
	}
	o.printTable(res.Columns, res.Rows)
	if res.Truncated {
		o.warn("warn.truncated")
	}
	return nil
}

// httpClient trusts the CA file given with --ca (or the system roots) and
// speaks TLS 1.3 only.
func (o *opts) httpClient() (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if o.ca != "" {
		pem, err := os.ReadFile(o.ca) // #nosec G304 -- CA file chosen by the operator
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New(o.env.Msg.T("err.ca", o.ca))
		}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, nil
}

// apiClient posts JSON to pclited and turns its errors into ServerError.
type apiClient struct {
	client      *http.Client
	base, token string
	lang        string
}

// ServerError is an error answered by the server, already in the user's
// language.
type ServerError struct{ Code, Message string }

func (e *ServerError) Error() string { return e.Message }

func (a *apiClient) call(ctx context.Context, path string, in, out any) error {
	req, err := a.request(ctx, path, in)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return decodeResponse(resp, out)
}

// request builds a JSON POST with the language and the session token.
func (a *apiClient) request(ctx context.Context, path string, in any) (*http.Request, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Language", a.lang)
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	return req, nil
}

// decodeResponse reads out from a success, or the server's error message.
func decodeResponse(resp *http.Response, out any) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error ServerError `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
			return &e.Error
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// printTable writes the result aligned in columns.
func (o *opts) printTable(cols []string, rows [][]any) {
	tw := tabwriter.NewWriter(o.env.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, strings.Join(cols, "\t"))
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, v := range row {
			cells[i] = o.cellText(v)
		}
		_, _ = fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	_ = tw.Flush()
}

func (o *opts) cellText(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case map[string]any:
		if x["encrypted"] == true {
			return o.env.Msg.T("cell.encrypted")
		}
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprint(int64(x))
		}
	}
	return fmt.Sprint(v)
}
