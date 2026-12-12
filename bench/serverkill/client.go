package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type client struct {
	base, pass string
	http       *http.Client
	mu         sync.Mutex
	tokens     map[string]string
	lost       atomic.Int64 // requests lost on the way and repeated
}

func newClient() (*client, error) {
	ca, err := os.ReadFile(envOr("CA", "/data/tls/ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no certificate in CA")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, MaxIdleConnsPerHost: 32}
	return &client{base: envOr("SERVER", "https://pclited:8443"), pass: os.Getenv("DEMO_PASSPHRASE"),
		http: &http.Client{Transport: tr, Timeout: 20 * time.Second}, tokens: map[string]string{}}, nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// call sends one request as user (logging in when needed) and decodes the
// answer into out; any status other than 2xx is an error.
func (c *client) call(user, method, path string, in, out any) error {
	token, err := c.token(user)
	if err != nil {
		return err
	}
	return c.do(method, path, token, in, out)
}

// errTransport means the request or its answer was lost on the way (a
// timeout, a reset, a TLS record that failed its MAC): the server may or
// may not have done it.
var errTransport = errors.New("lost on the way")

// sure repeats a request lost on the way, up to 5 times; done, if set,
// reports whether a lost attempt had taken effect anyway (an insert).
func (c *client) sure(user, method, path string, in, out any, done func() bool) error {
	var err error
	for try := 0; try < 5; try++ {
		if err = c.call(user, method, path, in, out); !errors.Is(err, errTransport) {
			return err
		}
		c.lost.Add(1)
		time.Sleep(time.Second)
		if done != nil && done() {
			return nil
		}
	}
	return err
}

func (c *client) do(method, path, token string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(method, c.base+path, &body) // #nosec G704 -- the test server named by SERVER
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.http.Do(req) // #nosec G704 -- the test server named by SERVER
	if err != nil {
		return errors.Join(errTransport, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode/100 != 2 {
		return statusError(res, method+" "+path, token != "")
	}
	if out != nil && res.StatusCode != http.StatusNoContent {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}

// statusError describes an answer other than 2xx; a 401 to a request with
// a token means the session ended.
func statusError(res *http.Response, what string, withToken bool) error {
	var e struct{ Error struct{ Code string } }
	_ = json.NewDecoder(res.Body).Decode(&e)
	err := fmt.Errorf("%s: %d %s", what, res.StatusCode, e.Error.Code)
	if res.StatusCode == http.StatusUnauthorized && withToken {
		err = errors.Join(errSession, err)
	}
	return err
}

func (c *client) token(user string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.tokens[user]; t != "" {
		return t, nil
	}
	var out struct{ Token string }
	if err := c.do("POST", "/v1/login", "", map[string]string{"user": user, "passphrase": c.pass}, &out); err != nil {
		return "", err
	}
	c.tokens[user] = out.Token
	return out.Token, nil
}

// errSession means the server no longer knows the session (it restarted).
var errSession = errors.New("session ended")

// retry waits after a failure; a session the server lost is logged in again.
func (c *client) retry(err error) {
	if errors.Is(err, errSession) {
		c.mu.Lock()
		clear(c.tokens)
		c.mu.Unlock()
	}
	time.Sleep(100 * time.Millisecond)
}

func (c *client) readyOnce() bool { return c.do("GET", "/readyz", "", nil, nil) == nil }

func (c *client) ready() error {
	for deadline := time.Now().Add(time.Minute); !c.readyOnce(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			return errors.New("server not ready")
		}
	}
	return nil
}
