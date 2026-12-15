// Package config reads the pclited configuration from environment values.
// Only paths and settings live there, never secrets: keys and passphrases
// come from files or, later, the unseal flow.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
)

// Config is the server configuration.
type Config struct {
	Addr         string // listen address, default ":8443"
	CertFile     string // TLS certificate (PEM), default "/data/tls/server.crt"
	KeyFile      string // TLS private key (PEM), default "/data/tls/server.key"
	ClientCAFile string // CA of accepted client certificates; set = mTLS required
	AuditFile    string // JSON lines audit log; empty = stderr
	Lang         string // default language of messages

	// TLSHosts (PCLITE_TLS_HOSTS, comma separated) are the names of the
	// self-signed certificate made when there is none, besides localhost,
	// 127.0.0.1, ::1 and the host name. pclited never starts without TLS.
	TLSHosts []string
	// WebSetup (PCLITE_WEB_SETUP, default off): a new instance (no server
	// keyring) is set up once from the web console, for an instance
	// published as a web management interface; off = only with pclite,
	// locally (ARCHITECTURE D40).
	WebSetup bool

	KeyringFile    string // server keyring (sealed with a passphrase), default "/data/server.keyring"
	PassphraseFile string // its passphrase, mode 0600 (optional: none = start sealed)
	Seal           bool   // PCLITE_SEAL=on: start sealed, open through the gate
	UnsealSocket   string // local unseal socket, default "/data/unseal.sock"
	DBPath         string // database file, default "/data/app.db"
	DBPurpose      string // file layer purpose, default "file:app"
	AnchorFile     string // optional anchor checked when the instance opens
	// ContinuousAnchorFile (PCLITE_DB_CONTINUOUS_ANCHOR): anchor of every
	// commit, checked on open (ARCHITECTURE D28); empty = off.
	ContinuousAnchorFile string
	// DBName (PCLITE_DB_NAME, default "main") names the database above in
	// /v1/db/{db}; DatabasesFile (PCLITE_DATABASES_FILE) lists the other
	// databases of the instance (ARCHITECTURE D30).
	DBName        string
	DatabasesFile string

	PolicyFile string        // JSON policy of the tables served (policy.Policy); empty = none
	UsersDir   string        // user keyrings, default "/data/users"
	SessionTTL time.Duration // idle session lifetime, default 15m, at most 8h
	// LoginPlaintext (PCLITE_LOGIN_PLAINTEXT, default on) also accepts the
	// passphrase itself at login; off = only the login exchange.
	LoginPlaintext bool
	// StrikeLimit (PCLITE_STRIKE_LIMIT, default 5, 0 = audit only) improper
	// accesses inside StrikeWindow (PCLITE_STRIKE_WINDOW, default 15m) block
	// a user (ARCHITECTURE D24).
	StrikeLimit  int
	StrikeWindow time.Duration
	// WebConsole (PCLITE_WEB_CONSOLE, default on) serves the web SQL
	// console under /console/ (ARCHITECTURE D27).
	WebConsole bool
	// KeyRotation is the age after which the keys of tables created at run
	// time are rotated by the schedule (D38); 0 = off.
	KeyRotation time.Duration
	// Reencrypt is how values under older keys are sealed again (D38).
	Reencrypt Reencrypt
	// MetricsAddr (PCLITE_METRICS_ADDR, default empty = off) serves
	// Prometheus metrics at /metrics on a listener of its own, with the
	// API's TLS (D49); Pprof (PCLITE_PPROF, default off) adds the Go
	// profiles under /debug/pprof/ there.
	MetricsAddr string
	Pprof       bool
	// Writes is the default tuning of the writes (D41); an administrator
	// can change it in the web console, and the saved value wins.
	Writes Writes
}

// Writes configures checkpoints and the queue of writers (D41).
type Writes struct {
	Checkpoint  time.Duration // PCLITE_WAL_CHECKPOINT, default 1s: between background checkpoints
	SoftLimitMB int64         // PCLITE_WAL_SOFT_LIMIT, default 64MB: WAL in use above it starts over, in the writers' turn (0 = off)
	HardLimitMB int64         // PCLITE_WAL_HARD_LIMIT, default 1GB: above it, pause writers and truncate (0 = off)
	Queue       bool          // PCLITE_WRITE_QUEUE, default on: writes of a database wait their turn
}

// Reencrypt configures re-encryption (PCLITE_REENCRYPT*).
type Reencrypt struct {
	Auto     bool          // PCLITE_REENCRYPT: manual (default) or auto
	Interval time.Duration // PCLITE_REENCRYPT_INTERVAL, default 1h: time between cycles (key ages are checked too)
	Budget   time.Duration // PCLITE_REENCRYPT_BUDGET, default 5m: longest run per cycle
	Batch    int           // PCLITE_REENCRYPT_BATCH, default 500: rows per transaction
	Window   string        // PCLITE_REENCRYPT_WINDOW, "HH:MM-HH:MM": time of day of the automatic runs; empty = any
}

// Errors returned by FromEnv.
var (
	ErrInvalid = errors.New("config: invalid setting")
)

// FromEnv builds a Config from getenv (os.Getenv in production).
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Addr:         getenv("PCLITE_SERVER_ADDR"),
		CertFile:     getenv("PCLITE_TLS_CERT"),
		KeyFile:      getenv("PCLITE_TLS_KEY"),
		ClientCAFile: getenv("PCLITE_TLS_CLIENT_CA"),
		AuditFile:    getenv("PCLITE_AUDIT_FILE"),
		Lang:         getenv("PCLITE_LANG"),

		KeyringFile:    getenv("PCLITE_SERVER_KEYRING"),
		PassphraseFile: getenv("PCLITE_SERVER_PASSPHRASE_FILE"),
		DBPath:         getenv("PCLITE_DB_PATH"),
		DBPurpose:      getenv("PCLITE_DB_PURPOSE"),
		AnchorFile:     getenv("PCLITE_DB_ANCHOR"),

		ContinuousAnchorFile: getenv("PCLITE_DB_CONTINUOUS_ANCHOR"),
		DBName:               getenv("PCLITE_DB_NAME"),
		DatabasesFile:        getenv("PCLITE_DATABASES_FILE"),
		UnsealSocket:         getenv("PCLITE_UNSEAL_SOCKET"),
		UsersDir:             getenv("PCLITE_USERS_DIR"),
		PolicyFile:           getenv("PCLITE_POLICY_FILE"),
		SessionTTL:           15 * time.Minute,
		StrikeLimit:          5,
		StrikeWindow:         15 * time.Minute,
	}
	defaults(&c)
	var err error
	if c.Seal, err = onOff("PCLITE_SEAL", getenv("PCLITE_SEAL"), false); err != nil {
		return Config{}, err
	}
	c.TLSHosts = splitList(getenv("PCLITE_TLS_HOSTS"))
	if c.WebSetup, err = onOff("PCLITE_WEB_SETUP", getenv("PCLITE_WEB_SETUP"), false); err != nil {
		return Config{}, err
	}
	if c.LoginPlaintext, err = onOff("PCLITE_LOGIN_PLAINTEXT", getenv("PCLITE_LOGIN_PLAINTEXT"), true); err != nil {
		return Config{}, err
	}
	if err := parseTTL(&c, getenv("PCLITE_SESSION_TTL")); err != nil {
		return Config{}, err
	}
	if c.WebConsole, err = onOff("PCLITE_WEB_CONSOLE", getenv("PCLITE_WEB_CONSOLE"), true); err != nil {
		return Config{}, err
	}
	if err := parseStrikes(&c, getenv("PCLITE_STRIKE_LIMIT"), getenv("PCLITE_STRIKE_WINDOW")); err != nil {
		return Config{}, err
	}
	if c.KeyRotation, err = parseRotation(getenv("PCLITE_KEY_ROTATION")); err != nil {
		return Config{}, err
	}
	if c.Reencrypt, err = parseReencrypt(getenv); err != nil {
		return Config{}, err
	}
	if err := parseRuntime(&c, getenv); err != nil {
		return Config{}, err
	}
	return c, nil
}

func defaults(c *Config) {
	if c.Addr == "" {
		c.Addr = ":8443"
	}
	if c.DBPurpose == "" {
		c.DBPurpose = "file:app"
	}
	if c.UsersDir == "" {
		c.UsersDir = "/data/users"
	}
	if c.KeyringFile == "" {
		c.KeyringFile = "/data/server.keyring"
	}
	if c.DBPath == "" {
		c.DBPath = "/data/app.db"
	}
	if c.CertFile == "" {
		c.CertFile = "/data/tls/server.crt"
	}
	if c.KeyFile == "" {
		c.KeyFile = "/data/tls/server.key"
	}
	if c.UnsealSocket == "" {
		c.UnsealSocket = "/data/unseal.sock"
	}
}

// onOff reads an on/off switch; empty means def.
func onOff(name, v string, def bool) (bool, error) {
	switch v {
	case "":
		return def, nil
	case "off":
		return false, nil
	case "on":
		return true, nil
	}
	return false, fmt.Errorf("%w: %s (on or off)", ErrInvalid, name)
}

func parseTTL(c *Config, v string) error {
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 || d > 8*time.Hour {
		return fmt.Errorf("%w: PCLITE_SESSION_TTL=%q (between 1s and 8h)", ErrInvalid, v)
	}
	c.SessionTTL = d
	return nil
}

func parseStrikes(c *Config, limit, window string) error {
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n < 0 || n > 1000 {
			return fmt.Errorf("%w: PCLITE_STRIKE_LIMIT=%q (0 to 1000)", ErrInvalid, limit)
		}
		c.StrikeLimit = n
	}
	if window != "" {
		d, err := time.ParseDuration(window)
		if err != nil || d < time.Second || d > 24*time.Hour {
			return fmt.Errorf("%w: PCLITE_STRIKE_WINDOW=%q (between 1s and 24h)", ErrInvalid, window)
		}
		c.StrikeWindow = d
	}
	return nil
}

// parseRotation reads PCLITE_KEY_ROTATION: empty or "off" = 0, otherwise a
// Go duration between 1h and 8760h (a year).
func parseRotation(v string) (time.Duration, error) {
	if v == "" || v == "off" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Hour || d > 8760*time.Hour {
		return 0, fmt.Errorf("%w: PCLITE_KEY_ROTATION=%q (off, or between 1h and 8760h)", ErrInvalid, v)
	}
	return d, nil
}

func parseReencrypt(getenv func(string) string) (r Reencrypt, err error) {
	r = Reencrypt{Interval: time.Hour, Budget: 5 * time.Minute, Window: getenv("PCLITE_REENCRYPT_WINDOW")}
	if r.Auto, err = parseMode(getenv("PCLITE_REENCRYPT")); err != nil {
		return r, err
	}
	if err := duration(getenv, "PCLITE_REENCRYPT_INTERVAL", &r.Interval, time.Minute, 24*time.Hour); err != nil {
		return r, err
	}
	if err := duration(getenv, "PCLITE_REENCRYPT_BUDGET", &r.Budget, time.Second, 24*time.Hour); err != nil {
		return r, err
	}
	if r.Batch, err = parseBatch(getenv("PCLITE_REENCRYPT_BATCH")); err != nil {
		return r, err
	}
	if _, err := rotation.ParseWindow(r.Window); err != nil {
		return r, fmt.Errorf("%w: PCLITE_REENCRYPT_WINDOW=%q (HH:MM-HH:MM)", ErrInvalid, r.Window)
	}
	return r, nil
}

func parseMode(v string) (auto bool, err error) {
	switch v {
	case "", "manual":
		return false, nil
	case "auto":
		return true, nil
	}
	return false, fmt.Errorf("%w: PCLITE_REENCRYPT=%q (manual or auto)", ErrInvalid, v)
}

func parseBatch(v string) (int, error) {
	if v == "" {
		return 500, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 10000 {
		return 0, fmt.Errorf("%w: PCLITE_REENCRYPT_BATCH=%q (1 to 10000)", ErrInvalid, v)
	}
	return n, nil
}

// duration reads a Go duration between low and high; empty keeps *d.
func duration(getenv func(string) string, name string, d *time.Duration, low, high time.Duration) error {
	v := getenv(name)
	if v == "" {
		return nil
	}
	got, err := time.ParseDuration(v)
	if err != nil || got < low || got > high {
		return fmt.Errorf("%w: %s=%q (between %s and %s)", ErrInvalid, name, v, low, high)
	}
	*d = got
	return nil
}

// splitList splits a comma-separated list, dropping blanks.
func splitList(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseWrites(getenv func(string) string) (w Writes, err error) {
	w = Writes{Checkpoint: time.Second, SoftLimitMB: 64, HardLimitMB: 1024}
	if err := duration(getenv, "PCLITE_WAL_CHECKPOINT", &w.Checkpoint, 10*time.Millisecond, time.Minute); err != nil {
		return w, err
	}
	if w.SoftLimitMB, err = sizeMB(getenv, "PCLITE_WAL_SOFT_LIMIT", w.SoftLimitMB); err != nil {
		return w, err
	}
	if w.HardLimitMB, err = sizeMB(getenv, "PCLITE_WAL_HARD_LIMIT", w.HardLimitMB); err != nil {
		return w, err
	}
	if w.SoftLimitMB > 0 && w.HardLimitMB > 0 && w.HardLimitMB < w.SoftLimitMB {
		return w, fmt.Errorf("%w: PCLITE_WAL_HARD_LIMIT below PCLITE_WAL_SOFT_LIMIT", ErrInvalid)
	}
	w.Queue, err = onOff("PCLITE_WRITE_QUEUE", getenv("PCLITE_WRITE_QUEUE"), true)
	return w, err
}

// sizeMB reads a size in megabytes: "0", "64MB" or "1GB"; empty keeps def.
func sizeMB(getenv func(string) string, name string, def int64) (int64, error) {
	v := strings.ToUpper(strings.TrimSpace(getenv(name)))
	if v == "" {
		return def, nil
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(v, "GB"):
		mult, v = 1024, strings.TrimSuffix(v, "GB")
	case strings.HasSuffix(v, "MB"):
		v = strings.TrimSuffix(v, "MB")
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n*mult > 1<<20 {
		return 0, fmt.Errorf("%w: %s=%q (0, or a size such as 64MB or 1GB, up to 1024GB)", ErrInvalid, name, getenv(name))
	}
	return n * mult, nil
}

// parseRuntime reads the writes (D41) and the metrics (D49).
func parseRuntime(c *Config, getenv func(string) string) (err error) {
	if c.Writes, err = parseWrites(getenv); err != nil {
		return err
	}
	return parseMetrics(c, getenv)
}

func parseMetrics(c *Config, getenv func(string) string) (err error) {
	c.MetricsAddr = strings.TrimSpace(getenv("PCLITE_METRICS_ADDR"))
	if c.Pprof, err = onOff("PCLITE_PPROF", getenv("PCLITE_PPROF"), false); err != nil {
		return err
	}
	switch {
	case c.Pprof && c.MetricsAddr == "":
		return fmt.Errorf("%w: PCLITE_PPROF=on needs PCLITE_METRICS_ADDR", ErrInvalid)
	case c.MetricsAddr != "" && c.MetricsAddr == c.Addr:
		return fmt.Errorf("%w: PCLITE_METRICS_ADDR must differ from PCLITE_SERVER_ADDR", ErrInvalid)
	}
	return nil
}
