// Package config reads the pclited configuration from environment values.
// Only paths and settings live there, never secrets: keys and passphrases
// come from files or, later, the unseal flow.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Config is the server configuration.
type Config struct {
	Addr         string // listen address, default ":8443"
	CertFile     string // TLS certificate (PEM), required
	KeyFile      string // TLS private key (PEM), required
	ClientCAFile string // CA of accepted client certificates; set = mTLS required
	AuditFile    string // JSON lines audit log; empty = stderr
	Lang         string // default language of messages

	KeyringFile    string // server keyring (sealed with a passphrase), required
	PassphraseFile string // its passphrase, mode 0600 (optional: none = start sealed)
	Seal           bool   // PCLITE_SEAL=on: start sealed, open through the gate
	UnsealSocket   string // local unseal socket, default "/data/unseal.sock"
	DBPath         string // database file, required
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
}

// Errors returned by FromEnv.
var (
	ErrMissing = errors.New("config: required setting missing")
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
	if err := checkRequired(c); err != nil {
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

// checkRequired fails on the first empty required setting. The passphrase
// file is optional: without it (or with the seal enabled) the server starts
// sealed and waits for the typed passphrase.
func checkRequired(c Config) error {
	required := map[string]string{
		"PCLITE_TLS_CERT": c.CertFile, "PCLITE_TLS_KEY": c.KeyFile,
		"PCLITE_SERVER_KEYRING": c.KeyringFile, "PCLITE_DB_PATH": c.DBPath,
	}
	for name, v := range required {
		if v == "" {
			return fmt.Errorf("%w: %s", ErrMissing, name)
		}
	}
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
