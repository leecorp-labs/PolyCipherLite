package config_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/config"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func required() map[string]string {
	return map[string]string{
		"PCLITE_TLS_CERT": "c.pem", "PCLITE_TLS_KEY": "k.pem",
		"PCLITE_SERVER_KEYRING": "s.keyring", "PCLITE_SERVER_PASSPHRASE_FILE": "s.pass",
		"PCLITE_DB_PATH": "app.db",
	}
}

// TestFromEnv: every path has a default under /data, so pclited starts
// from its image with no setting at all; the passphrase file has none
// (without it the server starts sealed).
func TestFromEnv(t *testing.T) {
	c, err := config.FromEnv(env(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	got := []string{c.Addr, c.ClientCAFile, c.DBPurpose, c.AnchorFile, c.KeyringFile, c.DBPath, c.UsersDir, c.CertFile, c.PassphraseFile}
	want := []string{":8443", "", "file:app", "", "/data/server.keyring", "/data/app.db", "/data/users", "/data/tls/server.crt", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("defaults: %q; want %q", got, want)
	}
	if c, err := config.FromEnv(env(required())); err != nil || c.KeyringFile != "s.keyring" || c.DBPath != "app.db" {
		t.Fatalf("set: %+v %v", c, err)
	}
}

func TestSessionTTL(t *testing.T) {
	m := required()
	m["PCLITE_SESSION_TTL"] = "30m"
	if c, err := config.FromEnv(env(m)); err != nil || c.SessionTTL.Minutes() != 30 || c.UsersDir != "/data/users" {
		t.Fatalf("ttl: %+v %v", c, err)
	}
	for _, bad := range []string{"abc", "0s", "9h", "-1m"} {
		m["PCLITE_SESSION_TTL"] = bad
		if _, err := config.FromEnv(env(m)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestSealSetting(t *testing.T) {
	m := required()
	delete(m, "PCLITE_SERVER_PASSPHRASE_FILE")
	if c, err := config.FromEnv(env(m)); err != nil || c.PassphraseFile != "" {
		t.Fatalf("no passphrase file (start sealed): %+v %v", c, err)
	}
	m["PCLITE_SEAL"] = "on"
	c, err := config.FromEnv(env(m))
	if err != nil || !c.Seal || c.UnsealSocket != "/data/unseal.sock" {
		t.Fatalf("sealed mode: %+v %v", c, err)
	}
	m["PCLITE_SEAL"] = "maybe"
	if _, err := config.FromEnv(env(m)); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("invalid PCLITE_SEAL: %v", err)
	}
}

// TestLoginPlaintextSetting: on by default; off = exchange only.
func TestLoginPlaintextSetting(t *testing.T) {
	m := required()
	if c, err := config.FromEnv(env(m)); err != nil || !c.LoginPlaintext {
		t.Fatalf("default: %+v %v", c, err)
	}
	m["PCLITE_LOGIN_PLAINTEXT"] = "off"
	if c, err := config.FromEnv(env(m)); err != nil || c.LoginPlaintext {
		t.Fatalf("off: %+v %v", c, err)
	}
	m["PCLITE_LOGIN_PLAINTEXT"] = "yes"
	if _, err := config.FromEnv(env(m)); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("invalid: %v", err)
	}
}

// TestStrikeSettings: defaults 5 in 15m; 0 is allowed (audit only).
func TestStrikeSettings(t *testing.T) {
	m := required()
	if c, err := config.FromEnv(env(m)); err != nil || c.StrikeLimit != 5 || c.StrikeWindow != 15*time.Minute {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	m["PCLITE_STRIKE_LIMIT"], m["PCLITE_STRIKE_WINDOW"] = "0", "1h"
	if c, err := config.FromEnv(env(m)); err != nil || c.StrikeLimit != 0 || c.StrikeWindow != time.Hour {
		t.Fatalf("custom: %+v %v", c, err)
	}
	for k, v := range map[string]string{"PCLITE_STRIKE_LIMIT": "-1", "PCLITE_STRIKE_WINDOW": "0s"} {
		bad := required()
		bad[k] = v
		if _, err := config.FromEnv(env(bad)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
}

// TestWebConsoleSetting: on by default, off on request.
func TestWebConsoleSetting(t *testing.T) {
	m := required()
	if c, err := config.FromEnv(env(m)); err != nil || !c.WebConsole {
		t.Fatalf("default: %+v %v", c, err)
	}
	m["PCLITE_WEB_CONSOLE"] = "off"
	if c, err := config.FromEnv(env(m)); err != nil || c.WebConsole {
		t.Fatalf("off: %+v %v", c, err)
	}
}

func TestDatabasesSettings(t *testing.T) {
	m := required()
	m["PCLITE_DB_NAME"], m["PCLITE_DATABASES_FILE"] = "core", "/data/databases.json"
	c, err := config.FromEnv(env(m))
	if err != nil || c.DBName != "core" || c.DatabasesFile != "/data/databases.json" {
		t.Fatalf("%+v %v", c, err)
	}
}

// TestKeyRotationSetting: off by default; a duration between 1h and a year.
func TestKeyRotationSetting(t *testing.T) {
	base := map[string]string{"PCLITE_TLS_CERT": "c", "PCLITE_TLS_KEY": "k", "PCLITE_SERVER_KEYRING": "r", "PCLITE_DB_PATH": "d"}
	get := func(extra string) func(string) string {
		return func(k string) string {
			if k == "PCLITE_KEY_ROTATION" {
				return extra
			}
			return base[k]
		}
	}
	for v, want := range map[string]time.Duration{"": 0, "off": 0, "720h": 720 * time.Hour} {
		if c, err := config.FromEnv(get(v)); err != nil || c.KeyRotation != want {
			t.Errorf("%q: %v %v", v, c.KeyRotation, err)
		}
	}
	for _, v := range []string{"30m", "9000h", "monthly"} {
		if _, err := config.FromEnv(get(v)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
}

// TestReencryptSettings: manual by default; limits are checked.
func TestReencryptSettings(t *testing.T) {
	load := func(k, v string) (config.Config, error) {
		env := map[string]string{"PCLITE_TLS_CERT": "c", "PCLITE_TLS_KEY": "k", "PCLITE_SERVER_KEYRING": "r", "PCLITE_DB_PATH": "d", k: v}
		return config.FromEnv(func(n string) string { return env[n] })
	}
	c, err := load("PCLITE_REENCRYPT", "")
	if want := (config.Reencrypt{Interval: time.Hour, Budget: 5 * time.Minute, Batch: 500}); err != nil || c.Reencrypt != want {
		t.Fatalf("defaults: %+v %v", c.Reencrypt, err)
	}
	if c, err := load("PCLITE_REENCRYPT", "auto"); err != nil || !c.Reencrypt.Auto {
		t.Fatalf("auto: %+v %v", c.Reencrypt, err)
	}
	for k, v := range map[string]string{"PCLITE_REENCRYPT": "on", "PCLITE_REENCRYPT_INTERVAL": "1s", "PCLITE_REENCRYPT_BUDGET": "0s",
		"PCLITE_REENCRYPT_BATCH": "0", "PCLITE_REENCRYPT_WINDOW": "2-5"} {
		if _, err := load(k, v); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s=%s accepted: %v", k, v, err)
		}
	}
}

// TestTLSDefaults: certificate paths default under /data/tls, and extra
// names are read as a list.
func TestTLSDefaults(t *testing.T) {
	env := map[string]string{"PCLITE_SERVER_KEYRING": "r", "PCLITE_DB_PATH": "d", "PCLITE_TLS_HOSTS": " pclited.lan, 10.0.0.5 ,"}
	c, err := config.FromEnv(func(n string) string { return env[n] })
	if err != nil || c.CertFile != "/data/tls/server.crt" || c.KeyFile != "/data/tls/server.key" ||
		len(c.TLSHosts) != 2 || c.TLSHosts[1] != "10.0.0.5" {
		t.Fatalf("%+v %v", c, err)
	}
}

// TestWritesSettings: background checkpoints every 1s, soft 64MB, hard 1GB,
// queue on; sizes take MB or GB and 0 turns a limit off.
func TestWritesSettings(t *testing.T) {
	m := required()
	c, err := config.FromEnv(env(m))
	if want := (config.Writes{Checkpoint: time.Second, SoftLimitMB: 64, HardLimitMB: 1024, Queue: true}); err != nil || c.Writes != want {
		t.Fatalf("defaults: %+v %v", c.Writes, err)
	}
	m["PCLITE_WAL_CHECKPOINT"], m["PCLITE_WAL_SOFT_LIMIT"], m["PCLITE_WAL_HARD_LIMIT"], m["PCLITE_WRITE_QUEUE"] = "250ms", "0", "2gb", "off"
	c, err = config.FromEnv(env(m))
	if want := (config.Writes{Checkpoint: 250 * time.Millisecond, HardLimitMB: 2048}); err != nil || c.Writes != want {
		t.Fatalf("custom: %+v %v", c.Writes, err)
	}
	below := required()
	below["PCLITE_WAL_SOFT_LIMIT"], below["PCLITE_WAL_HARD_LIMIT"] = "64MB", "10MB"
	if _, err := config.FromEnv(env(below)); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("hard limit below the soft one accepted: %v", err)
	}
	for k, v := range map[string]string{"PCLITE_WAL_CHECKPOINT": "1ms", "PCLITE_WAL_SOFT_LIMIT": "-1MB",
		"PCLITE_WRITE_QUEUE": "yes"} {
		bad := required()
		bad[k] = v
		if _, err := config.FromEnv(env(bad)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s=%s accepted: %v", k, v, err)
		}
	}
}

// TestMetricsSettings (D49): off by default; pprof needs the metrics
// address, which must differ from the API's.
func TestMetricsSettings(t *testing.T) {
	m := required()
	if c, err := config.FromEnv(env(m)); err != nil || c.MetricsAddr != "" || c.Pprof {
		t.Fatalf("default: %+v %v", c, err)
	}
	m["PCLITE_METRICS_ADDR"], m["PCLITE_PPROF"] = ":9443", "on"
	if c, err := config.FromEnv(env(m)); err != nil || c.MetricsAddr != ":9443" || !c.Pprof {
		t.Fatalf("on: %+v %v", c, err)
	}
	for k, v := range map[string]string{"PCLITE_METRICS_ADDR": ":8443", "PCLITE_PPROF": "yes"} {
		bad := required()
		bad["PCLITE_METRICS_ADDR"] = ":9443"
		bad[k] = v
		if _, err := config.FromEnv(env(bad)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s=%s accepted: %v", k, v, err)
		}
	}
	only := required()
	only["PCLITE_PPROF"] = "on"
	if _, err := config.FromEnv(env(only)); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("pprof without metrics accepted: %v", err)
	}
}
