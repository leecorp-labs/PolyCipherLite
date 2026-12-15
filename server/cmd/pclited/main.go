// Command pclited is the PolyCipherLite API server (ROADMAP stage 9).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no time zone files (PCLITE_REENCRYPT_WINDOW)

	"github.com/leecorp-labs/PolyCipherLite/internal/harden"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/admin"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/config"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/settings"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/setup"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/tlsconf"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

func main() { os.Exit(run()) }

func run() int {
	texts, err := locales.Load()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	msg := texts.For("", os.Getenv("PCLITE_LANG"))
	fail := func(key string, err error) int {
		_, _ = fmt.Fprintln(os.Stderr, msg.T(key, err))
		return 1
	}
	if err := harden.Process(); err != nil {
		return fail("log.harden", err)
	}
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return fail("log.config", err)
	}
	tempDirNextTo(cfg.DBPath)
	if len(os.Args) > 1 && os.Args[1] == "extract" {
		return extractCmd(cfg, msg, os.Args[2:])
	}
	return serveInstance(cfg, texts, msg, fail)
}

// serveInstance runs the server until a signal stops it.
func serveInstance(cfg config.Config, texts locales.Set, msg translator, fail func(string, error) int) int {
	auditW, err := openAudit(cfg.AuditFile)
	if err != nil {
		return fail("log.audit", err)
	}
	defer func() { _ = auditW.Close() }()
	log := audit.New(auditW)
	tlsCfg, err := serverTLS(cfg, msg, log)
	if err != nil {
		return fail("log.tls", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The instance opens first from the passphrase file, or waits sealed for
	// the typed passphrase; nothing that needs it is served before.
	sealed := &atomic.Bool{}
	sealed.Store(sealedAtStart(cfg))
	g := gate.New(opener(cfg, log, sealed), log, nil)
	defer g.Seal("shutdown", "")
	opts := api.Options{Texts: texts, Lang: cfg.Lang, Audit: log, Current: g.Current, Gate: g, LoginPlaintext: cfg.LoginPlaintext, WebConsole: cfg.WebConsole}
	if key, err := prepareSetup(cfg, g, sealed, &opts, msg); err != nil {
		return fail(key, err)
	}
	if _, err := g.Listen(ctx, cfg.UnsealSocket); err != nil {
		return fail("log.socket", err)
	}
	if err := openFromFile(ctx, g, sealed.Load()); err != nil {
		return fail("log.instance", err)
	}
	if g.Current() == nil {
		_, _ = fmt.Fprintln(os.Stderr, msg.T("log.sealed", cfg.UnsealSocket))
	}
	go sweep(g)

	// The counters always run in memory (the console's Monitoring tab); the
	// Prometheus listener only with PCLITE_METRICS_ADDR (D49).
	opts.Metrics, opts.DataDir = metrics.New(), filepath.Dir(cfg.DBPath)
	log.Observe(opts.Metrics.Audit)
	metricsServer{addr: cfg.MetricsAddr, pprof: cfg.Pprof, reg: opts.Metrics, gate: g, tls: tlsCfg, log: log}.start(ctx)
	srv := httpServer(cfg.Addr, api.New(opts), tlsCfg)
	_, _ = fmt.Fprintln(os.Stderr, listening(cfg, msg))
	log.Write(audit.Record{Event: "server.start", Detail: cfg.Addr})
	return serve(ctx, srv, log, msg.T("log.stopped"))
}

func httpServer(addr string, h http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func listening(cfg config.Config, msg translator) string {
	mtls := ""
	if cfg.ClientCAFile != "" {
		mtls = msg.T("log.mtls")
	}
	return msg.T("log.listening", cfg.Addr, mtls)
}

// sealedAtStart: PCLITE_SEAL=on, or a seal enabled before (marker file), or
// no passphrase file to open from.
func sealedAtStart(cfg config.Config) bool {
	if cfg.Seal || cfg.PassphraseFile == "" {
		return true
	}
	_, err := os.Stat(serverkeys.MarkerFile(cfg.KeyringFile))
	return err == nil
}

// openFromFile opens the instance from the passphrase file when not sealed.
// A keyring whose seal is enabled, or a passphrase that does not open it,
// leaves the server sealed and waiting instead of stopping it.
func openFromFile(ctx context.Context, g *gate.Gate, sealed bool) error {
	if sealed {
		return nil
	}
	err := g.Unseal(ctx, nil, "file", "")
	if errors.Is(err, instance.ErrSealedKeyring) || errors.Is(err, gate.ErrBadPassphrase) {
		return nil
	}
	return err
}

// instanceConfig is the instance part of the configuration; a nil
// passphrase opens from the passphrase file.
func instanceConfig(cfg config.Config, passphrase []byte) (instance.Config, error) {
	ic := instance.Config{
		KeyringFile: cfg.KeyringFile, Passphrase: passphrase,
		DBPath: cfg.DBPath, DBPurpose: cfg.DBPurpose, AnchorFile: cfg.AnchorFile,
		ContinuousAnchorFile: cfg.ContinuousAnchorFile,
		PolicyFile:           cfg.PolicyFile,
		Settings:             settings.Defaults(cfg),
		MainName:             cfg.DBName,
	}
	if passphrase == nil {
		ic.PassphraseFile = cfg.PassphraseFile
	}
	var err error
	ic.Databases, err = instance.LoadDatabases(cfg.DatabasesFile)
	return ic, err
}

// opener opens the instance and its logins: from the passphrase file when
// none is given (start without the seal), or from the passphrase typed at
// the gate. In sealed mode a typed opening makes the seal permanent.
func opener(cfg config.Config, log *audit.Log, sealed *atomic.Bool) gate.Opener {
	return func(ctx context.Context, passphrase []byte) (*state.Runtime, error) {
		ic, err := instanceConfig(cfg, passphrase)
		if err != nil {
			return nil, err
		}
		inst, err := instance.Open(ctx, ic, log)
		if err != nil {
			return nil, err
		}
		if sealed.Load() && passphrase != nil && !inst.Sealed() {
			if err := inst.PersistSeal(passphrase, cfg.KeyringFile); err != nil {
				_ = inst.Close()
				return nil, err
			}
		}
		cur, _ := inst.Settings()
		ttl, strikes, window := settings.Access(cur.Access)
		logins, err := auth.New(auth.Config{UsersDir: cfg.UsersDir, Pepper: inst.Pepper(), GrantsKey: inst.GrantsKey(), TTL: ttl, Audit: log, Keys: inst.Keyring(), Roles: inst.Roles,
			StrikeLimit: strikes, StrikeWindow: window})
		if err != nil {
			_ = inst.Close()
			return nil, err
		}
		users := &admin.Users{Dir: cfg.UsersDir, Ring: inst.Keyring(), GrantsKey: inst.GrantsKey(), Auth: logins, Roles: inst.Roles}
		rot := &rotation.Service{Tables: inst, Users: users, Audit: log, Settings: settings.Rotation(cur.Rotation)}
		plaintext := settings.Follow(inst, logins, rot)
		stop := startRotation(rot, inst.StoredPurposes(), log)
		return &state.Runtime{Auth: logins, DB: inst.DB(), ReadDB: inst.ReadDB(), Policy: inst.Policy(), Writes: inst.Writes(), Tuning: inst, CreateDatabase: inst.AddDatabase, DropDatabase: inst.RemoveDatabase, Roles: inst, LoginPlaintext: plaintext,
			DefaultName: inst.MainName(), More: inst.Databases(),
			AddTable: inst.AddTable, Users: users, RotateTable: rot.Table, Reencrypt: rot.Reencrypt, PendingValues: rot.Pending,
			Close: func() { stop(); logins.Close(); clear(users.GrantsKey); _ = inst.Close() },
			Enable: func(newPass []byte) error {
				if err := inst.PersistSeal(newPass, cfg.KeyringFile); err != nil {
					return err
				}
				sealed.Store(true)
				return nil
			}}, nil
	}
}

// startRotation delivers the stored keys (a crash may have come between a
// rotation and its delivery) and runs the schedule (D38) until the returned
// function is called.
func startRotation(rot *rotation.Service, stored []string, log *audit.Log) (stop func()) {
	if err := rot.Deliver(stored); err != nil {
		log.Write(audit.Record{Event: "keys.deliver", Error: err.Error()}) // tried again before any re-encryption
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rot.Run(ctx)
	}()
	return func() { cancel(); <-done }
}

// sweep ends expired sessions every minute, wiping their keys.
func sweep(g *gate.Gate) {
	for range time.Tick(time.Minute) {
		if rt := g.Current(); rt != nil {
			rt.Auth.Sweep()
		}
	}
}

// serve runs until ctx ends (SIGINT or SIGTERM), then shuts down gracefully.
func serve(ctx context.Context, srv *http.Server, log *audit.Log, stopped string) int {
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-errc:
		log.Write(audit.Record{Event: "server.stop", Error: err.Error()})
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := srv.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	rec := audit.Record{Event: "server.stop"}
	if err != nil {
		rec.Error = err.Error()
	}
	log.Write(rec)
	_, _ = fmt.Fprintln(os.Stderr, stopped)
	return 0
}

func openAudit(path string) (io.WriteCloser, error) {
	if path == "" {
		return nopCloser{os.Stderr}, nil
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- audit file from the operator's configuration
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// tempDirNextTo makes SQLite's temporary files (encrypted with throwaway
// keys; a rekey needs one as large as the database) go next to the database
// unless SQLITE_TMPDIR says otherwise: the image has no /tmp.
func tempDirNextTo(dbPath string) {
	if os.Getenv("SQLITE_TMPDIR") == "" {
		_ = os.Setenv("SQLITE_TMPDIR", filepath.Dir(dbPath))
	}
}

// translator translates the messages of the log.
type translator interface {
	T(key string, args ...any) string
}

// serverTLS makes a self-signed certificate when there is none, then loads
// the TLS configuration: pclited never starts without TLS.
func serverTLS(cfg config.Config, msg translator, log *audit.Log) (*tls.Config, error) {
	created, sum, err := tlsconf.EnsureSelfSigned(cfg.CertFile, cfg.KeyFile, tlsHosts(cfg), time.Now())
	if err != nil {
		return nil, err
	}
	if created {
		_, _ = fmt.Fprintln(os.Stderr, msg.T("log.self_signed", cfg.CertFile, tlsconf.SelfSignedDays, sum))
		log.Write(audit.Record{Event: "tls.self_signed", Severity: "security", Detail: cfg.CertFile + " sha256=" + sum})
	}
	return tlsconf.Build(cfg.CertFile, cfg.KeyFile, cfg.ClientCAFile)
}

// tlsHosts are the names of a self-signed certificate: localhost, the
// loopback addresses, the host name and PCLITE_TLS_HOSTS.
func tlsHosts(cfg config.Config) []string {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil {
		hosts = append(hosts, h)
	}
	return append(hosts, cfg.TLSHosts...)
}

// prepareSetup handles a new instance (no server keyring yet, D40): with
// PCLITE_WEB_SETUP it waits, sealed, for its setup from the web console;
// without it the start is refused. It returns the message key of an error.
func prepareSetup(cfg config.Config, g *gate.Gate, sealed *atomic.Bool, opts *api.Options, msg translator) (string, error) {
	if !newInstance(cfg) {
		return "", nil
	}
	if !cfg.WebSetup {
		return "log.not_set_up", errors.New(cfg.KeyringFile)
	}
	sb, err := webSetup(cfg, g)
	if err != nil {
		return "log.instance", err
	}
	opts.Setup = sb
	sealed.Store(true) // the new keyring is sealed for good
	_, _ = fmt.Fprintln(os.Stderr, msg.T("log.web_setup"))
	return "", nil
}

// newInstance reports whether there is no server keyring yet.
func newInstance(cfg config.Config) bool {
	_, err := os.Lstat(cfg.KeyringFile)
	return errors.Is(err, os.ErrNotExist)
}

// setupBackend creates a new instance from the web console, then opens it
// with the unseal passphrase just chosen (D40).
type setupBackend struct {
	inst *setup.Instance
	gate *gate.Gate
}

func webSetup(cfg config.Config, g *gate.Gate) (*setupBackend, error) {
	purposes := []string{cfg.DBPurpose}
	dbs, err := instance.LoadDatabases(cfg.DatabasesFile)
	if err != nil {
		return nil, err
	}
	for _, d := range dbs {
		purposes = append(purposes, d.Purpose)
	}
	return &setupBackend{inst: &setup.Instance{KeyringFile: cfg.KeyringFile, UsersDir: cfg.UsersDir, FilePurposes: purposes}, gate: g}, nil
}

func (b *setupBackend) Needed() bool { return b.inst.Needed() }

func (b *setupBackend) Create(ctx context.Context, unsealPass, admin, adminPass []byte, remote string) error {
	if err := b.inst.Create(unsealPass, admin, adminPass); err != nil {
		return err
	}
	if err := b.gate.Unseal(ctx, unsealPass, "setup", remote); err != nil {
		return errors.Join(api.ErrSetupOpen, err)
	}
	return nil
}
