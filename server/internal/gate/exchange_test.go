package gate_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
)

func exchange(t *testing.T, f *fixture, pass string) unsealx.Message {
	t.Helper()
	id, serverPub, err := f.g.StartExchange()
	if err != nil {
		t.Fatal(err)
	}
	m, err := unsealx.Seal(serverPub, id, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestExchangeUnseals(t *testing.T) {
	f := newFixture(t)
	if err := f.g.UnsealExchange(context.Background(), exchange(t, f, "right"), "10.0.0.9"); err != nil || f.g.Current() == nil {
		t.Fatalf("unseal: %v", err)
	}
	if _, _, err := f.g.StartExchange(); !errors.Is(err, gate.ErrAlreadyOpen) {
		t.Fatalf("start while open: %v", err)
	}
}

// TestExchangeIsOneTime: a session cannot be replayed, expires, and a wrong
// passphrase sent through it still counts as a failure.
func TestExchangeIsOneTime(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	m := exchange(t, f, "wrong")
	if err := f.g.UnsealExchange(ctx, m, ""); !errors.Is(err, gate.ErrBadPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := f.g.UnsealExchange(ctx, m, ""); !errors.Is(err, gate.ErrExchange) {
		t.Fatalf("replay: %v", err)
	}
	f.clock.add(time.Minute)
	m = exchange(t, f, "right")
	f.clock.add(61 * time.Second)
	if err := f.g.UnsealExchange(ctx, m, ""); !errors.Is(err, gate.ErrExchange) {
		t.Fatalf("expired session: %v", err)
	}
	m = exchange(t, f, "right")
	m.Ciphertext = []byte("garbage")
	if err := f.g.UnsealExchange(ctx, m, ""); !errors.Is(err, gate.ErrExchange) {
		t.Fatalf("altered message: %v", err)
	}
}

func TestExchangeBusy(t *testing.T) {
	f := newFixture(t)
	for range 16 {
		if _, _, err := f.g.StartExchange(); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := f.g.StartExchange(); !errors.Is(err, gate.ErrExchangeBusy) {
		t.Fatalf("17th pending exchange: %v", err)
	}
	f.clock.add(61 * time.Second)
	if _, _, err := f.g.StartExchange(); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}
