//go:build linux

package harden_test

import (
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/harden"
	"golang.org/x/sys/unix"
)

func TestProcessDisablesCoreAndDumping(t *testing.T) {
	if err := harden.Process(); err != nil {
		t.Fatal(err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("core limit = %+v, %v", lim, err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || dumpable != 0 {
		t.Fatalf("dumpable = %d, %v", dumpable, err)
	}
}
