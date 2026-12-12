package main

import "testing"

// TestMinimal runs the README example as written.
func TestMinimal(t *testing.T) {
	if err := run(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
