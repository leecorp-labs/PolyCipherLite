package main

import "testing"

// TestWriters runs the SDK example of many writers: queue, background
// checkpoints and links, every visit found again.
func TestWriters(t *testing.T) {
	if err := run(t.TempDir(), 8, 200); err != nil {
		t.Fatal(err)
	}
}
