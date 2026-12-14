package main

import "testing"

// TestUsers runs the SDK example of one keyring per person: what each one
// sees, a rotation with Merge, and access taken away by re-encryption.
func TestUsers(t *testing.T) {
	if err := run(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
