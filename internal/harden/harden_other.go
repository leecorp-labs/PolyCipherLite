//go:build !linux

package harden

// Process is a no-op outside Linux; the official image runs on Linux.
func Process() error { return nil }
