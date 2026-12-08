// Package harden reduces how much of the process memory (keys, passphrases,
// plaintext pages) can leave it: no core dump file, and on Linux no
// inspection by other processes of the same user (ptrace, /proc/<pid>/mem).
// Call Process first thing in main. It does not protect against root, swap
// or hibernation; see THREAT-MODEL.md.
package harden
