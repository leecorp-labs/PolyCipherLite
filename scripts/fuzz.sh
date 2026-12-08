#!/bin/sh
# Runs every fuzz target of the project for FUZZTIME each (default 30s).
# Used by the "fuzz" Compose service.
set -eu

fuzztime="${FUZZTIME:-30s}"

run() {
  echo "== $1 $2"
  go test -run '^$' -fuzz "^$2\$" -fuzztime "$fuzztime" "./$1"
}

run codec FuzzDecrypt
run keyring FuzzOpen
run keyring FuzzOpenWithPassphrase
run aeadvfs FuzzAnchorText
run aeadvfs FuzzOpenFile
