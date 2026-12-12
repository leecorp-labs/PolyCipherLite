#!/bin/sh
# Server resilience test (ARCHITECTURE D38): a real pclited, in automatic
# re-encryption, is killed (SIGKILL) five times in the middle of the work
# while clients write and read; after each restart every row is checked.
# Runs on the host with Docker Compose only, in its own Compose project and
# volume, removed at the end:
#
#   DEMO_PASSPHRASE='24 characters or more...' scripts/server-resilience.sh
#
# RESILIENCE_ROWS sets the size of the table (default 200000);
# RESILIENCE_KEEP=1 leaves the instance up after the run, to look at it.
set -eu

ROWS=${RESILIENCE_ROWS:-200000}
export COMPOSE_PROJECT_NAME=pclite-resilience
export PCLITE_POLICY_FILE=/data/policy.json
export PCLITE_HOST_PORT="${PCLITE_HOST_PORT:-18443}"
export PCLITE_REENCRYPT=auto PCLITE_REENCRYPT_INTERVAL=1m PCLITE_REENCRYPT_BUDGET=1h
: "${DEMO_PASSPHRASE:?set DEMO_PASSPHRASE (24 characters or more)}"
OUT=$(mktemp -d)

dc() { docker compose "$@"; }
client() { dc run --rm -T resilienceclient "$@"; }
cleanup() {
	rm -rf "$OUT"
	[ "${RESILIENCE_KEEP:-}" = 1 ] || dc down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT
restart() {
	dc kill -s KILL pclited >/dev/null
	dc up -d pclited >/dev/null 2>&1
}

dc down -v >/dev/null 2>&1 || true
dc build -q demo-setup pclited resilienceclient
dc run --rm demo-setup >/dev/null
dc up -d pclited >/dev/null 2>&1
client setup "$ROWS"

n=0
for at in 0.5 0.5 0.9 0.1 0.5; do
	n=$((n + 1))
	echo "== round $n: break at ${at}"
	client rotate
	restart # the automatic re-encryption starts with the server
	rm -f "$OUT/stop"
	mkfifo "$OUT/stop"
	client traffic <"$OUT/stop" >"$OUT/acked" &
	traffic=$!
	exec 3>"$OUT/stop" # traffic runs until this closes
	client wait "$at"
	dc kill -s KILL pclited >/dev/null
	echo "      server killed"
	dc up -d pclited >/dev/null 2>&1
	sleep 8 # clients write and read on the restarted server
	exec 3>&-
	wait "$traffic"
	client check "$ROWS" <"$OUT/acked"
done
echo "== the last re-encryption goes to the end"
client finish "$ROWS"
echo "server resilience: all passed"
