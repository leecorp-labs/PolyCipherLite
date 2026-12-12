#!/bin/sh
# End-to-end check of a pclited prepared by demo-setup.sh: login, insert,
# search, SQL console, named query, and what a limited user must not see.
# Exits with an error at the first answer that is not the expected one.
set -eu

BASE=${DEMO_URL:-https://pclited:8443}
CA=/data/tls/ca.crt
ID="check-$(date +%s)"
MAIL="$ID@example.com"
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

# call NAME WANTED_STATUS TOKEN METHOD PATH [BODY]: the body goes by stdin,
# so no passphrase shows up in the process list.
call() {
	status=$(printf '%s' "${6:-}" | curl -sS --cacert "$CA" -o "$OUT" -w '%{http_code}' -X "$4" \
		-H "Authorization: Bearer $3" --data-binary @- "$BASE$5")
	case " $2 " in
	*" $status "*) echo "ok    $1" ;;
	*)
		echo "FAIL  $1: status $status, wanted $2" >&2
		exit 1
		;;
	esac
}

# has NAME TEXT / hasnot NAME TEXT: look at the last answer.
has() { grep -qF -- "$2" "$OUT" || { echo "FAIL  $1" >&2; exit 1; }; echo "ok    $1"; }
hasnot() { if grep -qF -- "$2" "$OUT"; then echo "FAIL  $1" >&2; exit 1; fi; echo "ok    $1"; }

login() {
	call "login $1" 200 "" POST /v1/login "{\"user\":\"$1\",\"passphrase\":\"$DEMO_PASSPHRASE\"}"
	TOKEN=$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$OUT")
}

tries=0
until curl -sf --cacert "$CA" -o /dev/null "$BASE/readyz"; do
	tries=$((tries + 1))
	[ "$tries" -lt 30 ] || { echo "FAIL  server not ready" >&2; exit 1; }
	sleep 1
done
echo "ok    server ready over TLS"

login admin
ADMIN=$TOKEN
login reader
READER=$TOKEN
call "wrong passphrase refused" 401 "" POST /v1/login '{"user":"reader","passphrase":"not it"}'

call "admin inserts a row" 201 "$ADMIN" POST /v1/tables/users/rows \
	"{\"id\":\"$ID\",\"email\":\"$MAIL\",\"salary\":5000,\"nickname\":\"demo\"}"
call "admin searches the encrypted e-mail" 200 "$ADMIN" POST /v1/tables/users/find "{\"column\":\"email\",\"value\":\"$MAIL\"}"
has "the row comes back" "$ID"
call "admin uses the SQL console" 200 "$ADMIN" POST /v1/sql "{\"query\":\"SELECT id, salary FROM users WHERE id = '$ID'\"}"
has "the salary is decrypted for admin" "5000"
call "the console refuses writes" 400 "$ADMIN" POST /v1/sql '{"query":"DELETE FROM users"}'

call "admin creates a named query" "201 409" "$ADMIN" POST /v1/queries \
	'{"name":"by_email","description":"User by e-mail","sql":"SELECT id, email, salary FROM users WHERE email_idx = :email","index":{"email":"users.email"}}'
call "reader runs it with a value" 200 "$READER" POST /v1/queries/by_email/run "{\"params\":{\"email\":\"$MAIL\"}}"
has "reader sees the e-mail" "$MAIL"
hasnot "reader does not see the salary" "5000"
call "reader cannot read the salary column" 403 "$READER" GET "/v1/tables/users/rows/$ID?columns=salary"

call "admin lists the users" 200 "$ADMIN" GET /v1/users
has "the users list has reader" '"name":"reader"'
call "reader cannot administer" 403 "$READER" GET /v1/users
call "the API routes are listed" 200 "$READER" GET /v1/routes

NOTES="notes_$(date +%s)"
call "admin creates a table, no passphrase" 201 "$ADMIN" POST /v1/tables \
	"{\"name\":\"$NOTES\",\"row_key\":\"id\",\"columns\":[{\"name\":\"body\",\"encrypted\":true}]}"
call "admin writes it at once (keys delivered)" 201 "$ADMIN" POST "/v1/tables/$NOTES/rows" '{"id":"n1","body":"secret note"}'
call "admin rotates its keys" 200 "$ADMIN" POST "/v1/tables/$NOTES/rotate"
call "admin re-encrypts the values" 200 "$ADMIN" POST "/v1/tables/$NOTES/reencrypt"
has "the value was re-encrypted" '"values":1'
call "the row opens with the new key" 200 "$ADMIN" GET "/v1/tables/$NOTES/rows/n1"
has "the note is still readable" "secret note"
call "no route lists keys" 404 "$ADMIN" GET /v1/keys

call "admin deletes the row" 204 "$ADMIN" DELETE "/v1/tables/users/rows/$ID"
call "the web console page is served" 200 "" GET /console/
call "admin logs out" 204 "$ADMIN" POST /v1/logout
call "the old token is refused" 401 "$ADMIN" GET /v1/session
echo "demo-check: all passed"
