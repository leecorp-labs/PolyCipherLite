#!/bin/sh
# Prepares an empty pclited volume for a trial: test certificates, the
# example policy, the server keyring and two users. It never overwrites an
# existing instance. For tests only: every passphrase is DEMO_PASSPHRASE.
set -eu
umask 077

if [ -z "${DEMO_PASSPHRASE:-}" ]; then
	echo "demo-setup: set DEMO_PASSPHRASE" >&2
	exit 1
fi
# The server keyring needs at least 24 characters (users 16), at most 512.
if [ "${#DEMO_PASSPHRASE}" -lt 24 ] || [ "${#DEMO_PASSPHRASE}" -gt 512 ]; then
	echo "demo-setup: DEMO_PASSPHRASE needs 24 to 512 characters" >&2
	exit 1
fi
if [ -e /data/server.keyring ] || [ -e /data/tls ]; then
	echo "demo-setup: /data already holds an instance; nothing changed" >&2
	exit 1
fi

# pcl N ARGS...: runs pclite answering N passphrase prompts.
pcl() {
	n=$1
	shift
	i=0
	while [ "$i" -lt "$n" ]; do
		printf '%s\n' "$DEMO_PASSPHRASE"
		i=$((i + 1))
	done | pclite "$@" --passphrase-fd 0 --audit /data/pclite-audit.log
}

mkdir -p /data/tls
cd /data/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 \
	-subj "/CN=pclited demo CA" -addext "keyUsage=critical,keyCertSign" \
	-keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,DNS:pclited,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
	-days 90 -extfile server.ext -out server.crt 2>/dev/null
rm -f server.csr server.ext ca.srl ca.key # nobody can issue more from this CA

cp /demo/policy.json /data/policy.json
pcl 2 keyring init --keyring /data/server.keyring
for purpose in file:app server:pepper column:users.email column:users.salary; do
	pcl 1 keyring rotate --keyring /data/server.keyring --purpose "$purpose"
done
pcl 2 passfile --out /data/server.pass
pcl 3 user add --keyring /data/server.keyring --users /data/users --name admin \
	--grant users:delete,decrypt:users,sql,queries,admin
pcl 3 user add --keyring /data/server.keyring --users /data/users --name reader \
	--grant users:read,decrypt:users:email,query:by_email
echo "demo-setup: ready (users: admin, reader)"
