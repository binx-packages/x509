#!/bin/sh
# OpenSSL reads and checks what this package makes: ./tools/interop.sh
# (needs binx and OpenSSL 3 or newer). tests/openssl_test.bx is the other way.
set -eu
cd "$(dirname "$0")/../examples"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

binx run montreal.bx "$out" > /dev/null
cd "$out"
strict="-x509_strict -check_ss_sig"
openssl verify $strict -CAfile ca.pem -purpose sslserver -verify_hostname www.shop.example server.pem
openssl verify $strict -CAfile ca.pem -purpose sslserver -verify_ip 10.0.0.7 server.pem
openssl verify $strict -CAfile ca.pem -purpose sslclient client.pem
openssl req -in request.pem -verify -noout
openssl pkey -in server.key -check -noout
openssl pkey -in client.key -noout
for k in server client; do
  openssl x509 -in $k.pem -noout -pubkey > a
  openssl pkey -in $k.key -pubout | cmp - a
done
if openssl verify -CAfile ca.pem -verify_hostname bank.example server.pem > /dev/null 2>&1; then
  echo "accepted a wrong name"
  exit 1
fi
for f in ca server client; do openssl x509 -in $f.pem -noout -text > $f.txt; done
grep -q "CA:TRUE" ca.txt
grep -q "DNS:shop.example, DNS:\*.shop.example, IP Address:10.0.0.7" server.txt
echo "OpenSSL agrees"
