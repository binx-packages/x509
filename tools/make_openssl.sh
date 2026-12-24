#!/bin/sh
# Writes testdata/openssl: keys, certificates and requests made by OpenSSL 3
# or newer, for openssl_test.bx. Every key here is public: never use one.
set -eu
cd "$(dirname "$0")/.."
rm -rf testdata/openssl
mkdir -p testdata/openssl
cd testdata/openssl

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
openssl pkey -in rsa.pem -traditional -out rsa_old.pem
openssl rsa -in rsa.pem -RSAPublicKey_out -out rsa_old_public.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.pem
openssl pkey -in p256.pem -traditional -out p256_old.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem
openssl pkey -in p384.pem -traditional -out p384_old.pem
openssl genpkey -algorithm ed25519 -out ed25519.pem
openssl pkcs8 -topk8 -in p256.pem -passout pass:montreal -out encrypted.pem
openssl pkey -in rsa.pem -traditional -aes128 -passout pass:montreal -out encrypted_old.pem
for k in rsa p256 ed25519 p384; do openssl pkey -in $k.pem -pubout -out ${k}_public.pem; done

cat > ca.cnf <<'C'
[ca]
basicConstraints = critical, CA:true, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:shop.example, permitted;IP:192.0.2.0/255.255.255.0, permitted;IP:2001:db8::/ffff:ffff::, permitted;email:shop.example, permitted;URI:.shop.example, excluded;DNS:secret.www.shop.example
[server]
basicConstraints = CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
authorityKeyIdentifier = keyid
subjectAltName = @names
authorityInfoAccess = OCSP;URI:http://ocsp.shop.example, caIssuers;URI:http://ca.shop.example/ca.crt
crlDistributionPoints = URI:http://ca.shop.example/ca.crl
certificatePolicies = 2.23.140.1.2.1
[names]
DNS.1 = shop.example
DNS.2 = *.shop.example
IP.1 = 192.0.2.10
IP.2 = 2001:db8::1
email = help@shop.example
URI = https://api.shop.example/v1
dirName = place
otherName = 1.2.3.4;UTF8:code
[place]
L = Laval
C

for k in rsa p256 ed25519; do
  openssl req -new -x509 -key $k.pem -subj "/C=CA/O=Café Montréal/CN=Test CA $k" -utf8 \
    -config ca.cnf -extensions ca -days 36500 -out ca_$k.pem
  openssl req -new -key p256.pem -subj "/CN=shop.example" -addext "subjectAltName=DNS:shop.example,IP:192.0.2.10" \
    -addext "keyUsage=critical,digitalSignature" -out request.tmp
  openssl x509 -req -in request.tmp -CA ca_$k.pem -CAkey $k.pem -days 36000 -extfile ca.cnf -extensions server -out server_$k.pem
  openssl req -new -key $k.pem -subj "/CN=shop.example" -addext "subjectAltName=DNS:shop.example,IP:192.0.2.10" -out request_$k.pem
done
rm request.tmp ca.cnf
