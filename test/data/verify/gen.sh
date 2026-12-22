#!/bin/sh
#
# Regenerate the server certificates for the certificate verification tests.
#
#   ca.der               Root CA (cert only, DER)
#   ca-expired.der       Root CA that has expired (cert only, DER)
#   server.pem           Leaf for retest.server.org and 127.0.0.1
#   server-expired.pem   The same, expired
#   server-notyet.pem    The same, not valid before 2100
#   server-client.pem    The same, for client authentication only
#   interm-expired.pem   Leaf that is valid + expired intermediate CA
#   interm-notyet.pem    Leaf that is valid + intermediate CA not valid
#                        before 2100
#
# Each PEM file has the private key of its leaf. The CA private keys are
# discarded. Set OPENSSL to use another binary (3.4 or later).
#
# Usage: ./gen.sh

set -eu

OPENSSL=${OPENSSL:-openssl}
SUBJ="/C=AU/ST=Some-State/O=Retest"
PAST=20200101000000Z
ENDED=20210101000000Z
FUTURE=21000101000000Z
END=21260101000000Z

OUT=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

cat > ext.cnf <<'EOT'
[interm]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:retest.server.org, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[client]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:retest.server.org, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOT

genkey() {
	"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$1"
}

serial() {
	echo "0x$("$OPENSSL" rand -hex 16)"
}

# sign <name> <cn> <ca> <extensions> <not before> <not after>
sign() {
	genkey "$1.key"
	"$OPENSSL" req -new -key "$1.key" -subj "$SUBJ/CN=$2" -out "$1.csr"
	"$OPENSSL" x509 -req -sha256 -in "$1.csr" \
		-CA "$3.pem" -CAkey "$3.key" -set_serial "$(serial)" \
		-not_before "$5" -not_after "$6" \
		-extfile ext.cnf -extensions "$4" -out "$1.pem"
}

# root <name> <cn> <not after>
root() {
	genkey "$1.key"
	"$OPENSSL" req -new -x509 -sha256 -key "$1.key" \
		-subj "$SUBJ/CN=$2" -not_before $PAST -not_after "$3" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-out "$1.pem"
}

root root     "Mr Retest Verify CA"       $END
root root-exp "Mr Retest Expired Root CA" $ENDED

CN=retest.server.org
sign server      $CN root server $PAST $END
sign expired     $CN root server $PAST $ENDED
sign notyet      $CN root server $FUTURE $END
sign client      $CN root client $PAST $END

sign int-expired "Mr Retest Expired CA" root interm $PAST $ENDED
sign int-notyet  "Mr Retest Future CA"  root interm $FUTURE $END
sign leaf-expired $CN int-expired server $PAST $END
sign leaf-notyet  $CN int-notyet  server $PAST $END

"$OPENSSL" x509 -in root.pem -outform DER -out "$OUT/ca.der"
"$OPENSSL" x509 -in root-exp.pem -outform DER -out "$OUT/ca-expired.der"
cat server.pem  server.key  > "$OUT/server.pem"
cat expired.pem expired.key > "$OUT/server-expired.pem"
cat notyet.pem  notyet.key  > "$OUT/server-notyet.pem"
cat client.pem  client.key  > "$OUT/server-client.pem"
cat leaf-expired.pem leaf-expired.key int-expired.pem \
	> "$OUT/interm-expired.pem"
cat leaf-notyet.pem leaf-notyet.key int-notyet.pem \
	> "$OUT/interm-notyet.pem"

echo "Certificates written to $OUT"
