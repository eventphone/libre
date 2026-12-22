#!/bin/sh
#
# Regenerate the server certificates for the certificate verification tests.
#
#   ca.der               Root CA (cert only, DER)
#   ca-expired.der       Root CA that has expired (cert only, DER)
#   ca-false.der         Self-signed, but not a CA (cert only, DER)
#   ca-nosign.der        Root CA whose key usage lacks keyCertSign (DER)
#   ca-noku.der          Root CA without key usage, serial 0 (DER)
#   ca-v1.der            Self-signed X.509 v1 certificate (DER)
#   server.pem           Leaf for retest.server.org and 127.0.0.1
#   server-expired.pem   The same, expired
#   server-notyet.pem    The same, not valid before 2100
#   server-client.pem    The same, for client authentication only
#   server-cafalse.pem   Leaf signed by the key of ca-false.der
#   server-nosign.pem    Leaf signed by the key of ca-nosign.der
#   server-noku.pem      Leaf signed by the key of ca-noku.der
#   interm-broken.pem    Leaf that is valid + something that is no
#                        certificate in place of the intermediate CA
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

# No extensions but those given with -addext
printf '[req]\ndistinguished_name = dn\n[dn]\n' > req.cnf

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

# selfsigned <name> <cn> <not after> [option for req]...
selfsigned() {
	name=$1 cn=$2 end=$3
	shift 3
	genkey "$name.key"
	"$OPENSSL" req -new -x509 -sha256 -key "$name.key" -config req.cnf \
		-subj "$SUBJ/CN=$cn" -not_before $PAST -not_after "$end" \
		"$@" -out "$name.pem"
}

# root <name> <cn> <not after>
root() {
	selfsigned "$1" "$2" "$3" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign"
}

root root     "Mr Retest Verify CA"       $END
root root-exp "Mr Retest Expired Root CA" $ENDED

selfsigned cafalse "Mr Retest No CA" $END \
	-addext "basicConstraints=critical,CA:FALSE" \
	-addext "keyUsage=critical,digitalSignature"
selfsigned nosign "Mr Retest No Sign CA" $END \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,digitalSignature,cRLSign"
selfsigned noku "Mr Retest No Key Usage CA" $END -set_serial 0 \
	-addext "basicConstraints=critical,CA:TRUE"
selfsigned v1 "Mr Retest V1 CA" $END -x509v1

CN=retest.server.org
sign server      $CN root server $PAST $END
sign expired     $CN root server $PAST $ENDED
sign notyet      $CN root server $FUTURE $END
sign client      $CN root client $PAST $END

sign s-cafalse   $CN cafalse server $PAST $END
sign s-nosign    $CN nosign  server $PAST $END
sign s-noku      $CN noku    server $PAST $END

sign int-expired "Mr Retest Expired CA" root interm $PAST $ENDED
sign int-notyet  "Mr Retest Future CA"  root interm $FUTURE $END
sign leaf-expired $CN int-expired server $PAST $END
sign leaf-notyet  $CN int-notyet  server $PAST $END

"$OPENSSL" x509 -in root.pem -outform DER -out "$OUT/ca.der"
"$OPENSSL" x509 -in root-exp.pem -outform DER -out "$OUT/ca-expired.der"
for i in cafalse:ca-false nosign:ca-nosign noku:ca-noku v1:ca-v1; do
	"$OPENSSL" x509 -in "${i%:*}.pem" -outform DER -out "$OUT/${i#*:}.der"
done
for i in cafalse nosign noku; do
	cat "s-$i.pem" "s-$i.key" > "$OUT/server-$i.pem"
done
cat server.pem  server.key  > "$OUT/server.pem"
cat expired.pem expired.key > "$OUT/server-expired.pem"
cat notyet.pem  notyet.key  > "$OUT/server-notyet.pem"
cat client.pem  client.key  > "$OUT/server-client.pem"
cat leaf-expired.pem leaf-expired.key int-expired.pem \
	> "$OUT/interm-expired.pem"
cat leaf-notyet.pem leaf-notyet.key int-notyet.pem \
	> "$OUT/interm-notyet.pem"

{
	cat server.pem server.key
	echo "-----BEGIN CERTIFICATE-----"
	printf '\060\003\002\001\001' | "$OPENSSL" base64
	echo "-----END CERTIFICATE-----"
} > "$OUT/interm-broken.pem"

echo "Certificates written to $OUT"
