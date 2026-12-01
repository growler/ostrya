#!/usr/bin/env bash
#
# Test fixtures for the X.509 chains of the spki engine.
#
# Usage: [OPENSSL=<path of openssl>] generate.sh
#
# The `OPENSSL` variable names the `openssl` command. The default is the
# `openssl` command on PATH. The script needs OpenSSL 3, and it stops if
# `$OPENSSL version` does not start with `OpenSSL 3`.
#
# The script writes a certificate authority of two levels into the directory
# of the script:
#
# - root.pem and root.key.pem: a self-signed root, ECDSA P-256.
# - intermediate.pem and intermediate.key.pem: an intermediate that the root
#   signs, ECDSA P-256, with pathLenConstraint 0.
# - leaf-<type>.pem and leaf-<type>.key.pem: a leaf that the intermediate
#   signs, for each key type of the spki engine: p256, p384, ed25519, and
#   rsa (2048 bits). Each leaf has the EKU codeSigning, the keyUsage
#   digitalSignature, and the SAN URI `https://example.org/leaf-<type>`.
# - leaf-<type>.pub.pem: the PEM PUBLIC KEY of the leaf key.
# - chain-<type>.pem: the chain of the leaf, the leaf first, then the
#   intermediate.
# - leaf-expired.pem, leaf-expired.key.pem, leaf-expired.pub.pem, and
#   chain-expired.pem: a P-256 leaf in the form of leaf-p256, with the SAN
#   URI `https://example.org/leaf-expired`, valid from 2000-01-01 to
#   2001-01-01.
# - root.crl.pem: a CRL that the root signs, cRLNumber 1, with no entry.
# - intermediate.crl.pem: a CRL that the intermediate signs, cRLNumber 1,
#   that revokes the serial 0x7f.
#
# Each other certificate is valid from 2000-01-01 to 2100-01-01. Each run makes new
# keys, so a run cannot give the same bytes again. The fixtures are
# committed, and the script runs only to replace them.

set -euo pipefail
shopt -s inherit_errexit nullglob dotglob
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="${OPENSSL:-openssl}"
OUT="$SCRIPT_DIR"
NOT_BEFORE=20000101000000Z
NOT_AFTER=21000101000000Z

die() {
    echo "error: $*" >&2
    exit 1
}

"$O" version | grep -q '^OpenSSL 3\.' || die "$O is not OpenSSL 3"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Writes the configuration of `openssl ca` for the CA `name` into the work
# directory.
ca_config() {
    local name=$1
    mkdir -p "$WORK/$name"
    : >"$WORK/$name/index.txt"
    echo 01 >"$WORK/$name/crlnumber"
    cat >"$WORK/$name.cnf" <<CNF
[ca]
default_ca = ca
[ca]
dir = $WORK/$name
database = \$dir/index.txt
new_certs_dir = \$dir
certificate = $OUT/$name.pem
private_key = $OUT/$name.key.pem
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_crl_days = 36500
policy = any
unique_subject = no
copy_extensions = none
[any]
commonName = supplied
[v3_intermediate]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[v3_leaf]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = \$ENV::LEAF_SAN
[crl]
authorityKeyIdentifier = keyid
CNF
}

# Signs the request `$WORK/<subject>.csr` with the CA `ca` and the extension
# section `ext`, with the serial `serial`, into `$OUT/<subject>.pem`. The
# optional fifth and sixth arguments replace the start date and the end date.
issue() {
    local ca=$1 subject=$2 ext=$3 serial=$4
    local start=${5:-$NOT_BEFORE} end=${6:-$NOT_AFTER}
    echo "$serial" >"$WORK/$ca/serial"
    "$O" ca -batch -notext -config "$WORK/$ca.cnf" -extensions "$ext" \
        -startdate "$start" -enddate "$end" \
        -in "$WORK/$subject.csr" -out "$OUT/$subject.pem"
}

# The root.
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -out "$OUT/root.key.pem"
"$O" req -new -key "$OUT/root.key.pem" -subj "/CN=ostrya test root" \
    -out "$WORK/root.csr"
cat >"$WORK/root-ext.cnf" <<CNF
[v3_root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF
"$O" x509 -req -in "$WORK/root.csr" -signkey "$OUT/root.key.pem" \
    -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" -set_serial 1 \
    -extfile "$WORK/root-ext.cnf" -extensions v3_root -out "$OUT/root.pem"
ca_config root

# The intermediate.
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -out "$OUT/intermediate.key.pem"
"$O" req -new -key "$OUT/intermediate.key.pem" \
    -subj "/CN=ostrya test intermediate" -out "$WORK/intermediate.csr"
LEAF_SAN=URI:https://example.org/unused issue root intermediate v3_intermediate 02
ca_config intermediate

# The leaves.
serial=16
for type in p256 p384 ed25519 rsa; do
    case "$type" in
        p256) genkey=(genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1
            -pkeyopt ec_param_enc:named_curve) ;;
        p384) genkey=(genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1
            -pkeyopt ec_param_enc:named_curve) ;;
        ed25519) genkey=(genpkey -algorithm ED25519) ;;
        rsa) genkey=(genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048) ;;
    esac
    "$O" "${genkey[@]}" -out "$OUT/leaf-$type.key.pem"
    "$O" pkey -in "$OUT/leaf-$type.key.pem" -pubout -out "$OUT/leaf-$type.pub.pem"
    "$O" req -new -key "$OUT/leaf-$type.key.pem" -subj "/CN=ostrya test leaf $type" \
        -out "$WORK/leaf-$type.csr"
    LEAF_SAN="URI:https://example.org/leaf-$type" issue intermediate "leaf-$type" v3_leaf \
        "$(printf '%02X' "$serial")"
    serial=$((serial + 1))
    cat "$OUT/leaf-$type.pem" "$OUT/intermediate.pem" >"$OUT/chain-$type.pem"
    "$O" verify -CAfile "$OUT/root.pem" -untrusted "$OUT/intermediate.pem" \
        -purpose any "$OUT/leaf-$type.pem" >/dev/null || die "leaf-$type does not verify"
done

# The expired leaf.
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -out "$OUT/leaf-expired.key.pem"
"$O" pkey -in "$OUT/leaf-expired.key.pem" -pubout -out "$OUT/leaf-expired.pub.pem"
"$O" req -new -key "$OUT/leaf-expired.key.pem" -subj "/CN=ostrya test leaf expired" \
    -out "$WORK/leaf-expired.csr"
LEAF_SAN=URI:https://example.org/leaf-expired issue intermediate leaf-expired v3_leaf \
    "$(printf '%02X' "$serial")" 20000101000000Z 20010101000000Z
cat "$OUT/leaf-expired.pem" "$OUT/intermediate.pem" >"$OUT/chain-expired.pem"
"$O" verify -attime 946771200 -CAfile "$OUT/root.pem" -untrusted "$OUT/intermediate.pem" \
    -purpose any "$OUT/leaf-expired.pem" >/dev/null || die "leaf-expired does not verify"

# The CRLs. The intermediate CRL revokes the serial 0x7f, which no fixture
# certificate has.
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/root.cnf" -gencrl \
    -crlexts crl -out "$OUT/root.crl.pem"
printf 'R\t%s\t%s\t7F\tunknown\t/CN=ostrya test revoked\n' \
    21000101000000Z 000102000000Z >"$WORK/intermediate/index.txt"
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/intermediate.cnf" -gencrl \
    -crlexts crl -out "$OUT/intermediate.crl.pem"
"$O" crl -in "$OUT/root.crl.pem" -CAfile "$OUT/root.pem" -noout 2>/dev/null ||
    die "root.crl.pem does not verify"
"$O" crl -in "$OUT/intermediate.crl.pem" -CAfile "$OUT/intermediate.pem" -noout \
    2>/dev/null || die "intermediate.crl.pem does not verify"

# The PKCS#8 form that the spki engine reads.
for key in "$OUT"/*.key.pem; do
    "$O" pkey -in "$key" -out "$WORK/key.pem"
    mv "$WORK/key.pem" "$key"
done
