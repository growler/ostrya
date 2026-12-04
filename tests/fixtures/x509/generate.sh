#!/usr/bin/env bash
#
# Test fixtures for the X.509 chains of the spki engine.
#
# Usage: [OPENSSL=<path of openssl>] generate.sh [mldsa | slhdsa]
#
# The `OPENSSL` variable names the `openssl` command. The default is the
# `openssl` command on PATH. The script needs OpenSSL 3.5 or later, for the
# ML-DSA and SLH-DSA files. Before it writes a file, it stops if
# `$OPENSSL version` does not start with `OpenSSL 3.5` or a later version of
# OpenSSL 3.
#
# With no argument, the script writes all the files below. With the argument
# `mldsa`, it writes the ML-DSA files alone. With the argument `slhdsa`, it
# writes the SLH-DSA files alone.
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
# - leaf-revoked.pem, leaf-revoked.key.pem, leaf-revoked.pub.pem, and
#   chain-revoked.pem: a P-256 leaf in the form of leaf-p256, with the serial
#   0x15 and the SAN URI `https://example.org/leaf-revoked`.
# - root.crl.pem: a CRL that the root signs, cRLNumber 1, with no entry.
# - intermediate.crl.pem: a CRL that the intermediate signs, cRLNumber 1,
#   that revokes the serial 0x7f.
# - intermediate-2.crl.pem: a CRL that the intermediate signs, cRLNumber 2,
#   that revokes the serial 0x15 of leaf-revoked.
# - intermediate-stale.crl.pem: a CRL that the intermediate signs,
#   cRLNumber 3, with no entry, issued at 2000-01-01, with the nextUpdate
#   2001-01-01.
# - crl-no-number.pem: a CRL that the intermediate signs, with no entry and
#   no cRLNumber. Its one extension is the authority key identifier.
#
# The ML-DSA files are a second certificate authority of two levels:
#
# - mldsa-root.pem and mldsa-root.key.pem: a self-signed root, ML-DSA-87.
# - mldsa-intermediate.pem and mldsa-intermediate.key.pem: an intermediate
#   that the root signs, ML-DSA-65, with pathLenConstraint 0.
# - leaf-mldsa44.pem, leaf-mldsa44.key.pem, and leaf-mldsa44.pub.pem: an
#   ML-DSA-44 leaf that the ML-DSA intermediate signs, with the serial 0x20,
#   in the form of the other leaves.
# - chain-mldsa44.pem: the chain of the leaf, the leaf first, then the ML-DSA
#   intermediate.
# - mldsa-intermediate.crl.pem: a CRL that the ML-DSA intermediate signs,
#   cRLNumber 1, that revokes the serial 0x20 of leaf-mldsa44.
#
# The SLH-DSA files are a third certificate authority of two levels:
#
# - slhdsa-root.pem and slhdsa-root.key.pem: a self-signed root,
#   SLH-DSA-SHAKE-256f.
# - slhdsa-intermediate.pem and slhdsa-intermediate.key.pem: an intermediate
#   that the root signs, SLH-DSA-SHA2-128s, with pathLenConstraint 0. The
#   SLH-DSA-SHAKE-256f signature of the root makes it larger than 16 KiB.
# - leaf-slh-dsa-sha2-128f.pem, leaf-slh-dsa-sha2-128f.key.pem, and
#   leaf-slh-dsa-sha2-128f.pub.pem: an SLH-DSA-SHA2-128f leaf that the
#   SLH-DSA intermediate signs, with the serial 0x30, in the form of the
#   other leaves.
# - chain-slh-dsa-sha2-128f.pem: the chain of the leaf, the leaf first, then
#   the SLH-DSA intermediate.
# - slhdsa-intermediate.crl.pem: a CRL that the SLH-DSA intermediate signs,
#   cRLNumber 1, that revokes the serial 0x30 of leaf-slh-dsa-sha2-128f.
#
# Each other certificate is valid from 2000-01-01 to 2100-01-01. Each run makes new
# keys, so a run cannot give the same bytes again. The fixtures are
# committed, and the script runs only to replace them. Each key file has the
# mode 0644.

set -euo pipefail
shopt -s inherit_errexit nullglob dotglob
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
O="${OPENSSL:-openssl}"
OUT="$SCRIPT_DIR"
PART="${1:-all}"
NOT_BEFORE=20000101000000Z
NOT_AFTER=21000101000000Z

die() {
    echo "error: $*" >&2
    exit 1
}

"$O" version | grep -qE '^OpenSSL 3\.([5-9]|[1-9][0-9])' ||
    die "$O is not OpenSSL 3.5 or later"
[[ $PART == all || $PART == mldsa || $PART == slhdsa ]] || die "unknown argument $PART"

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

# Writes a post-quantum certificate authority of two levels, its leaf, the
# chain of the leaf, and a CRL of the intermediate that revokes the leaf. The
# arguments are the file prefix of the CA, the name of the algorithm in the
# subjects, the OpenSSL algorithms of the root, the intermediate, and the
# leaf, the key type of the leaf, and the serial of the leaf in hex.
pq_ca() {
    local ca=$1 name=$2 root_alg=$3 int_alg=$4 leaf_alg=$5 type=$6 serial=$7
    local root=$ca-root int=$ca-intermediate leaf=leaf-$type
    "$O" genpkey -algorithm "$root_alg" -out "$OUT/$root.key.pem"
    "$O" req -new -key "$OUT/$root.key.pem" -subj "/CN=ostrya test $name root" \
        -out "$WORK/$root.csr"
    "$O" x509 -req -in "$WORK/$root.csr" -signkey "$OUT/$root.key.pem" \
        -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" -set_serial 1 \
        -extfile "$WORK/root-ext.cnf" -extensions v3_root -out "$OUT/$root.pem"
    ca_config "$root"

    "$O" genpkey -algorithm "$int_alg" -out "$OUT/$int.key.pem"
    "$O" req -new -key "$OUT/$int.key.pem" \
        -subj "/CN=ostrya test $name intermediate" -out "$WORK/$int.csr"
    LEAF_SAN=URI:https://example.org/unused issue "$root" "$int" v3_intermediate 02
    ca_config "$int"

    "$O" genpkey -algorithm "$leaf_alg" -out "$OUT/$leaf.key.pem"
    "$O" pkey -in "$OUT/$leaf.key.pem" -pubout -out "$OUT/$leaf.pub.pem"
    "$O" req -new -key "$OUT/$leaf.key.pem" -subj "/CN=ostrya test leaf $type" \
        -out "$WORK/$leaf.csr"
    LEAF_SAN=URI:https://example.org/$leaf issue "$int" "$leaf" v3_leaf "$serial"
    cat "$OUT/$leaf.pem" "$OUT/$int.pem" >"$OUT/chain-$type.pem"
    "$O" verify -CAfile "$OUT/$root.pem" -untrusted "$OUT/$int.pem" \
        -purpose any "$OUT/$leaf.pem" >/dev/null || die "$leaf does not verify"

    printf 'R\t%s\t%s\t%s\tunknown\t/CN=ostrya test leaf %s\n' \
        21000101000000Z 000102000000Z "$serial" "$type" >"$WORK/$int/index.txt"
    LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/$int.cnf" \
        -gencrl -crlexts crl -out "$OUT/$int.crl.pem"
    "$O" crl -in "$OUT/$int.crl.pem" -CAfile "$OUT/$int.pem" \
        -noout 2>/dev/null || die "$int.crl.pem does not verify"
    chmod 0644 "$OUT/$root.key.pem" "$OUT/$int.key.pem" "$OUT/$leaf.key.pem"
}

# Writes the ML-DSA certificate authority, its leaf, its chain, and its CRL.
mldsa() {
    pq_ca mldsa ML-DSA ML-DSA-87 ML-DSA-65 ML-DSA-44 mldsa44 20
}

# Writes the SLH-DSA certificate authority, its leaf, its chain, and its CRL.
slhdsa() {
    pq_ca slhdsa SLH-DSA SLH-DSA-SHAKE-256f SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f \
        slh-dsa-sha2-128f 30
}

cat >"$WORK/root-ext.cnf" <<CNF
[v3_root]
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF

if [[ $PART == mldsa || $PART == slhdsa ]]; then
    "$PART"
    exit
fi

# The root.
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -out "$OUT/root.key.pem"
"$O" req -new -key "$OUT/root.key.pem" -subj "/CN=ostrya test root" \
    -out "$WORK/root.csr"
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
serial=$((serial + 1))

# The leaf that intermediate-2.crl.pem revokes.
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -out "$OUT/leaf-revoked.key.pem"
"$O" pkey -in "$OUT/leaf-revoked.key.pem" -pubout -out "$OUT/leaf-revoked.pub.pem"
"$O" req -new -key "$OUT/leaf-revoked.key.pem" -subj "/CN=ostrya test leaf revoked" \
    -out "$WORK/leaf-revoked.csr"
LEAF_SAN=URI:https://example.org/leaf-revoked issue intermediate leaf-revoked v3_leaf \
    "$(printf '%02X' "$serial")"
cat "$OUT/leaf-revoked.pem" "$OUT/intermediate.pem" >"$OUT/chain-revoked.pem"
"$O" verify -CAfile "$OUT/root.pem" -untrusted "$OUT/intermediate.pem" \
    -purpose any "$OUT/leaf-revoked.pem" >/dev/null || die "leaf-revoked does not verify"

# The CRLs. The intermediate CRL revokes the serial 0x7f, which no fixture
# certificate has.
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/root.cnf" -gencrl \
    -crlexts crl -out "$OUT/root.crl.pem"
printf 'R\t%s\t%s\t7F\tunknown\t/CN=ostrya test revoked\n' \
    21000101000000Z 000102000000Z >"$WORK/intermediate/index.txt"
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/intermediate.cnf" -gencrl \
    -crlexts crl -out "$OUT/intermediate.crl.pem"
# The newer CRL of the intermediate revokes leaf-revoked.
printf 'R\t%s\t%s\t%02X\tunknown\t/CN=ostrya test leaf revoked\n' \
    21000101000000Z 000102000000Z "$serial" >"$WORK/intermediate/index.txt"
echo 02 >"$WORK/intermediate/crlnumber"
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/intermediate.cnf" -gencrl \
    -crlexts crl -out "$OUT/intermediate-2.crl.pem"
# The stale CRL of the intermediate.
: >"$WORK/intermediate/index.txt"
echo 03 >"$WORK/intermediate/crlnumber"
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/intermediate.cnf" -gencrl \
    -crlexts crl -crl_lastupdate 20000101000000Z -crl_nextupdate 20010101000000Z \
    -out "$OUT/intermediate-stale.crl.pem"
# A CRL with no cRLNumber: the configuration names no crlnumber file.
grep -v '^crlnumber' "$WORK/intermediate.cnf" >"$WORK/intermediate-no-number.cnf"
LEAF_SAN=URI:https://example.org/unused "$O" ca -config "$WORK/intermediate-no-number.cnf" \
    -gencrl -crlexts crl -out "$OUT/crl-no-number.pem"
"$O" crl -in "$OUT/root.crl.pem" -CAfile "$OUT/root.pem" -noout 2>/dev/null ||
    die "root.crl.pem does not verify"
for crl in intermediate.crl.pem intermediate-2.crl.pem intermediate-stale.crl.pem \
    crl-no-number.pem; do
    "$O" crl -in "$OUT/$crl" -CAfile "$OUT/intermediate.pem" -noout 2>/dev/null ||
        die "$crl does not verify"
done

# The PKCS#8 form that the spki engine reads.
for key in "$OUT"/*.key.pem; do
    "$O" pkey -in "$key" -out "$WORK/key.pem"
    mv "$WORK/key.pem" "$key"
    chmod 0644 "$key"
done

# OpenSSL writes each ML-DSA key and each SLH-DSA key in the PKCS#8 form.
mldsa
slhdsa
