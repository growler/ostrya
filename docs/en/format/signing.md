# Signing details {#format-signing}

The signing engines share one framing for commits and summaries. The signed
payload of a commit is the canonical serialized commit GVariant bytes. These are
the bytes of the normal-form commit object, which hash to the commit checksum.
The signed payload of a summary is the raw byte content of the `summary` file,
read as opaque bytes. GPG and the sign-api engines are independent, and both can
sign one commit.

A signature is one `ay` element. The writer appends it to the `aay` of its
engine in the `a{sv}` dict. So the value of each signature key is an append-only
array of signature blobs:

- `ostree.gpgsigs` -- OpenPGP detached-signature blobs over the commit bytes.
- `ostree.sign.ed25519` -- raw 64-byte ed25519 signatures.
- `ostree.sign.spki` -- SPKI signatures: ECDSA over P-256 or P-384, Ed25519, RSA
  PKCS#1 v1.5, ML-DSA-44, ML-DSA-65, or ML-DSA-87, or one of the 12 parameter
  sets of SLH-DSA. The tool carries this engine only in a build with OpenSSL.
- `ostree.sign.dummy` -- the test engine.

An spki signature of Ostrya can carry X.509 certificate chains and CRLs in the
keys `ostrya.x509.chains` and `ostrya.x509.crls` of the same dict. [X.509
chains](extensions/x509-chains.md) in [Ostrya extensions](extensions/index.md)
states the two keys.

Ostrya verifies at most 64 blobs under the key of one engine in one dict, and
refuses a dict with more.

## Signing sequence

A signature that a commit write produces stands before the ref that names the
commit. The writer stages the tree and the commit object, then produces each
signature that the invocation asks for. Then it publishes the staged objects
into `objects/`, writes the `.commitmeta` beside the commit, and last writes the
ref. If the writer cannot produce a signature, it puts no object into `objects/`
and writes no `.commitmeta`. The ref stays where it was. So a run that names
several keys is all or nothing. If the ref write fails, the commit and its
`.commitmeta` stay durable, and no ref points at them.

## Detached-metadata key order

The keys of the `a{sv}` dict keep the order in which the writer stored them.
`ostree show --list-detached-metadata-keys` sorts them. Ostrya stores insertion
order. A `commit` inserts in a fixed order, whatever the command line: the
detached-metadata keys of the caller in command-line order, then
`ostree.sign.<type>`, then `ostree.gpgsigs`. The stored order carries no
meaning, because each reader looks up keys by name.

The keys `ostrya.x509.chains` and `ostrya.x509.crls` go after the signature
append that carries them. A writer of Ostrya appends the signature, then the
chains, then the CRLs. A key that the dict does not hold goes at the end of the
dict. So, after the keys that the dict holds, a first spki signature with a
chain gives the order `ostree.sign.spki`, `ostrya.x509.chains`,
`ostrya.x509.crls`. A key that the dict holds keeps its position.

A detached-metadata key replaces the whole dict stored for a commit checksum. A
signature appends to the dict that stands at that moment. So two commits of one
checksum, each with one signing key, leave two elements in the array of the
engine. A run with a detached-metadata key and a signing key writes the caller
key over the stored dict. Then it appends the signature to the new dict. A
signature of an earlier run is lost. A run that skips its write (an unchanged
tree with unchanged attachments under `--skip-if-unchanged`) signs nothing and
leaves the dict as it is.

## ed25519

The public key is 32 bytes, and the signature is 64 bytes. The secret key is 64
bytes: the 32-byte seed, then the 32-byte public key. A key is given as a base64
string or as raw `ay`, and a key file holds one base64 key per line. The system
key directories are `/etc/ostree` and `<datadir>/ostree`. They hold the files
`trusted.ed25519` and `trusted.ed25519.d/`, plus `revoked.ed25519` and
`revoked.ed25519.d/`. The effective trusted set is the trusted set minus the
revoked set. So a key in both sets is refused.

## spki

The signature key is `ostree.sign.spki`. The data is the commit bytes of the
other engines. The key type selects the algorithm and the signature form:

- P-256: ECDSA over NIST P-256 with SHA-256. The signature is DER-encoded ECDSA:
  an ASN.1 `SEQUENCE` of the two integers `r` and `s`, about 70 to 72 bytes.
  Ostrya signs with RFC 6979 nonces.

- P-384: ECDSA over NIST P-384 with SHA-256, the digest of P-256. The signature
  is DER-encoded ECDSA in the form of P-256, about 102 to 104 bytes. Ostrya
  signs the SHA-256 of the data with RFC 6979 nonces. HMAC-SHA-384 makes these
  nonces from this hash. So the signatures of Ostrya differ from the RFC 6979
  test vectors for P-384 with SHA-256.

- Ed25519: pure Ed25519 of RFC 8032, with no prehash and no context. The key
  signs the data itself. The signature is 64 bytes, `R || S`, and the form is
  deterministic. The ed25519 engine writes the same bytes for the same seed and
  the same data, under the key `ostree.sign.ed25519`.

- RSA: RSASSA-PKCS1-v1_5 with SHA-256. The signature is the raw signature: an
  unsigned big-endian integer with the length of the modulus in bytes. For
  example, the signature of a 2048-bit key is 256 bytes. The signature form is
  deterministic.

- ML-DSA-44, ML-DSA-65, and ML-DSA-87: pure ML-DSA of FIPS 204, with an empty
  context and no prehash. The key signs the data itself. The signature is the
  raw signature: 2420 bytes for ML-DSA-44, 3309 bytes for ML-DSA-65, and 4627
  bytes for ML-DSA-87. Ostrya hedges each signature with 32 random bytes from
  the operating system, as the tool does.

- SLH-DSA, the 12 parameter sets of FIPS 205, from SLH-DSA-SHA2-128s to
  SLH-DSA-SHAKE-256f: pure SLH-DSA, with an empty context and no prehash. The
  key signs the data itself. The signature is the raw signature, with the length
  of its set:

  - 7856 bytes for SHA2-128s and SHAKE-128s;
  - 17088 bytes for SHA2-128f and SHAKE-128f;
  - 16224 bytes for SHA2-192s and SHAKE-192s;
  - 35664 bytes for SHA2-192f and SHAKE-192f;
  - 29792 bytes for SHA2-256s and SHAKE-256s;
  - 49856 bytes for SHA2-256f and SHAKE-256f.

  Ostrya hedges each signature with `n` random bytes from the operating system,
  as the tool does. `n` is 16 bytes for the sets of level 128, 24 bytes for
  level 192, and 32 bytes for level 256.

For a P-256, a P-384, an Ed25519, or an RSA key, Ostrya gives the same signature
bytes for one key and one data. Two ML-DSA signatures or two SLH-DSA signatures
of one key and one data differ, and the key verifies each of them.

A signature blob carries no key type. A trusted key tries a blob only when the
blob parses in the signature form of the key type. The rules of each key type:

- P-256 and P-384: the form is DER, and the parse is strict. A blob with bytes
  after the `SEQUENCE` does not parse. A blob with a length that does not agree
  with its content does not parse. Each of the two integers must fit the field
  of the curve of the key, 32 bytes for P-256 and 48 bytes for P-384. So a P-384
  key also tries a DER blob whose integers fit 32 bytes, such as the signature
  of a P-256 key. This verify fails, and the result does not change.
- Ed25519: the key tries a blob of 64 bytes, and no other blob. It checks
  `[S]B = R + [k]A` with no cofactor. It refuses an `S` that is not below the
  group order, and accepts a public key of small order.
- RSA: the key tries a blob whose length is the length of its modulus, and no
  other blob.
- ML-DSA: the key tries a blob whose length is the signature length of its set,
  and no other blob. So a key does not try a signature of another set. The key
  verifies the data itself with an empty context.
- SLH-DSA: the key tries a blob whose length is the signature length of its set,
  and no other blob. The SHA2 set and the SHAKE set of one name part have the
  same signature length. So an SLH-DSA key also tries each blob of the other set
  of its length. This verify fails, and the result does not change. The key
  verifies the data itself with an empty context.

A store can hold keys of each type together. A blob is valid only when a trusted
key verifies it. A blob that no trusted key verifies is not valid. It is not an
error, because the commit can carry other signatures. These blobs are examples:

- the fixed-width `r || s` form of a valid signature, 64 bytes for P-256 and 96
  bytes for P-384;
- a signature by a key of another type;
- random bytes.

A public key is the X.509 SubjectPublicKeyInfo DER, the base64 body of a PEM
`PUBLIC KEY` block. A raw SEC1 point is not a public key. The key in the
SubjectPublicKeyInfo of each key type:

- EC: the EC point is compressed (first byte `02` or `03`) or uncompressed
  (first byte `04`). Ostrya refuses each other point form, such as the compact
  form (first byte `05`).
- Ed25519: the key is 32 bytes that must decode to a point on the curve. Ostrya
  also accepts these encodings, which RFC 8032 refuses: a y coordinate that is
  not below p, and x = 0 with the sign bit set. Ostrya keeps the 32 bytes as
  they are given.
- RSA: the key is a PKCS#1 `RSAPublicKey` DER, the modulus and the public
  exponent.
- ML-DSA: the key is the raw public key, in a `BIT STRING` with no unused bits.
  The key is 1312 bytes for ML-DSA-44, 1952 bytes for ML-DSA-65, and 2592 bytes
  for ML-DSA-87. The `AlgorithmIdentifier` has no `parameters` field.
- SLH-DSA: the key is the raw public key `PK.seed || PK.root`, in a `BIT STRING`
  with no unused bits. The key is `2n` bytes: 32 bytes for the sets of level
  128, 48 bytes for level 192, and 64 bytes for level 256. The
  `AlgorithmIdentifier` has no `parameters` field.

A secret key is one of these forms:

- a PKCS#8 `PrivateKeyInfo` DER;
- a SEC1 `ECPrivateKey` DER with a `parameters` field that names the P-256 or
  the P-384 curve;
- a PKCS#1 `RSAPrivateKey` DER. A PKCS#1 key is RSA.

Ostrya tells the three forms apart by their ASN.1 structure. Each form is a
`SEQUENCE` that starts with an `INTEGER` version. After the version:

- a PKCS#8 key holds an `AlgorithmIdentifier`;
- a PKCS#1 key holds the modulus, an `INTEGER`;
- a SEC1 key holds the secret scalar in an `OCTET STRING`.

The version of a PKCS#1 key is 0 for two primes and 1 for more primes. Ostrya
refuses a raw 32-byte scalar.

An Ed25519 secret key is a PKCS#8 key alone. Its `privateKey` `OCTET STRING`
holds an `OCTET STRING` of the 32-byte seed. A key of version 1, with the
`version` 0, holds no public key. A key of version 2, with the `version` 1,
holds the public key of the seed in its `[1]` field. Both forms give the same
key and the same signatures. Ostrya refuses a key of version 2 whose public key
is not the public key of the seed. It compares the 32 bytes. Ostrya also refuses
these keys:

- a key of version 1 with a public key;
- a key of version 2 with no public key;
- a bare seed in the `privateKey` field;
- a seed that is not 32 bytes.

A raw 32-byte seed, the `OCTET STRING` of the seed alone, and the 64-byte secret
key of the ed25519 engine are in no accepted form.

An ML-DSA secret key is a PKCS#8 key alone. Its `privateKey` `OCTET STRING`
holds one of the two forms of RFC 9881 that hold the 32-byte seed:

- `seed`: the seed with the context tag `[0]`, the bytes `80 20` and the seed.
- `both`: a `SEQUENCE` of two `OCTET STRING`s, the seed and the expanded key.
  The expanded key is 2560 bytes for ML-DSA-44, 4032 bytes for ML-DSA-65, and
  4896 bytes for ML-DSA-87. Ostrya expands the seed and compares the result with
  the stored expanded key. It refuses a key whose expanded key is not the
  expanded key of the seed, as the tool does.

The two forms give the same key and the same public key. A key of version 2,
with the `version` 1, holds the public key of the seed in its `[1]` field.
Ostrya refuses a key of version 2 whose public key is not the public key of the
seed. It compares the key bytes.

Ostrya refuses the form `expandedKey` of RFC 9881, an `OCTET STRING` of the
expanded key alone, because the key has no seed. It also refuses these forms,
which RFC 9881 does not define:

- an `OCTET STRING` of the expanded key and the public key;
- content that is not one DER TLV and has the length of the seed, 32 bytes, or
  of the expanded key of the set. The raw seed and the raw expanded key with no
  tag are such content.

One DER TLV is a tag and a length whose value ends at the last byte of the
content. A seed that is not 32 bytes, an expanded key of another length, and a
`both` form with bytes after its `SEQUENCE` are in no accepted form. This also
applies to content that is one DER TLV of 32 bytes or of the length of the
expanded key. An example is the tag `[0]` with a seed of 30 bytes.

An SLH-DSA secret key is a PKCS#8 key alone. Its `privateKey` `OCTET STRING`
holds the raw key of RFC 9909, `SK.seed || SK.prf || PK.seed || PK.root`, with
no inner tag. The raw key is `4n` bytes: 64 bytes for the sets of level 128, 96
bytes for level 192, and 128 bytes for level 256. OpenSSL writes the `version` 0
and no public key. A key of version 2, with the `version` 1, holds the public
key `PK.seed || PK.root` in its `[1]` field. Ostrya refuses a key of version 2
whose public key is not the `PK.seed || PK.root` of its `privateKey` field. It
compares the key bytes. Then Ostrya computes `PK.root` from `SK.seed`, `SK.prf`,
and `PK.seed`, and refuses a key whose stored `PK.root` is not this root. The
tool signs with such a key. Content of another length, the three seeds alone,
and the raw key in an inner `OCTET STRING` or with the tag `[0]` are in no
accepted form. OpenSSL 3.6.5 refuses these forms too.

The `privateKey` `OCTET STRING` of a SEC1 key holds the secret scalar as an
unsigned big-endian integer. It can be shorter than the field size of the curve,
32 bytes for P-256 and 48 bytes for P-384. Ostrya reads a shorter scalar with
zero bytes on the left, as the tool does. Ostrya refuses a scalar of fewer than
24 bytes and a scalar longer than the field size. The `publicKey` field can be
absent. When it is present, it holds the point of the scalar. The `ECPrivateKey`
in a PKCS#8 key follows the same rules.

The algorithm OID of a SubjectPublicKeyInfo or of a PKCS#8 key selects the key
type. For an EC key, the curve OID in the `parameters` field of the
`AlgorithmIdentifier` selects the curve. The engine takes these key types:

- `id-ecPublicKey` (1.2.840.10045.2.1) on the curve `prime256v1`
  (1.2.840.10045.3.1.7);
- `id-ecPublicKey` on the curve `secp384r1` (1.3.132.0.34);
- `id-Ed25519` (1.3.101.112) with no `parameters` field;
- `rsaEncryption` (1.2.840.113549.1.1.1) with `NULL` parameters, with a modulus
  of 2048 to 16384 bits. The secret key has two primes. The public key of a key
  of more primes is a modulus and an exponent, and the engine takes it;
- `id-ml-dsa-44` (2.16.840.1.101.3.4.3.17), `id-ml-dsa-65`
  (2.16.840.1.101.3.4.3.18), and `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19) with
  no `parameters` field;
- the 12 SLH-DSA key types of RFC 9909 with no `parameters` field, under the arc
  2.16.840.1.101.3.4.3: `id-slh-dsa-sha2-128s` (.20), `id-slh-dsa-sha2-128f`
  (.21), `id-slh-dsa-sha2-192s` (.22), `id-slh-dsa-sha2-192f` (.23),
  `id-slh-dsa-sha2-256s` (.24), `id-slh-dsa-sha2-256f` (.25),
  `id-slh-dsa-shake-128s` (.26), `id-slh-dsa-shake-128f` (.27),
  `id-slh-dsa-shake-192s` (.28), `id-slh-dsa-shake-192f` (.29),
  `id-slh-dsa-shake-256s` (.30), and `id-slh-dsa-shake-256f` (.31).

Ostrya refuses these keys:

- a key of another type, for example RSASSA-PSS (1.2.840.113549.1.1.10) or Ed448
  (1.3.101.113);
- an `id-Ed25519` key with a `parameters` field, for example a `NULL`, in a
  SubjectPublicKeyInfo and in a PKCS#8 key;
- an ML-DSA key or an SLH-DSA key with a `parameters` field, for example a
  `NULL`, in a SubjectPublicKeyInfo and in a PKCS#8 key. The tool also refuses a
  public key with `NULL` parameters;
- an `rsaEncryption` key with no `parameters` field, or with a value other than
  `NULL` in it;
- an RSA key with a modulus of fewer than 2048 bits or more than 16384 bits;
- an RSA secret key of more than two primes, in PKCS#8 and in PKCS#1 form;
- an EC key on another curve, for example P-521 (1.3.132.0.35);
- an EC key with no curve OID, or with a `NULL` in the `parameters` field;
- an EC key with explicit curve parameters, a `SEQUENCE` in the place of the
  curve OID. This applies to a SubjectPublicKeyInfo, to the
  `AlgorithmIdentifier` of a PKCS#8 key, to the `ECPrivateKey` in a PKCS#8 key,
  and to a SEC1 key;
- a SEC1 key with no `parameters` field;
- a SEC1 key whose `parameters` field holds a value that is not a curve, such as
  a `NULL`;
- a SEC1 key whose `parameters` field names another curve. The version of a SEC1
  key is 1. A structure with another version is in no accepted form;
- a PKCS#8 key whose `ECPrivateKey` has a `parameters` field that names a curve
  other than the curve of its `AlgorithmIdentifier`;
- a PKCS#8 key whose `ECPrivateKey` has a `parameters` field that holds a value
  that is not a curve. The `ECPrivateKey` in a PKCS#8 key can have no
  `parameters` field.

If a key file, an inline key, or a file of the key store holds one such key,
Ostrya refuses it whole. This also applies when other keys in it are valid.

The key store has the layout of the ed25519 store: `trusted.spki`,
`revoked.spki`, and their `.d` directories under `/etc/ostree` and
`<datadir>/ostree`. Its effective trusted set is also the trusted set minus the
revoked set.

Ostrya compares a trusted key with a revoked key by the decoded key. It encodes
the SubjectPublicKeyInfo DER of each key again, and compares these bytes. The
encoding of each key type:

- EC: an uncompressed EC point;
- Ed25519: no parameters and the 32 bytes of the key;
- RSA: `NULL` parameters, and the modulus and the exponent;
- ML-DSA and SLH-DSA: no parameters and the raw key.

So the compressed and the uncompressed form of one key match. Two RSA keys of
one modulus and one exponent match. Two ML-DSA keys or two SLH-DSA keys match
when their sets and their key bytes are equal.

The DER of an Ed25519 key holds the 32 bytes of the key as they were given.
Ostrya does not encode the point again. So two encodings of one point do not
match, for example a canonical encoding and an encoding with a y coordinate of p
or more.

The fingerprint of a verified signature is the SHA-256 of the same DER.

An inline secret key, as a positional key of `sign` or the value of a `--sign`,
is the base64 of the secret key DER. The base64 text can hold the line breaks of
a PEM body, LF or CRLF. The reader removes each space, horizontal tab, LF, form
feed, and CR, then decodes the text. The decode removes each `=` at the end of
the text. So the padding is optional, and the decode accepts more `=` than the
padding. The decode does not check the unused low bits of the last character. It
refuses an `=` at another position, one character after the last full group of
four, and each other character outside the base64 alphabet. The base64 of the
full PEM text, with its `-----BEGIN` line, is refused.

An inline public key, as a positional key of a verify or
`verification-spki-key`, is the base64 of the SubjectPublicKeyInfo DER. It can
also hold the line breaks of a PEM body. In the config file, a line break of
`verification-spki-key` is the escape `\n`. The base64 of the full PEM text, the
base64 of a raw SEC1 point, and the base64 of a secret key are refused.

A public key file holds PEM `PUBLIC KEY` blocks, and each block holds one
SubjectPublicKeyInfo DER. These files are public key files: each file of the key
store, a `--keys-file` of a verify, and `verification-spki-file`. The rules of a
public key file:

- A line ends at LF. One CR at the end of a line is removed, so CRLF line ends
  are read. A CR at another position is a byte of the line.
- The reader removes the leading and trailing spaces and tabs of a line, then
  compares the line with a boundary. A block starts at the line `-----BEGIN
  LABEL-----` and stops at the line `-----END LABEL-----`, where `LABEL` is not
  empty. A line with other text is not a boundary line.
- Text outside the blocks is ignored. The text can hold any byte. A stray END
  line and a line of base64 text outside a block are also ignored.
- A body line is not empty and holds no CR. The crate `pem-rfc7468` decodes the
  body in the form of RFC 7468. This form has lines of 64 base64 characters, a
  last line of 64 characters or fewer, and no headers.
- An empty file, or a file of white space only, holds no key. White space is
  space, horizontal tab, LF, form feed, and CR.

The reader refuses the whole file, also when other blocks of the file are valid,
in these conditions:

- A block has a label other than `PUBLIC KEY`. The label compare is exact and
  case-sensitive.
- An END line has a label other than the label of its block.
- A BEGIN line is in a block.
- A block has no END line. A file with CR line ends only is one line, so it has
  no END line.
- A `PUBLIC KEY` block does not decode, or it holds no public key of the engine.
- The file is not empty or white space, and holds no block. A file of base64
  lines is in this group.

A refused file of the key store fails the verify, also a file of the revoked
set.

A secret key file holds PEM `PRIVATE KEY` blocks. Each block holds one PKCS#8
`PrivateKeyInfo` DER of a P-256, a P-384, an Ed25519, an RSA, an ML-DSA, or an
SLH-DSA key. Each block gives one signer, in the order of the file. These files
are secret key files:

- a `--keys-file` of `sign`, of `summary`, and of `remote summary -u`;
- a `--sign-from-file` of `commit` under `--sign-type=spki`;
- the `secret-key-file` of an `[ex-ostrya key]` group of type `spki`.

A `--sign-from-file` file holds one block. `commit` refuses a file of more than
one block, and makes no signature. The reader reads a regular file alone, of at
most 1 MiB. The lines, the boundary lines, the text outside the blocks, and the
block bodies follow the rules of a public key file. The reader refuses the whole
file, also when other blocks of the file are valid, in these conditions:

- The file is empty, holds white space only, or holds no block. A file of base64
  lines is in this group.
- A block has a label other than `PRIVATE KEY`. `EC PRIVATE KEY`, `RSA PRIVATE
  KEY`, `ENCRYPTED PRIVATE KEY`, and `PUBLIC KEY` are such labels.
- An END line has a label other than the label of its block.
- A BEGIN line is in a block.
- A block has no END line.
- A `PRIVATE KEY` block does not decode, or it holds no PKCS#8 key that the
  engine takes. A SEC1 DER, a PKCS#1 DER, and a raw scalar in a `PRIVATE KEY`
  block are refused.

A command reads each secret key file before it makes the first signature, so a
refused file gives no signature.

A `--keys-file` of `static-delta generate` under `--sign-type=spki` holds one
secret key on each line. A line is the base64 of a PKCS#8 DER, of a SEC1 DER
that names the P-256 or the P-384 curve, or of a PKCS#1 DER. A line ends at LF,
and one CR at the end of a line is removed. The last line can have no line end.
The reader decodes each line strictly. It refuses the whole file in these
conditions:

- The file is empty.
- A line is empty.
- A line holds white space.
- A line is not the base64 of a secret key.

Each line gives one signer, in the order of the file, after the signers of
`--sign`. Each `--keys-file` adds its signers.

Observed behavior: the spki signatures are checked against the `ostree` command
in both directions. The check covers ECDSA P-256, ECDSA P-384, Ed25519, RSA,
ML-DSA-44, ML-DSA-65, and ML-DSA-87, and SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f,
SLH-DSA-SHAKE-128s, and SLH-DSA-SHAKE-128f. Ostrya verifies the signatures of a
commit, a summary, and a static delta that the tool wrote. The tool verifies the
signatures of a commit, a summary, and a static delta that Ostrya wrote. The
fixtures are in `tests/fixtures/spki/`. The curve, the hash, the DER signature
encoding, and the key DER containers are the standard OpenSSL and RFC forms. The
RSA signature and the RSA key structures are those of RFC 8017. The Ed25519
signature is that of RFC 8032, and the Ed25519 key structures are those of
RFC 8410. The ML-DSA signature is that of FIPS 204, and the ML-DSA key
structures are those of RFC 9881. The SLH-DSA signature is that of FIPS 205, and
the SLH-DSA key structures are those of RFC 9909.

## GPG

The signature key is `ostree.gpgsigs`. Each `ay` element is one detached OpenPGP
signature: the binary signature packet stream, with no armor. A blob can hold
more than one signature packet. Ostrya verifies each packet independently.
Ostrya verifies at most 64 signature packets in all blobs of one verification
together. It counts the packets before it verifies a signature, and it refuses
more. Ostrya signs through the system GnuPG installation (`gpg --detach-sign`,
driven over the machine-readable `--status-fd` interface). It verifies in the
process with the `pgp` crate (rPGP). So the stored blobs are the OpenPGP
interchange form that GnuPG produces and reads.

A signature is valid only when it verifies against a trusted key whose bindings
hold. A signature by an expired, revoked, or unknown key is invalid. Trust is
membership in the given keyrings. The ownertrust model of GnuPG has no part in
it. The result of each signature states the fingerprints of the signing key and
of the primary key, and the creation and expiry timestamps. It also states the
expiry time of the key when it has passed, and the expired, revoked, and missing
flags. Last, it states the names of the public-key and digest algorithms, and
the user id of the signer, split into name and email.

A GPG keyring is binary or ASCII-armored and holds one or more certificates. All
keyrings merge into one trusted set. Where the set holds several certificates
for one key, it keeps each of them. The verdict reads each certificate that
answers for the issuer of a signature, whatever the load order of the keyrings:

- A revocation in any of them refuses the signature.
- Two exports of one certificate are read as one certificate. The key expiry
  that the newest self-signature of either export states applies.
- Across certificates with different primary keys, the key expires at the
  earliest instant that any of them states.

A self-signature whose own expiration time has passed states no key expiry,
binds no subkey, and ranks no user id. The first certificate that answers
supplies the reported fingerprints and user id.

The keyring trusted for a remote is `<remote>.trustedkeys.gpg` in the repo. An
import writes this keyring, also when the remotes directory holds
`<remote>.trustedkeys.gpg`. The tool takes `/etc/ostree/remotes.d` as the
remotes directory of its system repository alone. Only when the repo holds no
`<remote>.trustedkeys.gpg`, `remote gpg-list-keys` of the tool reads
`<remote>.trustedkeys.gpg` in that directory. So after an import, `remote
gpg-list-keys` of the tool does not read the file of the directory. The read of
that file in a verification of the tool is not observed. Its effect on the read
of the global directory is also not observed.

The global trusted-keyring directory is `<datadir>/ostree/trusted.gpg.d/`
(`/usr/share/ostree/trusted.gpg.d/`). The `OSTREE_GPG_HOME` environment variable
replaces it with the directory that it names. The global directory is a
fallback: a remote trusts its keyrings only when the repo holds no
`<remote>.trustedkeys.gpg`.

A keyring exists if its open does not give "No such file or directory". So an
empty file is a keyring with no key, and it stops the read of the global
directory. A symlink to no file is no keyring. The read of the global directory
takes each regular file whose name ends in `.gpg`, in name order. This includes
a hidden name and the name `.gpg`. It skips a name that ends in `.GPG`, a
symlink, a fifo, and a subdirectory. Ostrya refuses a global directory that it
cannot list, other than an absent one, and the refusal names the directory.

Ostrya reads `<remote>.trustedkeys.gpg` in the remotes directory of the
repository handle only when the repo holds no `<remote>.trustedkeys.gpg`. It
reads the file in `remote gpg-list-keys` and in a verification. A handle with no
remotes directory reads no such keyring. In a verification of Ostrya, an
existing keyring of the remotes directory stops the read of the global
directory. The keyring of the repo does the same.

An import of Ostrya writes the keyring of the repo alone, and that keyring then
hides the file of the remotes directory. The import reads
`<remote>.trustedkeys.gpg` of the repo as a verification does: the read follows
a symlink, and a symlink to no file is no keyring. The read opens the file with
`O_NONBLOCK`, and then refuses a file that is not a regular file. The import
writes a temp file and renames it to that path. So a symlink at that path
becomes a regular file, and the target of the symlink does not change. These are
the rules of Ostrya.

The remotes `origin` and `Origin` are two remotes, and their keyrings are
`origin.trustedkeys.gpg` and `Origin.trustedkeys.gpg`. A file system that does
not tell apart names that differ only in letter case or in Unicode
normalization, such as APFS by default on macOS, keeps the two names in one
entry. On such a file system, Ostrya reads the stored name of the entry before
each read, import, and removal of a keyring in the repo, and before each read of
a keyring of the remotes directory. A stored name that differs from
`<remote>.trustedkeys.gpg` is the keyring of another remote:

- A verification and `remote gpg-list-keys` refuse the keyring with
  `signature: the keyring 'Origin.trustedkeys.gpg' collides with the existing
  entry 'origin.trustedkeys.gpg': the file system does not tell apart names
  that differ only in letter case or in Unicode normalization`. They read no key
  of the file. A keyring of the remotes directory is refused in the same way,
  and the error names the two files with the path of the directory.
- An import gives the same error, and writes no file.
- `remote delete` removes no keyring, and removes the section of the remote. The
  removal of the keyring through the Ostrya library removes no file and gives no
  error.

The same check applies to `gpgkeys.gpg`. On Linux, Ostrya makes no such check.

The `<remote>.trustedkeys.gpg` keyring and each file of the global directory
must be a binary OpenPGP packet stream. If such a keyring holds other bytes,
Ostrya refuses it, and the error message names the keyring. Armor, a GnuPG
keybox, text, a keyring with bytes after its last packet, and a keyring over a
limit are examples. An empty keyring gives no key.

The remote also trusts each keyring that the `gpgkeypath` key of its config
section names, whether or not it has a keyring of its own. The reader takes the
raw value of the key and decodes no escape sequence, so `k\sspace.gpg` names the
file with that name. A `;` separates the entries. The reader removes one empty
entry at the end of the value and keeps each other empty entry. An empty entry
names no file, so it fails the read. For example, `gpgkeypath=`, `gpgkeypath=;`,
`gpgkeypath=;<k>`, and `gpgkeypath=<k>;;<k>` fail. `gpgkeypath=<k>;` reads
`<k>`.

A `gpgkeypath` entry is a keyring file or a directory. A relative entry resolves
by the rules of [Paths in keys](extensions/config-keys.md "Paths in keys") in
[Configuration keys of Ostrya](extensions/config-keys.md). The read opens an
entry as a file first, and lists it if it is a directory. The remote trusts each
member of the directory that the listing gives as a regular file, with any name.
The type in the listing decides which members the read opens. So the read
follows a member that changes to a symlink after the listing. The read skips a
symlink, a subdirectory, a FIFO, a socket, and a device of the directory, and
opens none of them. It also skips a member that is absent or is not a regular
file at its open. The read skips a file that does not hold the bytes `-----BEGIN
PGP` and that is a GnuPG keybox or is not a whole OpenPGP packet stream. Each
other file that the read cannot read whole as a keyring fails the read, and the
refusal names the path of the file. Armor that does not decode to a keyring and
a packet stream that the parser refuses are examples.

Observed behavior: the `--gpg-sign` signature of each implementation verifies
through `show --gpg-verify-remote` of the other, with the exported public
keyring on the remote. All four pairings pass.

## Dummy engine

The dummy engine is for tests only. Its signature key is `ostree.sign.dummy`,
with the value type `aay`. The tool signs with the engine when the
`OSTREE_DUMMY_SIGN_ENABLED` environment variable is set. With the variable
unset, `commit` and `summary -u` refuse `--sign-type=dummy` with "dummy
signature type is only for ostree testing". With the variable unset,
`static-delta apply-offline --sign-type=dummy` applies a delta at exit 0.
`static-delta verify --sign-type=dummy` reports `Verification fails` at exit 1,
with the reason `no signature for 'ostree.sign.dummy' in static-delta
superblock`.

A dummy signature is the raw bytes of the key identifier, and the secret key and
the public key are the same byte string. Signing appends these bytes as one `ay`
signature blob and ignores the signed payload. Verification succeeds when a
stored signature blob equals a trusted public-key byte string. Observed
behavior: `ostree sign --sign-type=dummy COMMIT KEY-ID` with the key
`mysecretkey` stores a blob of exactly the 11 ASCII bytes `mysecretkey`, with no
trailing NUL, for each commit.
