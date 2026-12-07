# X.509 chains {#format-extensions-x509-chains}

A signature of the spki engine can carry the X.509 certificate chain of its key
and X.509 CRLs. The chains and the CRLs go into two detached-metadata keys of
Ostrya:

- `ostrya.x509.chains`: a variant that holds an `aaay`. Each element is one
  chain: the DER of each certificate, the leaf certificate first, then the
  intermediate certificates. The chain can hold the anchor.
- `ostrya.x509.crls`: a variant that holds an `aay`. Each element is the DER of
  one CRL.

The detached-metadata keys of Ostrya take the prefix `ostrya.`: the two keys of
this section, and `ostrya.related` ([Related commits](related-commits.md)).

The two keys go into each dict that holds spki signatures: the `.commitmeta` of
a commit, `summary.sig`, the `HEX.sig` of the summary of each auth item
([Summaries of auth items](auth-summaries.md)), and the `a{sv}` of the signed
envelope of a static delta ([Static delta wire format](../static-deltas.md)).

A signature with a chain is an ordinary spki signature under `ostree.sign.spki`.
The leaf key signs with the parameters of [spki](../signing.md "spki") in
[Signing details](../signing.md). A verifier that trusts the leaf key verifies
the signature and does not read the chain.

A chain belongs to a signature through the key of its leaf certificate. Other
writers append to `ostree.sign.spki` with no knowledge of the chains, so the
position of a chain in the array has no meaning. One key can have more than one
chain.

## The append rule

A writer appends the signature first, and then the chains and the CRLs that the
signature carries:

- It uses the first entry of each key. If the dict holds no entry of a key, the
  writer adds a new entry at the end of the dict, the chains before the CRLs
  ([Detached-metadata key order](../signing.md "Detached-metadata key order")).
- It appends each chain that is not equal to a chain of the array. Two chains
  are equal when they hold the same number of certificates and each certificate
  is byte-equal. A prefix or a superset of a chain is another chain.
- It appends each CRL that is not byte-equal to a CRL of the array.
- It refuses an existing value that is not a variant of type `aaay` (chains) or
  `aay` (CRLs), and writes nothing.
- It refuses an array of more than 16 chains or more than 16 CRLs after the
  append, and writes nothing.

## The writers

These writers attach chains and CRLs:

- `ostrya commit`, `ostrya sign`, `ostrya summary` with a key, `ostrya remote
  summary -u`, and `ostrya static-delta generate`, with `--x509-chain` and
  `--x509-crl`.
- The summaries that the key groups of `sign-summary` sign, with
  `certificate-chain-file` and `crl-file` of the key group.
- The receive endpoint. It can make a commit signature with a key group of
  `sign` of a client group, for a pushed commit or a server commit. This
  signature carries the chain and the CRLs of its key, by the append rule.

A one-way stream makes no server signature. A key that signed the commit before
makes no signature, and appends no chain and no CRL.

In the library, `Repo::sign_commit`, `Transaction::sign_commit`,
`Repo::sign_summary_all`, `Repo::regenerate_summaries`,
`Repo::generate_static_delta`, and the receive endpoint append the chains and
the CRLs that `Signer::x509_attachments` of a signer gives.

The key of the leaf certificate of each chain must be the key of an spki secret
key of the run. If it is not, Ostrya refuses the run with a non-zero exit and
writes nothing, by the rule of [Signing
sequence](../signing.md "Signing sequence"). Ostrya compares the decoded keys.
So a leaf certificate that holds the key of a secret key of the run as a
compressed EC point matches that secret key.

A secret key of another engine takes no chain and no CRL. Each spki signature of
the run carries each CRL of the run. A command checks the append rule for all
signatures of the run before its first write. So if the chains or the CRLs of
the run and of the dict come to more than 16, the run writes nothing.

The writer checks the form of each chain and each CRL. It validates no path, no
signature of a certificate or of a CRL, no order, no issuer, and no validity
period. So it needs no anchor. The rules of the form:

- A chain file holds the PEM `CERTIFICATE` blocks of one chain, the leaf first.
  Each block holds one strict DER `Certificate`. The key of the leaf certificate
  is of a key type of the spki engine.
- A CRL file holds PEM `X509 CRL` blocks. Each block holds one strict DER
  `CertificateList`.

The limits:

- 16 chains in a dict, 8 certificates in a chain, and 64 KiB in a certificate.
- 16 CRLs in a dict, and 1 MiB in a CRL.
- A chain file of at most 1 MiB, and a CRL file of at most 1.5 MiB.

## The removal and the merge

`Repo::delete_signatures` with the metadata key `ostree.sign.spki` removes the
chain of each signature that it removes:

- After the removal of the blobs, it removes each chain whose leaf key verifies
  no blob left.
- If the array of the chains becomes empty, it removes the key.
- A call that removes no blob writes nothing.
- The call keeps `ostrya.x509.crls`.

The call keeps a chain in these cases, as it keeps an element of another writer:

- The chain holds no certificate.
- The first certificate of the chain is not one strict DER certificate.
- The spki engine refuses the key of that certificate.

A build without the feature `sign-spki` or `sign-x509` of the library keeps each
chain.

The merge of an incoming dict into the stored dict of a push or a one-way stream
joins the stored and the incoming chains and CRLs by the append rule. These
limits apply:

- An incoming dict with more than 16 different chains or 16 different CRLs fails
  the receive as `protocol` ([Object
  streams](push-session.md "Object streams")).
- A union with the stored dict of more than 16 chains or 16 CRLs fails the
  receive as `internal`.
- A union of the stored, the incoming, and the server chains or CRLs of more
  than 16 also fails the receive as `internal`. The server chains and CRLs are
  those of each server key of the commit, also of a key that makes no signature.
  This refusal comes before a server key signs.

Each of these refusals comes before the server publishes an object or writes a
ref.

A writer that replaces the whole dict replaces the chains and the CRLs, as it
replaces the signatures: `commit --add-detached-metadata-string`,
`Repo::write_commit_detached_metadata`,
`Transaction::set_commit_detached_metadata`, and a pull, which copies the
`.commitmeta` of its source. A summary update writes a new `summary.sig` with
the signatures and the attachments of its own signers alone.

## The path check

A verifier with X.509 trust anchors reads the chains of a dict. It trusts the
key of a leaf certificate whose chain passes the path check.

A blob that a raw key of the verifier verifies is valid, and the verifier does
not read the chains. For each other blob, the verifier tries each chain whose
leaf key verifies the blob, in the order of the array. The leaf key verifies the
blob by the rules of [spki](../signing.md "spki") in [Signing
details](../signing.md). A blob is valid if one of these chains passes.

The verifier reads the chains with these limits, and does not refuse the payload
for a chain that it ignores:

- A value that is not a variant of type `aaay`, or an array of more than 16
  chains, makes the verifier ignore each chain.
- A chain with no certificate, with more than 8 certificates, or with a
  certificate larger than 64 KiB is ignored.
- A chain whose leaf certificate is not one strict DER certificate, or whose
  leaf key is not of a key type of the spki engine, is ignored.

`rustls-webpki` builds the path from the leaf certificate to an anchor, through
the intermediate certificates of the chain and of the config of the verifier. It
checks these items:

- the signature of each certificate
- the validity period of each certificate below the anchor, at the check time
- `basicConstraints`
- the name constraints

It refuses a certificate with a duplicate extension.

The check accepts these certificate signatures:

- ECDSA P-256 and P-384, each with SHA-256 and SHA-384 (`ecdsa-with-SHA256`,
  `ecdsa-with-SHA384`).
- RSA PKCS#1 v1.5 with SHA-256, SHA-384, and SHA-512, with `NULL` parameters,
  and a modulus of 2048 to 16384 bits.
- Ed25519.
- ML-DSA-44, ML-DSA-65, and ML-DSA-87: pure ML-DSA with an empty context, and no
  parameters in the `AlgorithmIdentifier` (RFC 9881).
- The 12 parameter sets of SLH-DSA: pure SLH-DSA with an empty context, and no
  parameters in the `AlgorithmIdentifier` (RFC 9909).

A certificate with another signature algorithm ends its path. RSA-PSS is such an
algorithm. A certificate with an ML-DSA or SLH-DSA `AlgorithmIdentifier` that
has parameters also ends its path.

Ostrya also applies the rules below. It reads the leaf certificate for them
before it builds a path. The path build applies the EKU rule to the other
certificates below the anchor.

- Each certificate below the anchor that has an `extKeyUsage` extension holds
  the EKU of the verifier. A certificate with no such extension passes.
  `anyExtendedKeyUsage` does not count as the EKU. The leaf certificate has an
  `extKeyUsage` extension that holds the EKU. The default EKU is codeSigning,
  `1.3.6.1.5.5.7.3.3`.
- If the leaf certificate has a `keyUsage` extension, it holds
  `digitalSignature`.
- An identity of the verifier matches a `subjectAltName` of the leaf
  certificate. `uri:VALUE` matches a `uniformResourceIdentifier`, `email:VALUE`
  matches an `rfc822Name`, and `dns:VALUE` matches a `dNSName`. The match
  compares the bytes, with no case rule. The identity `*` turns the check off.

Before the path build, a key in `revoked.spki` removes each anchor and each
intermediate certificate of the config that holds the key.

A leaf certificate that holds such a key fails the check, with the detail
`certificate "SUBJECT" holds a revoked key`. A certificate of the chain below
the leaf certificate that holds such a key also fails the check. Its detail is
`certificate "SUBJECT" of the chain of "LEAF" holds a revoked key`, where `LEAF`
is the subject of the leaf certificate. Ostrya reads the leaf certificate first,
so a leaf certificate that fails a check gives its own detail.

The operation selects one of two checks:

- Admission: a pull over each transport, a local pull with a remote or a trust
  group, `media import`, `static-delta apply-offline` with a key source, a push
  to the receive endpoint, a one-way receive, and `remote fsck` of a bucket
  repository. The check time is the system clock. Only the anchors that are
  valid at that time take part. A certificate of the path that is expired or not
  valid yet fails the check.
- Existing: `sign --verify`, `static-delta verify`, `summary --verify`, and
  `Repo::verify_commit` with `X509Check::Existing`. The check time is the
  `notBefore` of the leaf certificate, and each anchor takes part, an expired
  anchor too. The check first takes a path with no certificate that the system
  clock finds expired, and then another path. A certificate of the path that the
  system clock finds expired or not valid yet gives a warning, and the check
  passes. The verdict does not depend on the clock.

A blob whose chain fails the check is not valid, and has `key_missing` set. Its
`detail` states the reason of the first chain that fails. That chain can fail
because a certificate below the leaf certificate holds a revoked key, or because
a CRL revokes a serial ([Revocation](x509-chains.md "Revocation")). In these two
cases, the blob has `revoked` set and not `key_missing`.

The admission check can refuse a certificate for its validity period. The detail
names this certificate in one of these forms:

- `certificate "SUBJECT" expired at TIME; system time TIME`
- `certificate "SUBJECT" is not valid before TIME; system time TIME`

`SUBJECT` is the subject in the string form of RFC 4514, and each `TIME` has the
form `YYYY-MM-DDTHH:MM:SSZ`. Ostrya finds the certificate with a second path
build at the `notBefore` of the leaf certificate with each anchor.

The refusal of an admission adds the detail of the first 4 blobs that have one,
in the order of the verifiers and of the blobs: `SUBJECT: no sign-api signature
is from a trusted key: DETAIL; DETAIL`. The delta check of a pull adds them to
`static delta NAME: no signature is from a trusted key` in the same form.

## The trust of a remote

A remote group takes these keys beside `sign-verify=spki`,
`verification-spki-key`, and `verification-spki-file`. Each key is an Ostrya
extension:

- `verification-spki-ca-file`: a file of PEM `CERTIFICATE` blocks, the anchors.
- `verification-spki-intermediates-file`: a file of PEM `CERTIFICATE` blocks,
  intermediate certificates of the path build.
- `verification-spki-eku`: the EKU of the leaf certificate, an OID in dotted
  form.
- `verification-spki-identity`: a `;` list of identities. `*` is valid as the
  only item.
- `verification-spki-crl-file`: a file of PEM `X509 CRL` blocks.
- `verification-spki-revocation`: `best-effort` (the default) or `required`
  ([Revocation](x509-chains.md "Revocation")).

The key of each certificate of a file must be of a key type of the spki engine.
A file must hold `CERTIFICATE` blocks alone. If one of these rules fails, Ostrya
refuses the whole file. A file of the config is a regular file of at most 1 MiB,
read by the rules of the paths of a remote.

An anchor source is `verification-spki-ca-file` or `verification-spki-identity`.
Ostrya refuses these keys:

- `verification-spki-ca-file` with no identity.
- `verification-spki-intermediates-file`, `verification-spki-eku`,
  `verification-spki-crl-file`, or `verification-spki-revocation` with no anchor
  source.

The CRL file has a cap of 1.5 MiB. Each CRL of the file must be one that Ostrya
uses ([Revocation](x509-chains.md "Revocation")). If not, Ostrya refuses the
whole file with the message `the 'spki' CRL file 'PATH': x509 CRL N: REASON`.

A remote that sets `verification-spki-identity` also trusts the anchors of the
system key store: `trusted.x509` and the regular files of `trusted.x509.d/`, in
`/etc/ostree` and then `/usr/share/ostree`, with PEM `CERTIFICATE` blocks. An
empty file adds no anchor. If more than one source gives a certificate, the
trust holds one copy: the first copy of the byte-equal DER. Ostrya refuses a
remote whose identity has no anchor in any source. A remote without the key
reads no system anchor.

A verify with `--remote` reads the system anchors by the same rule. The system
`revoked.spki` then applies to the X.509 trust alone.

An anchor counts as a trusted key of the spki engine. So a remote with an anchor
and no raw key passes `sign-verify=spki`. A remote with anchors and raw keys
trusts both. A valid signature of a raw key passes the spki axis. A valid
signature of the leaf key of a chain that passes the path check also passes the
spki axis.

An `[ex-ostrya trust "NAME"]` group takes the six keys with the rules and the
refusal texts of a remote. A trust group reads no file of the system key store:
no anchor, no CRL, and no `revoked.spki`. So its anchors are the certificates of
`verification-spki-ca-file` alone. Its CRLs are those of
`verification-spki-crl-file`, of the cache, and of the dicts.

The reader of the group refuses `verification-spki-identity` with no
`verification-spki-ca-file`. The message is `[ex-ostrya trust "NAME"] holds
'verification-spki-identity', and no verification-spki-ca-file: a trust group
reads no system anchor`. `config set` does not apply this rule, so it can set
the identity before the CA file.

A build without the path check refuses a group with an X.509 key. The message is
`[ex-ostrya trust "NAME"] sets an X.509 trust of the spki engine, which this
build has no path check for; build with the sign-x509 feature`. The other
refusals of the X.509 trust name `[ex-ostrya trust "NAME"]` where a remote gives
`remote 'NAME'`.

The operation that reads a trust group selects its check:

- These operations take the admission check, and follow
  `verification-spki-revocation` of the group: a push to the receive endpoint, a
  one-way receive, a pull or a local pull from a remote with `trust=NAME`, and a
  local pull with `--trust`.
- `sign --verify --remote` of a remote with `trust=NAME` takes the existing
  check.

A remote with an X.509 trust also reads the CRLs of the system key store:
`crl.x509` and the regular files of `crl.x509.d/`, in `/etc/ostree` and then
`/usr/share/ostree`, with PEM `X509 CRL` blocks. An empty file adds no CRL. A
file has a cap of 1.5 MiB. A CRL that Ostrya does not use refuses the file with
the message `the CRL file 'PATH': x509 CRL N: REASON`. A verify with `--remote`
reads them by the same rule.

## Revocation

A serial on a CRL that the check selects is revoked, whatever the revocation
date and the reason code of the entry. A revoked certificate fails both checks.
The detail is `certificate "SUBJECT" is revoked by the CRL of "ISSUER"`.

Ostrya names the first certificate whose serial is on the selected CRL of its
issuer. It looks at the leaf certificate first. Then it looks at the
intermediate certificates of the paths that reach an anchor, in the order of the
paths. A certificate on no such path is never named.

webpki ranks an expired certificate above a revoked serial. So a chain can fail
on one path for its validity period and on another path for a serial. This chain
gives the detail of the validity period, and does not set `revoked`.

The check knows the CRLs of these sources, in this order:

1. the CRL file of the config of the remote (`verification-spki-crl-file`)
2. the CRL files of the system key store ([The trust of a
   remote](x509-chains.md "The trust of a remote"))
3. the context dicts of the verify, the CRL cache first ([The CRL
   cache](x509-chains.md "The CRL cache")), then the dict of `summary.sig` of a
   pull
4. the payload: `ostrya.x509.crls` of the dict of the payload

A context dict is a dict of another signed object of the same operation. Ostrya
reads its `ostrya.x509.crls` with the limits of the payload, and reads no
signature from it. A pull keeps the dict of `summary.sig` after a summary check
that passes. The pull gives this dict to each commit check and each static-delta
check. A pull that checks no summary has no such dict.

A dict holds at most 16 CRLs of 1 MiB each. A value that is not a variant of
type `aay`, or an array of more than 16 CRLs, makes the verifier ignore each CRL
of the dict. The verifier skips a CRL whose bytes are equal to the bytes of a
CRL of an earlier source, or of an earlier position in the same dict.

Ostrya does not use these CRLs:

- a CRL larger than 1 MiB, with the reason `it is larger than 1048576 bytes`.
- a CRL with no `cRLNumber`, with the reason `it has no cRLNumber`.
- a CRL with a `cRLNumber` longer than 20 octets, with the reason `its cRLNumber
  is longer than 20 octets`.
- a CRL with an issuing distribution point extension, with the reason `it has an
  issuing distribution point`. This covers an indirect CRL and a CRL partitioned
  by reason.
- a CRL that webpki does not parse, with each of its entries, with the reason
  `it does not parse: ERROR`. This covers a delta CRL, a CRL with no
  `nextUpdate`, a CRL with an unknown critical extension, and a CRL with an
  entry of an unknown reason code.

In a file of the config or of the system store, such a CRL refuses the file. In
the payload or a context dict, Ostrya ignores the CRL, and the verify gives one
of these warnings:

- `x509 CRL N of the payload is not used: REASON`
- `x509 CRL N of context dict K is not used: REASON`

`N` is the position of the CRL in the array of the dict, from 1. `K` counts the
context dicts from 1.

Ostrya reads the CRLs only for a chain check. For a blob that a raw key
verifies, Ostrya reads no CRL. Ostrya selects the CRLs of each chain in three
steps. If no known CRL has an issuer that is the subject of an anchor or of an
intermediate certificate of the chain or of the config, Ostrya keeps no CRL. It
then skips steps 1 and 2.

1. webpki builds the paths of the chain with no CRL, with the anchors and the
   time of the check. The `verify_path` callback records the intermediate
   certificates of each path that reaches an anchor, and refuses the path. So
   webpki tries each path within its limits. The anchors of the build and the
   recorded intermediate certificates are the trusted CRL signers.
2. For each issuer that is the subject of a trusted signer, Ostrya tries the
   CRLs of that issuer from all the sources. It tries the highest `cRLNumber`
   first, then follows the order of the sources. It keeps the first CRL whose
   signature verifies with the key of a trusted signer with that subject. It
   records with the CRL the key of the first such signer. The CRL cache names
   the directory of the CRL by this key ([The CRL
   cache](x509-chains.md "The CRL cache")). The signature algorithms are those
   of the path check. The issuer and the subject compare as DER bytes.
3. webpki builds the paths again with the kept CRLs, one for each issuer. An
   intermediate certificate with a `keyUsage` extension that does not hold
   `cRLSign` fails each path that uses a CRL of its key.

Two CRLs of one issuer can have the same `cRLNumber`, different bytes, and a
signature that verifies. In this case, Ostrya keeps the CRL of the first source,
and the verify gives the warning `x509 CRLs of "ISSUER" with cRLNumber HEX
differ; the CRL of SOURCE is used`. `SOURCE` is `the verifier` for a file
source, `context dict K`, or `the payload`.

`verification-spki-revocation` sets the use of the kept CRLs at admission:

- `best-effort`: webpki checks a certificate against the kept CRL of its issuer,
  and passes a certificate with no CRL. It ignores a passed `nextUpdate`.
- `required`: each certificate of the path below the anchor has a kept CRL whose
  `nextUpdate` is after the system time. A path that breaks this rule fails with
  the detail `certificate "SUBJECT" has no valid path to a trusted anchor:
  ERROR`, where `ERROR` is `UnknownRevocationStatus` or `CrlExpired`.

The existing check, `media import`, and `static-delta apply-offline` read the
CRLs as `best-effort` with each value of the key. A local pull follows the key
of its remote.

The outcome of a verify holds the DER of each CRL that the selection kept, for a
chain that passed and for a chain that failed (`VerifyOutcome::crls`). With each
CRL, it holds the SubjectPublicKeyInfo DER of the signer whose key verifies the
CRL. The warnings of the CRLs are in `VerifyOutcome::warnings`. An admission
path reports no warning.

## The CRL cache

The CRL cache is `extensions/ostrya/x509-crl/` in a repository. `ostrya serve`
serves no path under `extensions/ostrya/`.

- Each CRL is one file `ISSUER/NUMBER`.
- `ISSUER` is a SHA-256 digest in 64 lowercase hex digits. The input of the
  digest is the DER of the issuer name of the CRL, followed by the
  SubjectPublicKeyInfo DER of the trusted signer whose key verifies the CRL.
  Each of the two DER values includes its `SEQUENCE` header. So the CRLs of two
  CA keys with one name are in two directories. The CRL of one key does not
  replace or block the CRL of the other.
- `NUMBER` is the `cRLNumber` in lowercase hex, padded with zeros to 40 digits.
  So the order of the names is the order of the numbers.
- The directories have the mode 0775 and the files the mode 0644, or 02770 and
  0644 in a `bare-user-shared` repository. A writer makes its temp file in
  `tmp/`.

A reader opens only the directories of the candidate CRL signers of the verify:
each anchor and each intermediate certificate of the trust, and each certificate
below the leaf certificate of each chain of the signature dict. It takes the
file with the highest number of each such directory, in the order of the
directory names. It gives these CRLs to the verifier as context dicts of at most
16 CRLs each, before the other context dicts.

A verifier with no X.509 trust names no directory, so its verify reads no file
of the cache. The verifier checks the signature of each CRL of the cache again.
If a writer removes a file after the listing of its directory, the reader lists
the directory again. The reader ignores a name that is not 64 or 40 lowercase
hex digits. A symlink, an entry of another type, a CRL file larger than 1 MiB,
and an I/O error fail the operation.

A writer caches a CRL that the selection kept and that Ostrya uses, in the
directory of its issuer and its signer. It skips a CRL whose directory holds a
file with the same number or a higher number. This check reads the issuer and
the `cRLNumber` of the CRL alone, and creates no directory. If the writer does
not skip the CRL, it writes the file with an atomic link, and keeps a file that
exists with the same name. Then it removes each file of the directory with a
lower number.

A writer never removes a file with a higher number. So concurrent writers keep
the CRL with the highest number with no lock. A lower file can stay after two
writers at the same time, and a later writer removes it. The writes follow
`[core] fsync`. A failed write fails the operation.

These operations write the cache with the CRLs of their admission check, also
when the check fails: a pull, `pull-local`, `media import`, `static-delta
apply-offline`, a push to the receive endpoint, and a one-way receive. `remote
fsck` of a bucket repository and the probes of `pull --collection` read the
cache and write nothing.

The existing check reads the cache of the repository: `Repo::verify_commit`,
`Repo::verify_summary`, `Repo::verify_static_delta`, `sign --verify`, `summary
--verify`, and `static-delta verify`. `Repo::verify_commit`,
`Repo::verify_summary`, and `Repo::verify_static_delta` read it when the
signature dict holds a chain. The CLI verify commands read it when the run has
the spki engine.

## The `ostree` tool

Observed behavior: the tool verifies an spki signature with a chain when its key
file holds the leaf key, in `sign --verify`, `static-delta verify`, a pull, and
the summary check of a remote. `fsck` passes. `sign` appends its signature to
the `ostree.sign.spki` array and keeps the two keys of the chains and the CRLs.
A pull copies the `.commitmeta` byte for byte. `summary -u` writes a
`summary.sig` with no chain and no CRL. The tool refuses `--x509-chain` and
`--x509-crl` as unknown options.
