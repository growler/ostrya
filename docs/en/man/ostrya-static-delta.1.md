# ostrya-static-delta(1) {#ostrya-static-delta-1}

## Name {#ostrya-static-delta-1-name}

ostrya-static-delta -- List, generate, apply, or index static deltas

## Synopsis {#ostrya-static-delta-1-synopsis}

```text
ostrya static-delta [OPTIONS] [COMMAND]
```

## Description {#ostrya-static-delta-1-description}

List, generate, apply, or index static deltas.

A static delta carries the objects that a target commit reaches and its source commit does not reach. A delta from scratch has no source commit. The `deltas/` tree of the repository holds the deltas. The `delta-indexes/` cache lists them for a pull. The nested subcommands also show, delete, and verify one delta. Without a nested subcommand, the command reports `No command specified` and exits 1.

## Options {#ostrya-static-delta-1-options}

The global options are listed in [ostrya(1)](ostrya.1.md).

## Commands {#ostrya-static-delta-1-commands}

### static-delta list {#ostrya-static-delta-1-list}

List the static deltas of the repository.

The command prints one delta name on each line, in sorted order: `TO` for a delta from scratch, or `FROM-TO`. If the repository has no delta, the command prints `(No static deltas)`.

```text
ostrya static-delta list [OPTIONS]
```

### static-delta apply-offline {#ostrya-static-delta-1-apply-offline}

Apply a static delta offline and write the objects of its target commit.

The source is a superblock file or a directory that holds `superblock`. The command prints nothing and writes no ref. A key source is a KEY-ID, --keys-file, or --keys-dir. With a key source, the command verifies a signed delta with each engine before it writes an object, and applies an unsigned delta with no check. With a --keys-dir and no key, if one engine finds a signature, the command skips each engine that finds none. Without a key source, the command verifies no signature. Each attachment of the target commit must be complete in the repository, so apply the deltas of the deepest attachments first.

```text
ostrya static-delta apply-offline [OPTIONS] [PATH] [KEY_ID]...
```

Arguments:

[`PATH`]{#ostrya-static-delta-1-apply-offline-arg-path}
:   A superblock file, or a directory with `superblock` and the parts.

    The superblock file can have any name. For a file, the command reads the parts from the directory of the file. The command applies each `..` component of PATH as text before it resolves the path. Required.

[`KEY_ID...`]{#ostrya-static-delta-1-apply-offline-arg-key_id}
:   Trusted public keys in base64.

    The --sign-type before a key selects its engine. An ed25519 key must decode to 32 bytes. An spki key is a SubjectPublicKeyInfo DER, and its base64 can hold line breaks.

Options:

[`--sign-type NAME`]{#ostrya-static-delta-1-apply-offline-opt-sign-type}
:   The signature engine of the KEY-ID and --keys-file keys after it: `ed25519` or `spki`.

    The command reads this option also with no key source, and refuses any other name, `gpg` included. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type.

[`--keys-file PATH`]{#ostrya-static-delta-1-apply-offline-opt-keys-file}
:   Read public keys from a file.

    The --sign-type before the file selects its engine. For ed25519, the file has one base64 key per line. For spki, it has PEM `PUBLIC KEY` blocks. The command reads the last file of each engine. With this option or a KEY-ID, the command reads no key directory, and refuses --keys-dir. The path must name a regular file of 1 MiB or less.

[`--keys-dir PATH`]{#ostrya-static-delta-1-apply-offline-opt-keys-dir}
:   Add a directory to the key directories.

    The key directories are `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, in this order. With no key, a --keys-dir makes the command read `trusted.<type>`, `revoked.<type>`, and the files in `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, and check a signed delta with each engine that has a trusted key. If one engine finds a signature, the command skips each engine that finds none. A revoked key of one directory applies to the keys of each directory. An ed25519 file has one base64 key per line, and an spki file has PEM `PUBLIC KEY` blocks. The option can occur more than once. An empty value names the working directory. The command refuses this option with a KEY-ID or a --keys-file.

[`--x509-ca-file FILE`]{#ostrya-static-delta-1-apply-offline-opt-x509-ca-file}
:   Trust the X.509 anchors of FILE for the spki signatures that carry a certificate chain.

    FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of a key type of the spki engine. A signature is valid when its chain in the detached-metadata key `ostrya.x509.chains` reaches an anchor, the leaf certificate holds the EKU of --x509-eku, and an identity of --x509-identity matches a SAN of the leaf certificate. The option is a key source. A signed superblock must then verify with the admission check: each certificate of the path is valid at the system time, and only the anchors that are valid at that time take part. The option is a key of the spki engine: it takes its engine from the nearest --sign-type before it, which must be `spki`, and it puts the run in the mode of a KEY-ID, so the run reads no key directory. The option needs --x509-identity, and can occur more than once. FILE is a regular file of at most 1 MiB. The check of a chain reads the X.509 CRLs of the payload, of the CRL cache of the repository, and of `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and `/usr/share/ostree`. The command writes the CRLs that the check selects to the CRL cache, also when the check fails. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--x509-identity IDENTITY`]{#ostrya-static-delta-1-apply-offline-opt-x509-identity}
:   An identity that the leaf certificate of an X.509 chain matches.

    The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match a SAN of the leaf certificate byte for byte, and `*`, which turns the identity check off and is valid alone. The option can occur more than once, and a chain passes when one identity matches. In a run with no key, the option makes the run read the X.509 anchors of the key directories, `trusted.x509` and the files of `trusted.x509.d/`, and their CRLs, `crl.x509` and the files of `crl.x509.d/`, and the command refuses it when no directory holds an anchor, or when the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--x509-eku OID`]{#ostrya-static-delta-1-apply-offline-opt-x509-eku}
:   The EKU that the leaf certificate of an X.509 chain holds, an OID in dotted form.

    The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate certificate with an EKU extension also holds it. The command refuses the option with no --x509-ca-file and no --x509-identity. In a run with no key, the command refuses the option if the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. This option is an extension of ostrya.

### static-delta generate {#ostrya-static-delta-1-generate}

Generate a static delta and print what it is generated from and to.

The command prints `Generating static delta:` and the `From:` and `To:` commits before it writes a file. Without --output-dir or --filename, the delta goes into the `deltas/` tree of the repository. With --sign or --keys-file, the command signs the superblock.

```text
ostrya static-delta generate [OPTIONS] [TO]
```

Arguments:

[`TO`]{#ostrya-static-delta-1-generate-arg-to}
:   The target revision, if --to is absent.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

Options:

[`--from REV`]{#ostrya-static-delta-1-generate-opt-from}
:   Create the delta from revision REV.

    With neither --from nor --empty, the source is the parent of TO. The command refuses --from together with --empty. REV can be a revision chain, as the REV of `ostrya rev-parse` states.

[`--empty`]{#ostrya-static-delta-1-generate-opt-empty}
:   Create the delta from scratch, with no source commit.

[`--to REV`]{#ostrya-static-delta-1-generate-opt-to}
:   Create the delta to revision REV.

    This option wins over the positional TO. With neither, the command refuses the run. REV can be a revision chain, as the REV of `ostrya rev-parse` states.

[`-n, --if-not-exists`]{#ostrya-static-delta-1-generate-opt-if-not-exists}
:   Generate only if the repository has no superblock for the delta.

    If the superblock exists, the command prints `Delta <name> already exists.` and exits 0. The check reads the `deltas/` tree of the repository, also with --output-dir or --filename.

[`--filename PATH`]{#ostrya-static-delta-1-generate-opt-filename}
:   Write the superblock to PATH and the parts to the directory of PATH.

    The command does not create the directory. It refuses a PATH that names a directory, or whose last component is empty, `.`, `..`, or a part file name such as `0`. This option conflicts with --output-dir.

[`--min-fallback-size MB`]{#ostrya-static-delta-1-generate-opt-min-fallback-size}
:   Send an object of this many decimal megabytes or more as a fallback.

    The size is the size of the uncompressed stream of the object: the file header and the content. A loose fallback goes outside the parts, and the receiver fetches it whole. The value is a whole number. A value of `0` turns fallbacks off for content objects. Default: 4.

[`--max-bsdiff-size MB`]{#ostrya-static-delta-1-generate-opt-max-bsdiff-size}
:   The largest content size, in decimal megabytes, for a bspatch stream.

    A fixed limit of 64 KiB also applies, and the smaller limit decides. Both limits apply to the source object and to the target object. Default: 64.

[`--max-chunk-size MB`]{#ostrya-static-delta-1-generate-opt-max-chunk-size}
:   Close a part before its payload passes this many decimal megabytes.

    A part that holds one large object can pass this size. The command refuses a value of `0`. Default: 32.

[`--disable-bsdiff`]{#ostrya-static-delta-1-generate-opt-disable-bsdiff}
:   Emit no bspatch stream.

    The command splices the content that chunking cannot express.

[`--timestamp TIMESTAMP`]{#ostrya-static-delta-1-generate-opt-timestamp}
:   Set the superblock timestamp, in seconds since the Unix epoch.

    A fixed value makes the output reproducible. Without this option, the command uses the current time.

[`--output-dir OUTPUT_DIR`]{#ostrya-static-delta-1-generate-opt-output-dir}
:   Write the files of the delta to this directory.

    Without this option, the files go to `deltas/` of the repository. The command creates the directory if it is absent. The other content of the directory does not change, so part files of an earlier, longer delta stay.

[`--sign SIGN`]{#ostrya-static-delta-1-generate-opt-sign}
:   Sign the generated delta with this key.

    The option can occur more than once. The --sign-type before the key selects its engine. The key is a base64 secret key for ed25519 and spki, and a KEY-ID for gpg, as for `ostrya sign`. An spki secret key is a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key, and its base64 can hold line breaks.

[`-s, --sign-type NAME`]{#ostrya-static-delta-1-generate-opt-sign-type}
:   The signature engine of the --sign and --keys-file keys after it.

    The names are `ed25519`, `spki`, and `gpg`, and the command refuses any other name. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type.

[`--keys-file KEYS_FILE`]{#ostrya-static-delta-1-generate-opt-keys-file}
:   Read signing keys from a file.

    For ed25519, the file has base64 secret keys, one per line, as for `ostrya sign`. For spki, each line is the base64 of one secret key: a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key. A line ends at LF or CRLF, and the last line can have no line end. The command refuses an empty spki file, an empty line, and a line with white space. Each key adds one signature. The --sign-type before the file selects its engine. The option can occur more than once, and the command reads every file. The gpg engine refuses this option.

[`--x509-chain FILE`]{#ostrya-static-delta-1-generate-opt-x509-chain}
:   Attach the X.509 certificate chain of FILE to the spki signatures of the run.

    FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates. The key of the leaf certificate must be the key of an spki secret key of the run. Each signature of that key carries the chain in the detached-metadata key `ostrya.x509.chains`. The command does not append a chain that the array already holds. The option can occur more than once, and does not take the engine of a --sign-type. FILE is a regular file of at most 1 MiB, with at most 8 certificates of at most 64 KiB each, and the array holds at most 16 chains. The command validates no chain. It refuses a chain whose leaf key is not the key of an spki secret key of the run, and it then writes nothing. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--x509-crl FILE`]{#ostrya-static-delta-1-generate-opt-x509-crl}
:   Attach the X.509 CRLs of FILE to the spki signatures of the run.

    FILE holds PEM `X509 CRL` blocks. Each spki signature of the run carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The command does not append a CRL that the array already holds. The option can occur more than once. FILE is a regular file of at most 1.5 MiB, with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs. The command checks no signature of a CRL. It refuses the option in a run with no spki secret key. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--gpg-homedir GPG_HOMEDIR`]{#ostrya-static-delta-1-generate-opt-gpg-homedir}
:   The GnuPG home directory where gpg resolves signing keys.

    Only the gpg engine reads it.

[`--reindex`]{#ostrya-static-delta-1-generate-opt-reindex}
:   Rebuild the index cache after the delta is generated.

    The rebuild covers the deltas under the `deltas/` tree of the repository, so the command refuses this switch with --output-dir or --filename.

[`--inline`]{#ostrya-static-delta-1-generate-opt-inline}
:   Carry the parts in the superblock and write no part file.

    The parts count toward the superblock limit of 128 MiB. If the superblock passes this limit, the command fails before it writes the superblock.

[`--set-endianness ENDIAN`]{#ostrya-static-delta-1-generate-opt-set-endianness}
:   The byte order of the superblock size fields: `l` or `B`.

    `l` is little-endian, and `B` is big-endian. Without this option, the byte order is the host order. The command refuses any other value. If the option occurs more than once, the last value wins.

[`--swap-endianness`]{#ostrya-static-delta-1-generate-opt-swap-endianness}
:   Swap the byte order from the host order, or from --set-endianness.

### static-delta reindex {#ostrya-static-delta-1-reindex}

Rebuild the `delta-indexes/` cache from the existing deltas.

Each target commit gets one index file. The file lists each delta to that target with the SHA-256 of its superblock. The command removes the index file of a target that has no delta. With `--to`, the command rebuilds the index of one target alone.

```text
ostrya static-delta reindex [OPTIONS]
```

Options:

[`--to REV`]{#ostrya-static-delta-1-reindex-opt-to}
:   Rewrite or remove only the index of the target REV.

    REV is a full lowercase commit checksum. If no delta to REV exists, the command removes the index file of REV. The other index files do not change. If the option occurs more than once, the last value wins.

### static-delta show {#ostrya-static-delta-1-show}

Print the superblock fields of a delta and what each part holds.

The command prints the signed state, the source and target commits, the byte order, the timestamp, and the fallback objects. Then it prints the statistics of each part and the total sizes.

```text
ostrya static-delta show [OPTIONS] [DELTA]
```

Arguments:

[`DELTA`]{#ostrya-static-delta-1-show-arg-delta}
:   A delta name, or the path of a superblock file.

    A delta name is `TO` or `FROM-TO` in full lowercase hex. An argument with a `/` is a path. For a path, the command reads the parts from the directory of the superblock.

### static-delta delete {#ostrya-static-delta-1-delete}

Remove a static delta: its entry under `deltas/` and everything in it.

The `delta-indexes/` cache and `summary` do not change, so they can still name the delta. `ostrya static-delta reindex` and `ostrya summary -u` update them.

```text
ostrya static-delta delete [OPTIONS] [DELTA]
```

Arguments:

[`DELTA`]{#ostrya-static-delta-1-delete-arg-delta}
:   A delta name, `TO` or `FROM-TO` in full lowercase hex.

    The command reads a path as a name and refuses it.

### static-delta indexes {#ostrya-static-delta-1-indexes}

List the targets that the `delta-indexes/` cache has an index for.

The command prints one checksum on each line, in sorted order. If the cache has no index, the command prints `(No static deltas indexes)`. The command reads no delta, so it lists a target also if no delta to it exists.

```text
ostrya static-delta indexes [OPTIONS]
```

### static-delta verify {#ostrya-static-delta-1-verify}

Verify the superblock signatures of a static delta.

The command verifies with one verifier for each engine. If each engine has a valid signature, the command prints `Verification OK` one time. After the keys load, each failure prints `Verification fails` on standard output and an error on standard error, and the command exits with status 1. The first engine that fails gives the error. An unsigned delta is a failure. Without --keys-file or a KEY-ID, the command reads the key directories `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, and verifies with each engine that has a trusted key in them. Without a --sign-type, if one of these engines finds a signature, the command skips each engine that finds none.

```text
ostrya static-delta verify [OPTIONS] [DELTA] [KEY_ID]...
```

Arguments:

[`DELTA`]{#ostrya-static-delta-1-verify-arg-delta}
:   A delta name, or the path of a superblock file. Required.

    A delta name is `TO` or `FROM-TO` in full lowercase hex. An argument with a `/` is a path. The command reads only the superblock.

[`KEY_ID...`]{#ostrya-static-delta-1-verify-arg-key_id}
:   Trusted public keys in base64.

    The --sign-type before a key selects its engine. An ed25519 key must decode to 32 bytes. An spki key is a SubjectPublicKeyInfo DER, and its base64 can hold line breaks.

Options:

[`--sign-type NAME`]{#ostrya-static-delta-1-verify-opt-sign-type}
:   The signature engine of the KEY-ID and --keys-file keys after it: `ed25519` or `spki`.

    The command refuses any other name, `gpg` included. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once. With a key on the command line, each occurrence needs a key of its own: a key after it and before the next --sign-type. With no key, each --sign-type selects its engine, and the command verifies with the selected engines alone. Each selected engine must then have a valid signature.

[`--keys-file PATH`]{#ostrya-static-delta-1-verify-opt-keys-file}
:   Read public keys from a file.

    The --sign-type before the file selects its engine. For ed25519, the file has one base64 key per line. For spki, it has PEM `PUBLIC KEY` blocks. The command reads the last file of each engine. With this option or a KEY-ID, the command reads no key directory, and refuses --keys-dir. The path must name a regular file of 1 MiB or less. The command takes an empty value as given, and refuses it because it is not a regular file.

[`--keys-dir PATH`]{#ostrya-static-delta-1-verify-opt-keys-dir}
:   Add a directory to the key directories.

    The key directories are `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, in this order. With no key, the command reads `trusted.<type>`, `revoked.<type>`, and the files in `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, and verifies with each engine that has a trusted key. Without a --sign-type, if one engine finds a signature, the command skips each engine that finds none. A revoked key of one directory applies to the keys of each directory. An ed25519 file has one base64 key per line, and an spki file has PEM `PUBLIC KEY` blocks. The option can occur more than once. An empty value names the working directory. The command refuses this option with a KEY-ID or a --keys-file.

[`--x509-ca-file FILE`]{#ostrya-static-delta-1-verify-opt-x509-ca-file}
:   Trust the X.509 anchors of FILE for the spki signatures that carry a certificate chain.

    FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of a key type of the spki engine. A signature is valid when its chain in the detached-metadata key `ostrya.x509.chains` reaches an anchor, the leaf certificate holds the EKU of --x509-eku, and an identity of --x509-identity matches a SAN of the leaf certificate. The check time is the `notBefore` of the leaf certificate, and each anchor takes part, an expired anchor too. A certificate of the path that the system clock finds expired or not valid yet gives a warning on standard error. The option is a key of the spki engine: it takes its engine from the nearest --sign-type before it, which must be `spki`, and it puts the run in the mode of a KEY-ID, so the run reads no key directory. The option needs --x509-identity, and can occur more than once. FILE is a regular file of at most 1 MiB. The check of a chain reads the X.509 CRLs of the payload, of the CRL cache of the repository, and of `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and `/usr/share/ostree`. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--x509-identity IDENTITY`]{#ostrya-static-delta-1-verify-opt-x509-identity}
:   An identity that the leaf certificate of an X.509 chain matches.

    The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match a SAN of the leaf certificate byte for byte, and `*`, which turns the identity check off and is valid alone. The option can occur more than once, and a chain passes when one identity matches. In a run with no key, the option makes the run read the X.509 anchors of the key directories, `trusted.x509` and the files of `trusted.x509.d/`, and their CRLs, `crl.x509` and the files of `crl.x509.d/`, and the command refuses it when no directory holds an anchor, or when the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. This option is an extension of ostrya.

[`--x509-eku OID`]{#ostrya-static-delta-1-verify-opt-x509-eku}
:   The EKU that the leaf certificate of an X.509 chain holds, an OID in dotted form.

    The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate certificate with an EKU extension also holds it. The command refuses the option with no --x509-ca-file and no --x509-identity. In a run with no key, the command refuses the option if the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. This option is an extension of ostrya.

## See also {#ostrya-static-delta-1-see-also}

[ostrya(1)](ostrya.1.md)
