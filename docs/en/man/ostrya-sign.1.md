# ostrya-sign(1) {#ostrya-sign-1}

## Name {#ostrya-sign-1-name}

ostrya-sign -- Add or verify signatures on a commit

## Synopsis {#ostrya-sign-1-synopsis}

```text
ostrya sign [OPTIONS] [COMMIT] [KEY_ID]...
```

## Description {#ostrya-sign-1-description}

Add or verify signatures on a commit.

The signatures are in the detached metadata of the commit. Without --verify, the command signs the commit once for each key and prints nothing. Each key takes the engine of the --sign-type before it. With --verify, it verifies with one verifier for each engine, prints one line for each signature and a verdict for each engine, and exits 1 if an engine has no valid signature. A verify with no key and no --remote reads the key directories `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, and the GPG system trust. The command has no option that removes a signature.

## Arguments {#ostrya-sign-1-arguments}

[`COMMIT`]{#ostrya-sign-1-arg-commit}
:   The commit to operate on (a checksum or a ref). Required.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

[`KEY_ID...`]{#ostrya-sign-1-arg-key_id}
:   Key identifiers: base64 keys, or gpg key selectors.

    The --sign-type before a KEY-ID selects its engine. For ed25519 and spki, each KEY-ID is a base64 key: a secret key to sign, or a public key to verify. An spki secret key is a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key. An spki public key is a SubjectPublicKeyInfo DER. The base64 of an spki key can hold line breaks. For gpg, each KEY-ID is a signing key that gpg resolves (a fingerprint, key id, or user id). A verify refuses a gpg KEY-ID: a gpg verify reads --keys-file, --remote, or the system trust.

## Options {#ostrya-sign-1-options}

[`--verify`]{#ostrya-sign-1-opt-verify}
:   Verify the signatures of the commit, and add no signature.

    The command verifies with one verifier for each engine of the run. For each engine, it prints one line for each signature, with `good`, `BAD`, or `no public key`. Then it prints `verification OK` or `verification FAILED`. If the commit has no signature for the engine, the command prints `no signatures found`. With more than one engine in the report, a line with the engine name and a colon comes before the lines of each engine. If an engine in the report has no valid signature, the command exits 1.

    With a KEY-ID or a --keys-file, the engines are the engines of these keys. With --remote, the engines are the engines that the config of the remote turns on. With no key and no --remote, the engines are the engines that have a key in the key directories or in the GPG system trust. If one of these engines finds a signature, the command skips each engine that finds none, and prints nothing for it. A --sign-type with no key selects its engine, and the command verifies with the selected engines alone. Each selected engine must then have a valid signature. The command refuses a run with no engine. If the gpg engine is not excluded by a --sign-type, a keyring of the GPG system trust that cannot be read, or that is not a binary OpenPGP keyring, refuses the run.

[`-s, --sign-type NAME`]{#ostrya-sign-1-opt-sign-type}
:   The signature engine of the KEY-ID and --keys-file keys after it.

    The names are `ed25519`, `spki`, and `gpg`. The engine selects the key format and the detached-metadata key that holds the signatures: `ostree.sign.ed25519`, `ostree.sign.spki`, or `ostree.gpgsigs`. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type. A --verify run with no key on the command line takes each --sign-type as a selection of its engine, and each selected engine must have a valid signature.

[`--keys-file PATH`]{#ostrya-sign-1-opt-keys-file}
:   Read keys from a file.

    The --sign-type before the file selects its engine. For ed25519, the file has base64 keys, one per line: secret keys to sign, public keys to verify. For spki, the file holds PEM `PRIVATE KEY` blocks, each a PKCS#8 DER of a P-256, a P-384, an Ed25519, an RSA, an ML-DSA, or an SLH-DSA key, to sign, and PEM `PUBLIC KEY` blocks to verify. Each `PRIVATE KEY` block adds one signature. Signing reads every file. A signing file is a regular file of at most 1 MiB. An ed25519 or spki verify reads the last file of its engine. With this option or a KEY-ID, a verify reads no key directory, and the command refuses --keys-dir.

    For gpg, the file is a binary or armored keyring for verify, and every file is read. A gpg verify refuses a path that names no regular file. A gpg signing run refuses this option.

[`--keys-dir PATH`]{#ostrya-sign-1-opt-keys-dir}
:   Add a directory to the key directories of a verify.

    The key directories are `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, in this order. A verify with no key and no --remote reads `trusted.<type>`, `revoked.<type>`, and the files in `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, for the ed25519 and spki engines. Without a --sign-type, if one engine finds a signature, the verify skips each engine that finds none. A revoked key of one directory applies to the keys of each directory. An ed25519 file has one base64 key per line, and an spki file has PEM `PUBLIC KEY` blocks. The option can occur more than once. An empty value names the working directory. The command refuses this option without --verify, with a KEY-ID or a --keys-file, and with --remote.

[`--gpg-homedir GPG_HOMEDIR`]{#ostrya-sign-1-opt-gpg-homedir}
:   The GnuPG home directory where gpg resolves signing keys.

    Without this option, gpg uses its own resolution. The command refuses it with --verify, and in a signing run where no key and no --sign-type names the gpg engine.

[`--x509-chain FILE`]{#ostrya-sign-1-opt-x509-chain}
:   Attach the X.509 certificate chain of FILE to the spki signatures of the run.

    FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates. The key of the leaf certificate must be the key of an spki secret key of the run. Each signature of that key carries the chain in the detached-metadata key `ostrya.x509.chains`. The command does not append a chain that the array already holds. The option can occur more than once, and does not take the engine of a --sign-type. FILE is a regular file of at most 1 MiB, with at most 8 certificates of at most 64 KiB each, and the array holds at most 16 chains. The command validates no chain. It refuses a chain whose leaf key is not the key of an spki secret key of the run, and it then writes nothing. A build without the spki engine refuses the option. The command refuses the option with --verify. This option is an extension of ostrya.

[`--x509-crl FILE`]{#ostrya-sign-1-opt-x509-crl}
:   Attach the X.509 CRLs of FILE to the spki signatures of the run.

    FILE holds PEM `X509 CRL` blocks. Each spki signature of the run carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The command does not append a CRL that the array already holds. The option can occur more than once. FILE is a regular file of at most 1.5 MiB, with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs. The command checks no signature of a CRL. It refuses the option in a run with no spki secret key. A build without the spki engine refuses the option. The command refuses the option with --verify. This option is an extension of ostrya.

[`--x509-ca-file FILE`]{#ostrya-sign-1-opt-x509-ca-file}
:   Trust the X.509 anchors of FILE for the spki signatures that carry a certificate chain.

    FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of a key type of the spki engine. A signature is valid when its chain in the detached-metadata key `ostrya.x509.chains` reaches an anchor, the leaf certificate holds the EKU of --x509-eku, and an identity of --x509-identity matches a SAN of the leaf certificate. The check time is the `notBefore` of the leaf certificate, and each anchor takes part, an expired anchor too. A certificate of the path that the system clock finds expired or not valid yet gives a warning on standard error. The option is a key of the spki engine: it takes its engine from the nearest --sign-type before it, which must be `spki`, and it puts the run in the mode of a KEY-ID, so the run reads no key directory. The option needs --x509-identity, and can occur more than once. FILE is a regular file of at most 1 MiB. The check of a chain reads the X.509 CRLs of the payload, of the CRL cache of the repository, and of `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and `/usr/share/ostree`. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--x509-identity IDENTITY`]{#ostrya-sign-1-opt-x509-identity}
:   An identity that the leaf certificate of an X.509 chain matches.

    The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match a SAN of the leaf certificate byte for byte, and `*`, which turns the identity check off and is valid alone. The option can occur more than once, and a chain passes when one identity matches. In a run with no key, the option makes the run read the X.509 anchors of the key directories, `trusted.x509` and the files of `trusted.x509.d/`, and their CRLs, `crl.x509` and the files of `crl.x509.d/`, and the command refuses it when no directory holds an anchor, or when the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--x509-eku OID`]{#ostrya-sign-1-opt-x509-eku}
:   The EKU that the leaf certificate of an X.509 chain holds, an OID in dotted form.

    The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate certificate with an EKU extension also holds it. The command refuses the option with no --x509-ca-file and no --x509-identity. In a run with no key, the command refuses the option if the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--remote REMOTE`]{#ostrya-sign-1-opt-remote}
:   Verify with the keys of this remote.

    The engines are the engines that the config of the remote turns on for its commits: `gpg-verify` and `sign-verify`, or the trust group that the key `trust` names. The keys are the keys of the remote alone: `<remote>.trustedkeys.gpg` in the repository, or, when that file is absent, in the remotes directory of the repository, each `gpgkeypath` entry, and the `verification-<type>-key` and `verification-<type>-file` keys, or the keys of the trust group. The `<remote>.trustedkeys.gpg` must be a binary OpenPGP keyring, so the command refuses an armored one. The command reads no global GPG trusted directory and no key directory. A --sign-type selects its engine. The command then reads the keys of the selected engines alone, and refuses an engine that the config does not turn on. The command refuses this option with a KEY-ID, a --keys-file, or a --keys-dir, and without --verify.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-sign-1-see-also}

[ostrya(1)](ostrya.1.md)
