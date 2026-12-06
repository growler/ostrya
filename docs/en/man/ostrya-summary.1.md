# ostrya-summary(1) {#ostrya-summary-1}

## Name {#ostrya-summary-1-name}

ostrya-summary -- Regenerate, sign, or verify the repository summary

## Synopsis {#ostrya-summary-1-synopsis}

```text
ostrya summary [OPTIONS] [KEY_ID]...
```

## Description {#ostrya-summary-1-description}

Regenerate, sign, or verify the repository summary.

With -u, the command writes the root summary `summary`, which holds each ref, and the summary of each auth item of the client groups, from the refs of the repository. It signs each one with the given keys. With -u -c, it writes the summaries of the auth items alone, and leaves `summary` and `summary.sig` as they are. With --verify, it verifies the signatures in `summary.sig`, and --verify takes precedence over -u. Without -u and --verify, a KEY-ID or a --keys-file signs each existing summary. The read options --raw, -v, --list-metadata-keys, and --print-metadata-key print the local summary, or with --auth-group the summary of the item of one client group. If no option gives an action, the command exits 1.

## Arguments {#ostrya-summary-1-arguments}

[`KEY_ID...`]{#ostrya-summary-1-arg-key_id}
:   Signing or verification keys, in the format of `ostrya sign`.

    This is an ostrya extension. The --sign-type before a key selects its engine. With -u, the keys sign each summary after every --sign key. Without -u, they sign each existing summary, and the command then ignores every read option. With --verify, they are the trusted keys, and the command refuses a gpg key.

## Options {#ostrya-summary-1-options}

[`-u, --update`]{#ostrya-summary-1-opt-update}
:   Regenerate the root summary and the summary of each auth item from the refs of the repository.

    The root summary `summary` holds each ref, whatever the client groups. An auth item has a summary when its client group has `summary=true`. With no client group, the `anonymous` item has a summary that holds each ref. The summary of an item holds the refs that the item reads in each namespace. The summary of each item, `anonymous` included, is under `extensions/ostrya/summary/`. The root summary states the mode of the repository. The summary of an item states `archive-z2`, the mode that `ostrya serve` serves. In a mode other than `archive`, the summary of an item names no static delta. The command writes each summary and replaces its signature file. Each summary gets a signature of each --gpg-sign key, each --sign key, and each KEY-ID and --keys-file key, in this order. The command writes the `.access` file of each item last, and removes the files of each item that has no summary.

    The command checks every -m value, every key, and the client groups before the regeneration, so a refusal leaves each summary as it was. For each directory under `refs/mirrors/` whose name is not a collection id, the command writes one `warning:` line to standard error. It prints nothing else. With -c, the command does not write the root summary.

[`-c, --client-groups`]{#ostrya-summary-1-opt-client-groups}
:   With -u, write the summaries of the auth items alone.

    This is an ostrya extension. The command writes and signs the summary of each auth item under `extensions/ostrya/summary/`, and removes the files of each item that has no summary, as -u does. It leaves `summary` and `summary.sig` in the repository root as they are. In a repository with a collection id, it writes no `ostree-metadata` anchor commit. The option needs -u.

[`-v, --view`]{#ostrya-summary-1-opt-view}
:   View a report of the local summary file.

    The report holds each ref, the refs of each collection, and the global metadata. This option takes precedence over --list-metadata-keys and --print-metadata-key. If the repository has no `summary` file, the command exits 1.

[`--raw`]{#ostrya-summary-1-opt-raw}
:   View the local summary file in the GVariant text form.

    This option takes precedence over every other read option.

[`--list-metadata-keys`]{#ostrya-summary-1-opt-list-metadata-keys}
:   List the available metadata keys.

    The command prints the keys of the global metadata, in sorted order.

[`--print-metadata-key KEY`]{#ostrya-summary-1-opt-print-metadata-key}
:   Print the value of one metadata key.

    If the global metadata has no such key, the command exits 1.

[`-m, --add-metadata KEY=VALUE`]{#ostrya-summary-1-opt-add-metadata}
:   Add a metadata field to the summary, as KEY=VALUE.

    VALUE is in the GVariant text form. The option can occur more than once. Only -u reads it. If the summary writes KEY as one of its own entries, the summary keeps its own value. In a mode other than `archive`, the summary of an auth item drops `ostree.static-deltas` and `ostree.summary.indexed-deltas`. A repository with a collection id refuses this option.

[`--sign KEY-ID`]{#ostrya-summary-1-opt-sign}
:   Sign the summary with this key.

    The --sign-type before the key selects its engine. For ed25519 and spki, the key is the base64 of the secret key. An spki secret key is a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key, and its base64 can hold line breaks. For gpg, the key is a selector, as for --gpg-sign. Each occurrence adds one signature. Only -u reads it. --verify refuses it.

[`--gpg-sign KEY-ID`]{#ostrya-summary-1-opt-gpg-sign}
:   Sign the summary with the GPG key that this selector names.

    The option uses the gpg engine, and it is not a key of a --sign-type. Each occurrence adds one signature. Only -u reads it. --verify refuses it.

[`--verify`]{#ostrya-summary-1-opt-verify}
:   Verify the signatures of the summary.

    The command then does not regenerate or sign the summary, also with -u. It verifies with one verifier for each engine of the run, and reads the key sources of `ostrya sign --verify`. With no key, no --remote, and no --sign-type, if one engine finds a signature, the command skips each engine that finds none. For each engine in the report, it prints one line for each signature and then `verification OK` or `verification FAILED`. With more than one engine in the report, a line with the engine name and a colon comes before the lines of each engine. If an engine in the report has no valid signature, the command exits 1.

[`-s, --sign-type NAME`]{#ostrya-summary-1-opt-sign-type}
:   The signature engine of the --sign, KEY-ID, and --keys-file keys after it.

    The names are `ed25519`, `spki`, and `gpg`, and the command refuses any other name. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type. --gpg-sign is not a key of this option. A --verify run with no key on the command line takes each --sign-type as a selection of its engine, and each selected engine must have a valid signature.

[`--last-modified LAST_MODIFIED`]{#ostrya-summary-1-opt-last-modified}
:   Set `ostree.summary.last-modified`, in seconds since the Unix epoch.

    A fixed value makes the output reproducible. Without this option, the command uses the current time. `SOURCE_DATE_EPOCH` does not change this value. Only -u reads it.

[`--metadata-commit-timestamp METADATA_COMMIT_TIMESTAMP`]{#ostrya-summary-1-opt-metadata-commit-timestamp}
:   The timestamp of the collection anchor commit, in Unix epoch seconds.

    The anchor commit is the `ostree-metadata` commit. Without this option, the timestamp is `SOURCE_DATE_EPOCH` if it is set, or else the current time. Only -u without -c reads it, and only a repository with a collection id uses it.

[`--keys-file PATH`]{#ostrya-summary-1-opt-keys-file}
:   Read keys from a file, in the format of `ostrya sign`.

    The --sign-type before the file selects its engine. For spki, a signing file holds PEM `PRIVATE KEY` blocks, and a verify file holds PEM `PUBLIC KEY` blocks. An ed25519 or spki verify reads the last file of its engine. With this option or a KEY-ID, a verify reads no key directory, and the command refuses --keys-dir. A signing run reads every file. A gpg verify reads every file as a keyring, and refuses a path that names no regular file. A gpg signing run refuses this option. Without -u and --verify, the keys sign the existing summary.

[`--x509-chain FILE`]{#ostrya-summary-1-opt-x509-chain}
:   Attach the X.509 certificate chain of FILE to the spki signatures of the run.

    FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates. The key of the leaf certificate must be the key of an spki secret key of the run. Each signature of that key carries the chain in the detached-metadata key `ostrya.x509.chains`. The command does not append a chain that the array already holds. The option can occur more than once, and does not take the engine of a --sign-type. FILE is a regular file of at most 1 MiB, with at most 8 certificates of at most 64 KiB each, and the array holds at most 16 chains. The command validates no chain. It refuses a chain whose leaf key is not the key of an spki secret key of the run, and it then writes nothing. A build without the spki engine refuses the option. The option applies to -u and to a run that signs the existing summary with a KEY-ID or a --keys-file. The command refuses it with --verify and with a read option alone. This option is an extension of ostrya.

[`--x509-crl FILE`]{#ostrya-summary-1-opt-x509-crl}
:   Attach the X.509 CRLs of FILE to the spki signatures of the run.

    FILE holds PEM `X509 CRL` blocks. Each spki signature of the run carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The command does not append a CRL that the array already holds. The option can occur more than once. FILE is a regular file of at most 1.5 MiB, with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs. The command checks no signature of a CRL. It refuses the option in a run with no spki secret key. A build without the spki engine refuses the option. The option applies to -u and to a run that signs the existing summary with a KEY-ID or a --keys-file. The command refuses it with --verify and with a read option alone. This option is an extension of ostrya.

[`--x509-ca-file FILE`]{#ostrya-summary-1-opt-x509-ca-file}
:   Trust the X.509 anchors of FILE for the spki signatures that carry a certificate chain.

    FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of a key type of the spki engine. A signature is valid when its chain in the detached-metadata key `ostrya.x509.chains` reaches an anchor, the leaf certificate holds the EKU of --x509-eku, and an identity of --x509-identity matches a SAN of the leaf certificate. The check time is the `notBefore` of the leaf certificate, and each anchor takes part, an expired anchor too. A certificate of the path that the system clock finds expired or not valid yet gives a warning on standard error. The option is a key of the spki engine: it takes its engine from the nearest --sign-type before it, which must be `spki`, and it puts the run in the mode of a KEY-ID, so the run reads no key directory. The option needs --x509-identity, and can occur more than once. FILE is a regular file of at most 1 MiB. The check of a chain reads the X.509 CRLs of the payload, of the CRL cache of the repository, and of `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and `/usr/share/ostree`. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--x509-identity IDENTITY`]{#ostrya-summary-1-opt-x509-identity}
:   An identity that the leaf certificate of an X.509 chain matches.

    The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match a SAN of the leaf certificate byte for byte, and `*`, which turns the identity check off and is valid alone. The option can occur more than once, and a chain passes when one identity matches. In a run with no key, the option makes the run read the X.509 anchors of the key directories, `trusted.x509` and the files of `trusted.x509.d/`, and their CRLs, `crl.x509` and the files of `crl.x509.d/`, and the command refuses it when no directory holds an anchor, or when the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--x509-eku OID`]{#ostrya-summary-1-opt-x509-eku}
:   The EKU that the leaf certificate of an X.509 chain holds, an OID in dotted form.

    The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate certificate with an EKU extension also holds it. The command refuses the option with no --x509-ca-file and no --x509-identity. In a run with no key, the command refuses the option if the run has --sign-type and no --sign-type selects spki. A build without the spki engine refuses the option. The command refuses the option without --verify, and with --remote. This option is an extension of ostrya.

[`--keys-dir PATH`]{#ostrya-summary-1-opt-keys-dir}
:   Add a directory to the key directories of a verify.

    The key directories are `/etc/ostree`, `/usr/share/ostree`, and each --keys-dir, in this order. A verify with no key and no --remote reads `trusted.<type>`, `revoked.<type>`, and the files in `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, for the ed25519 and spki engines. Without a --sign-type, if one engine finds a signature, the verify skips each engine that finds none. A revoked key of one directory applies to the keys of each directory. An ed25519 file has one base64 key per line, and an spki file has PEM `PUBLIC KEY` blocks. The option can occur more than once. An empty value names the working directory. The command refuses this option without --verify, with a KEY-ID or a --keys-file, and with --remote.

[`--gpg-homedir GPG_HOMEDIR`]{#ostrya-summary-1-opt-gpg-homedir}
:   The GnuPG home directory where gpg resolves signing keys.

    Only the gpg engine reads it: for --gpg-sign, and for --sign and the positional keys under the gpg engine. --verify refuses it.

[`--remote REMOTE`]{#ostrya-summary-1-opt-remote}
:   Verify with the keys of this remote.

    The engines are the engines that the config of the remote turns on for its summary: `gpg-verify-summary` and `sign-verify-summary`. The keys are the keys of the remote alone: `<remote>.trustedkeys.gpg` in the repository, or, when that file is absent, in the remotes directory of the repository, each `gpgkeypath` entry, and the `verification-<type>-key` and `verification-<type>-file` keys. The `<remote>.trustedkeys.gpg` must be a binary OpenPGP keyring, so the command refuses an armored one. The command reads no global GPG trusted directory and no key directory. A --sign-type selects its engine. The command then reads the keys of the selected engines alone, and refuses an engine that the config does not turn on. The command refuses this option without --verify, and with a KEY-ID, a --keys-file, or a --keys-dir.

[`--auth-group NAME`]{#ostrya-summary-1-opt-auth-group}
:   Read the summary of the auth item of the client group NAME.

    This is an ostrya extension. It applies to -v, --raw, --list-metadata-keys, and --print-metadata-key. The command reads the file of the summary of the item, and does not compare its `.access` file with the client groups. In a repository with no client group, NAME is `anonymous`, the implicit group. The command refuses a group that does not exist, a group with `summary=false`, and a group whose `auth` list holds more than one item. It also refuses this option with -u, with --verify, with a signing key, and with no read option.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-summary-1-see-also}

[ostrya(1)](ostrya.1.md)
