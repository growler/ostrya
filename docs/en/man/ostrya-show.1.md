# ostrya-show(1) {#ostrya-show-1}

## Name {#ostrya-show-1-name}

ostrya-show -- Print the report of an object, or one part of its commit metadata

## Synopsis {#ostrya-show-1-synopsis}

```text
ostrya show [OPTIONS] [OBJECT]
```

## Description {#ostrya-show-1-description}

Print the report of an object, or one part of its commit metadata.

For a commit, a dirtree, or a dirmeta, the command prints the object type and the checksum. A commit then gets its report: the parent, the content checksum, the date in UTC, the `version` metadata key if present, the subject, and the body. The GPG signatures of the commit follow, if it has any. For a file object, the command prints its header: the file type, the size or the symlink target, the mode, the owner, and the extended attributes.

The report options exclude each other. If the command line holds more than one, the first in this order wins: --print-detached-metadata-key, --print-metadata-key, --list-detached-metadata-keys, --list-metadata-keys, --print-related, --print-variant-type, and --print-sizes.

## Arguments {#ostrya-show-1-arguments}

[`OBJECT`]{#ostrya-show-1-arg-object}
:   The object to report: a revision or an object checksum. Required.

    A full checksum can name a metadata object or a file object. The command looks for a commit, a dirtree, a dirmeta, and a file object, in that order. A revision chain is also valid, as the REV of `ostrya rev-parse` states. With --print-variant-type, OBJECT is a file name.

## Options {#ostrya-show-1-options}

[`--print-related`]{#ostrya-show-1-opt-print-related}
:   Show the "related" commits.

    The command prints one `<name> <checksum>` line for each attachment of the commit, the entries of field 2 of the commit object, in the stored order. An empty field prints nothing.

[`--print-variant-type TYPE`]{#ostrya-show-1-opt-print-variant-type}
:   Read OBJECT as a file that holds a value of this GVariant type.

    The command prints the value in the GVariant text form, with the byte order of its numbers converted. -B has no effect here. The command refuses a file larger than 16 MiB.

[`--list-metadata-keys`]{#ostrya-show-1-opt-list-metadata-keys}
:   List the metadata keys of the commit, one on each line, sorted.

[`--print-metadata-key KEY`]{#ostrya-show-1-opt-print-metadata-key}
:   Print the value of one metadata key.

    The value prints in the GVariant text form. A key that the commit metadata does not hold is an error.

[`--print-hex`]{#ostrya-show-1-opt-print-hex}
:   Print a byte-array key value as an unquoted hexadecimal string.

    This switch applies to --print-metadata-key and --print-detached-metadata-key. The hex digits are lowercase. A value of another type ignores the switch.

[`--list-detached-metadata-keys`]{#ostrya-show-1-opt-list-detached-metadata-keys}
:   List the detached metadata keys of the commit, one on each line, sorted.

    A commit with no detached metadata is an error.

[`--print-detached-metadata-key KEY`]{#ostrya-show-1-opt-print-detached-metadata-key}
:   Print the value of one detached metadata key.

    The value prints in the GVariant text form. A commit with no detached metadata is an error, and so is a key that it does not hold.

[`--print-sizes`]{#ostrya-show-1-opt-print-sizes}
:   Print the sizes that the `ostree.sizes` metadata of the commit records.

    The command prints the compressed size, the unpacked size, and the object count. Each is a needed/total pair. The needed values cover the objects that the local store does not hold. A commit with no `ostree.sizes` key is an error.

[`--raw`]{#ostrya-show-1-opt-raw}
:   Show the raw variant data.

    The command prints the value of the object in the GVariant text form, after the type line. For a commit, the commit report does not follow. For a file object, this switch has no effect.

[`-B, --no-byteswap`]{#ostrya-show-1-opt-no-byteswap}
:   Do not convert the variant data from big endian.

    The command prints the raw variant as stored. For a commit, the report of the commit follows it, also with --raw. The switch also applies to the values of --print-metadata-key and --print-detached-metadata-key.

[`--gpg-homedir HOMEDIR`]{#ostrya-show-1-opt-gpg-homedir}
:   The GPG home directory that holds the keyrings.

    The command reads each `*.gpg` file in HOMEDIR as a keyring, together with the `gpgkeys.gpg` file of the repository. It uses these keyrings to verify the GPG signatures in the commit report. --gpg-verify-remote wins over this option.

[`--gpg-verify-remote REMOTE`]{#ostrya-show-1-opt-gpg-verify-remote}
:   Use the GPG configuration of this remote to verify signatures.

    The keyrings are `<remote>.trustedkeys.gpg` in the repository, or, when that file is absent, in the remotes directory of the repository, and each `gpgkeypath` entry of the remote. When neither `<remote>.trustedkeys.gpg` exists, the global trusted keyrings take part too. The global keyrings are the files whose names end in `.gpg` in the directory that `OSTREE_GPG_HOME` names, or in `/usr/share/ostree/trusted.gpg.d/`. Each keyring of the remote and each global keyring must be a binary OpenPGP keyring. The command refuses a remote that has no section in the config.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-show-1-see-also}

[ostrya(1)](ostrya.1.md)
