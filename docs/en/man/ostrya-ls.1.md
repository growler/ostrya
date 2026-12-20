# ostrya-ls(1) {#ostrya-ls-1}

## Name {#ostrya-ls-1-name}

ostrya-ls -- List the file paths of a commit

## Synopsis {#ostrya-ls-1-synopsis}

```text
ostrya ls [OPTIONS] [COMMIT] [PATH]...
```

## Description {#ostrya-ls-1-description}

List the file paths of a commit.

The command prints one line for each entry: the type and the permission bits, the uid, the gid, the size, and the path. A symlink adds ` -> <target>`. The type is `d` for a directory, `-` for a regular file, and `l` for a symlink. A directory prints its own line, then its files, then its subdirectories, each in name order.

## Arguments {#ostrya-ls-1-arguments}

[`COMMIT`]{#ostrya-ls-1-arg-commit}
:   The commit to list (a checksum or a ref). Required.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

[`PATH...`]{#ostrya-ls-1-arg-path}
:   The paths in the commit to list, in order.

    With no PATH, the command lists the tree root. A leading `/` is optional. A PATH that names a file prints one line. A PATH that names nothing is an error.

## Options {#ostrya-ls-1-options}

[`-d, --dironly`]{#ostrya-ls-1-opt-dironly}
:   Print the line of each directory argument alone, without its entries.

    This switch wins over -R.

[`-R, --recursive`]{#ostrya-ls-1-opt-recursive}
:   Print directories recursively.

    The entries of each subdirectory follow its own line. Without this switch, the command prints one level of entries.

[`-C, --checksum`]{#ostrya-ls-1-opt-checksum}
:   Print the checksum of each entry.

    A file shows its content checksum. A directory shows its dirtree checksum and then its dirmeta checksum.

[`-X, --xattrs`]{#ostrya-ls-1-opt-xattrs}
:   Print the extended attributes of each entry.

    The set prints after the checksums, in the GVariant text form between `{ ` and ` }`.

[`--nul-filenames-only`]{#ostrya-ls-1-opt-nul-filenames-only}
:   Print only the paths, NUL separated.

    Each path ends with a NUL byte, and the output has no newline. This switch wins over -C and -X.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-ls-1-see-also}

[ostrya(1)](ostrya.1.md)
