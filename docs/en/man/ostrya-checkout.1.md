# ostrya-checkout(1) {#ostrya-checkout-1}

## Name {#ostrya-checkout-1-name}

ostrya-checkout -- Check a commit out onto the file system, or write its composefs image

## Synopsis {#ostrya-checkout-1-synopsis}

```text
ostrya checkout [OPTIONS] <COMMIT> [DESTINATION]
```

## Description {#ostrya-checkout-1-description}

Check a commit out onto the file system, or write its composefs image.

The command writes the tree of COMMIT into DESTINATION. It applies the owner, the mode, and the extended attributes that the commit records. On macOS, it does not apply `com.apple.provenance`, and each entry keeps the value of the kernel. -U applies no owner and no extended attributes. A regular file is a hardlink to its loose object if the repository mode and the checkout mode permit it. Otherwise it is a copy. Without a union option, an existing entry at the path of a tree entry is an error.

\--composefs and --composefs-noverity write one EROFS image file at DESTINATION, and no tree. --from-stdin and --from-file read a stream of (REFSPEC, SUBPATH) pairs, and check out each pair into one destination. The command prints nothing.

## Arguments {#ostrya-checkout-1-arguments}

[`COMMIT`]{#ostrya-checkout-1-arg-commit}
:   The commit to check out (a checksum or a ref).

    A revision chain is also valid, as the REV of `ostrya rev-parse` states. With --from-stdin or --from-file, this positional is the destination, and each revision comes from the record stream.

[`DESTINATION`]{#ostrya-checkout-1-arg-destination}
:   The destination directory, or the image file with --composefs.

    The parent directory of the destination must exist. With --from-stdin or --from-file, the first positional is the destination, and the command ignores this one.

## Options {#ostrya-checkout-1-options}

[`-H, --require-hardlinks`]{#ostrya-checkout-1-opt-require-hardlinks}
:   Refuse each entry that the checkout must copy.

    Without this switch, the checkout falls back to a copy. A regular file of non-zero length needs a copy in an `archive` repository, in a `bare` repository under -U, and in a `bare-user` repository without -U. A symlink is refused in an `archive` repository, and in a `bare` repository under -U. A directory and a zero-length file never need a copy. The checkout also refuses a destination directory on a different file system than the repository. The refusal comes at the entry, so the entries that the checkout wrote before it stay in the destination.

[`-C, --force-copy`]{#ostrya-checkout-1-opt-force-copy}
:   Copy every object, and make no hardlink.

    Outside an `archive` repository, a copy first tries a reflink of the loose object: `FICLONE` on Linux, and an `fclonefileat` clone on macOS. The copy writes the bytes when the file system cannot reflink, when the destination is on another volume, or, on macOS, when the object is immutable or append-only. Other errors fail the copy. This switch conflicts with -H/--require-hardlinks.

[`-M, --bareuseronly-dirs`]{#ostrya-checkout-1-opt-bareuseronly-dirs}
:   Reduce every directory that the checkout creates to `mode & 0775`.

    A directory that the checkout reuses under a union option keeps its own mode. The switch has no effect on regular files and symlinks.

[`--disable-cache`]{#ostrya-checkout-1-opt-disable-cache}
:   Do not update or use the uncompressed object cache (no effect).

    ostrya keeps no such cache, so this switch has no effect on the destination.

[`-U, --user-mode`]{#ostrya-checkout-1-opt-user-mode}
:   Do not change file ownership or initialize extended attributes.

    A regular file that the checkout copies loses its setuid and setgid bits, and keeps its sticky bit. A hardlinked file keeps the mode of the object inode. A directory keeps all its mode bits. In a `bare-user` repository, this switch lets the checkout hardlink regular files. A `bare-user-only` repository always gets this checkout mode.

[`--subpath PATH`]{#ostrya-checkout-1-opt-subpath}
:   Check out only this path of the commit.

    If PATH names a directory, the destination root gets the metadata of that directory. If PATH names a file or a symlink, the checkout creates the destination directory and puts the entry in it under its own name. If PATH names nothing and --allow-noent is not given, the command fails. With --from-stdin or --from-file, the command ignores this option, and each record gives the subpath. A composefs image always holds the full commit tree.

[`--union`]{#ostrya-checkout-1-opt-union}
:   Keep existing directories, overwrite existing files, add new entries.

    An existing entry that the tree does not hold stays in place. An existing directory where the tree holds a file or a symlink is an error, and so is an existing regular file where the tree holds a directory. With --whiteouts, the checkout removes such an entry and writes the tree entry in its place. Without a union option, an existing entry at the path of a tree entry is an error. If the command line holds two union options, the command fails.

    On macOS, each union option first compares the name of an existing entry with the name of the tree entry, byte for byte. APFS by default does not tell apart names that differ only in letter case or in Unicode normalization. On such a file system, the tree entry `Aa` can find the existing entry `aa`. A different name is an error, and the checkout does not change the existing entry. The message starts with `checkout:`, names the path of the tree entry, and names the existing entry when the checkout can read its name. The entries that the checkout wrote before the error stay. The check also applies to the entry that a `.wh.<name>` marker of --whiteouts removes. It does not apply to DESTINATION. The check reads the names of the directory that holds the existing entry, so the checkout needs read permission on such a directory.

[`--union-add`]{#ostrya-checkout-1-opt-union-add}
:   Keep every existing entry, and add only the entries that do not exist.

    On macOS, the name check of --union applies first. An existing entry whose name is not the name of the tree entry, byte for byte, is an error.

[`--union-identical`]{#ostrya-checkout-1-opt-union-identical}
:   Add new entries, and keep an existing entry that matches the tree.

    An existing entry that does not match is an error. A regular file matches if it is the inode of the loose object. It also matches if it has the file object checksum and the permission bits of the object. A symlink matches if its target is the same. An existing directory stays with no comparison. This switch requires `-H/--require-hardlinks`.

    On macOS, the name check of --union applies before the comparison.

[`--whiteouts`]{#ostrya-checkout-1-opt-whiteouts}
:   Process Docker-style whiteout entries.

    A `.wh.<name>` entry removes `<name>` from the destination, and a `.wh..wh..opq` entry clears the destination directory. The checkout writes neither marker. Only a regular-file entry acts as a marker. A marker named `.wh.` alone is an error. With --union, this switch also lets the checkout replace an existing entry of a different type.

[`--process-passthrough-whiteouts`]{#ostrya-checkout-1-opt-process-passthrough-whiteouts}
:   Turn a `.ostree-wh.<name>` entry into an overlayfs whiteout.

    The whiteout is a character device 0:0 at `<name>`, with the permission bits of the marker. The checkout does not write the marker under its own name. A marker named `.ostree-wh.` alone is an error.

    macOS has no overlayfs whiteout device. On macOS the command refuses this switch before it writes an entry: it prints `error: unsupported: process_passthrough_whiteouts: macOS has no overlayfs whiteout device` and exits 1. With --composefs, the command refuses this switch on each platform as incompatible with --composefs.

[`--allow-noent`]{#ostrya-checkout-1-opt-allow-noent}
:   If `--subpath` names nothing, write nothing and exit 0.

    With --from-stdin or --from-file, the switch applies to the subpath of each record, and the stream continues. A subpath through an entry that is not a directory is still an error.

[`--composefs`]{#ostrya-checkout-1-opt-composefs}
:   Write the composefs EROFS image of the commit to the destination.

    The destination is the image file, and the checkout writes no tree. The image holds the fs-verity digest of each backed file, unless --composefs-noverity is given. The command writes a temporary file in the directory of the destination. Then it renames the file over the destination, at mode 0644. If the export fails, an existing destination stays as it was.

    `--subpath` has no effect on the image. With --from-stdin or --from-file, each record writes the image of its revision to the destination. The command refuses this switch together with --whiteouts, --process-passthrough-whiteouts, --skip-list, -H, -C, -M, or --disable-cache.

[`--composefs-noverity`]{#ostrya-checkout-1-opt-composefs-noverity}
:   Write the composefs EROFS image with no fs-verity digest in it.

    The two composefs switches are independent, and this switch applies in any position. This switch also writes the image without --composefs. The other rules of --composefs apply.

[`--from-stdin`]{#ostrya-checkout-1-opt-from-stdin}
:   Read NUL-separated (REFSPEC, SUBPATH) records from standard input.

    The command checks out each pair into the destination that the first positional names, and ignores the second positional and --subpath. An empty REFSPEC record ends the stream. A REFSPEC with no record after it names the whole tree. Each pair writes with the overwrite mode of the command line, so the pairs layer under --union. If a pair fails, the run stops, and the pairs before it stay written. The command refuses a stream larger than 128 MiB. A REFSPEC can be a revision chain, as the REV of `ostrya rev-parse` states.

[`--from-file FILE`]{#ostrya-checkout-1-opt-from-file}
:   Read NUL-separated (REFSPEC, SUBPATH) records from FILE.

    The records have the format of --from-stdin. If the option occurs more than once, the last value wins. --from-stdin wins over this option in any command-line order. The command refuses a file larger than 128 MiB.

[`--fsync POLICY`]{#ostrya-checkout-1-opt-fsync}
:   Specify how to invoke fsync() with a boolean word.

    POLICY is `true`, `yes`, `1`, `false`, `no`, or `0`. The letter case does not matter. The policy starts from `[core] fsync` of the repository configuration, which is on if the key is absent. `false` turns fsync off. `true` keeps the configured policy, so a repository with `[core] fsync=false` syncs nothing. With fsync on, the checkout syncs each directory and each new regular file. The command reads POLICY before it opens the repository, and refuses any other word.

[`--skip-list FILE`]{#ostrya-checkout-1-opt-skip-list}
:   Prune each tree path that FILE names, one path per line.

    Each path starts with `/` at the checkout root, which is the `--subpath` root if one is given. Write a directory with a trailing slash. A directory matches only in that form. The path `/` prunes the whole tree. Blank lines are ignored, and the command reports no path that matches nothing. If the option occurs more than once, the last value wins. The command refuses a file larger than 128 MiB, and a file that is not UTF-8 or holds a NUL byte.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-checkout-1-see-also}

[ostrya(1)](ostrya.1.md)
