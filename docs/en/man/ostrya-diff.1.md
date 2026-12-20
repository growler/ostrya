# ostrya-diff(1) {#ostrya-diff-1}

## Name {#ostrya-diff-1-name}

ostrya-diff -- Report the paths that changed between two revisions or directories

## Synopsis {#ostrya-diff-1-synopsis}

```text
ostrya diff [OPTIONS] [FROM] [TO]
```

## Description {#ostrya-diff-1-description}

Report the paths that changed between two revisions or directories.

The command prints one line for each changed path: `M`, `D`, or `A`, four spaces, and the path. The modified paths come first, then the deleted paths, then the added paths. An added directory also gives a line for each entry below it. A deleted directory gives one line. A path of a commit side starts with `/`, and a path of a directory side does not.

With --stats, the command prints the object statistics of two commits in place of the path lines. With --stats and --fs-diff, it prints the path lines and then the statistics.

## Arguments {#ostrya-diff-1-arguments}

[`FROM`]{#ostrya-diff-1-arg-from}
:   The first revision or directory. Required.

    An argument that starts with `/` or `./` names a directory. Each other argument names a revision. A revision chain is also valid, as the REV of `ostrya rev-parse` states. If there is no second argument and FROM names a revision, the command resolves FROM to a commit, and compares the parent of that commit against the commit. If there is no second argument and FROM names a directory, the command compares FROM with `^` appended against FROM.

[`TO`]{#ostrya-diff-1-arg-to}
:   The second revision or directory.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

## Options {#ostrya-diff-1-options}

[`--stats`]{#ostrya-diff-1-opt-stats}
:   Print the object counts and the size of the common objects.

    The command reads both arguments as revisions. It prints the object count of each commit, the number of objects that both commits hold, and the size of these common objects on disk. Without --fs-diff, the command prints no path lines.

[`--fs-diff`]{#ostrya-diff-1-opt-fs-diff}
:   Print the file system diff.

    The path lines are the default output. This option is necessary only with --stats, to print the path lines before the statistics.

[`--no-xattrs`]{#ostrya-diff-1-opt-no-xattrs}
:   Do not read the extended attributes of a directory side.

    A commit side keeps the extended attributes of its objects.

[`--owner-uid UID`]{#ostrya-diff-1-opt-owner-uid}
:   Use this user id as the owner of each file of a directory side.

    The option applies only to the second side, and only if that side is a directory. A negative value keeps the user id from the file system. The value is a C integer: decimal, hexadecimal with `0x`, or octal with `0`.

[`--owner-gid GID`]{#ostrya-diff-1-opt-owner-gid}
:   Use this group id as the owner group of each file of a directory side.

    The option applies only to the second side, and only if that side is a directory. A negative value keeps the group id from the file system. The value is a C integer: decimal, hexadecimal with `0x`, or octal with `0`.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-diff-1-see-also}

[ostrya(1)](ostrya.1.md)
