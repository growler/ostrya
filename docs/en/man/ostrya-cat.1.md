# ostrya-cat(1) {#ostrya-cat-1}

## Name {#ostrya-cat-1-name}

ostrya-cat -- Write the content of files of a commit to stdout

## Synopsis {#ostrya-cat-1-synopsis}

```text
ostrya cat [OPTIONS] [COMMIT] [PATH]...
```

## Description {#ostrya-cat-1-description}

Write the content of files of a commit to stdout.

The command writes the bytes of each PATH in order, with no separator. It follows a symlink in the last component of a PATH. A directory, or a PATH that names nothing, is an error.

## Arguments {#ostrya-cat-1-arguments}

[`COMMIT`]{#ostrya-cat-1-arg-commit}
:   The commit to read (a checksum or a ref).

    COMMIT and at least one PATH are required. A revision chain is also valid, as the REV of `ostrya rev-parse` states.

[`PATH...`]{#ostrya-cat-1-arg-path}
:   The paths to write, in order. A leading `/` is optional.

    Each PATH must name a regular file, or a symlink that leads to one. The command follows a symlink in the last component, up to 256 links. A symlink in another component is an error. A `.` or `..` component names nothing. The command stops at the first PATH that fails, and the content of the paths before it stays written.

## Options {#ostrya-cat-1-options}

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-cat-1-see-also}

[ostrya(1)](ostrya.1.md)
