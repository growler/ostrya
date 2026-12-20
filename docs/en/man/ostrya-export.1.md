# ostrya-export(1) {#ostrya-export-1}

## Name {#ostrya-export-1-name}

ostrya-export -- Write the tree of a commit as a tar stream, to stdout or to --output

## Synopsis {#ostrya-export-1-synopsis}

```text
ostrya export [OPTIONS] [COMMIT]
```

## Description {#ostrya-export-1-description}

Write the tree of a commit as a tar stream, to stdout or to --output.

The stream holds the files of the tree and no ostree objects. The root directory is the member `./`, and the other member names are relative paths. Ownership is numeric, and each timestamp is the commit timestamp. The extended attributes are `SCHILY.xattr.*` records, which --no-xattrs removes. The first regular file of a content object goes into the stream in full, and each later file of that object is a tar hardlink to it.

## Arguments {#ostrya-export-1-arguments}

[`COMMIT`]{#ostrya-export-1-arg-commit}
:   The commit to export (a checksum or a ref). Required.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

## Options {#ostrya-export-1-options}

[`--no-xattrs`]{#ostrya-export-1-opt-no-xattrs}
:   Emit no extended attributes.

[`--subpath PATH`]{#ostrya-export-1-opt-subpath}
:   Export only this directory of the commit, as the archive root.

    PATH must name a directory. A file, a symlink, or a path that names nothing is an error. If the option occurs more than once, the last value wins.

[`--prefix PATH`]{#ostrya-export-1-opt-prefix}
:   Put PATH in front of every member pathname.

    The command adds no separator after PATH, so a PATH that acts as a directory must end in `/`. The name of the root member is PATH with a `/` added if PATH does not end in one. The target of a symlink gets no prefix. If the option occurs more than once, the last value wins.

[`-o, --output PATH`]{#ostrya-export-1-opt-output}
:   Write the archive to PATH, and not to standard output.

    The command opens PATH before it resolves the commit. An existing file is truncated in place, and keeps its inode and its mode. A new file gets mode 0666, reduced by the umask. If the export fails after the open, PATH stays truncated. If the option occurs more than once, the last value wins.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-export-1-see-also}

[ostrya(1)](ostrya.1.md)
