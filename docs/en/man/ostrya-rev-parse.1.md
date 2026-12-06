# ostrya-rev-parse(1) {#ostrya-rev-parse-1}

## Name {#ostrya-rev-parse-1-name}

ostrya-rev-parse -- Print the commit checksum that a revision names

## Synopsis {#ostrya-rev-parse-1-synopsis}

```text
ostrya rev-parse [OPTIONS] [REV]...
```

## Description {#ostrya-rev-parse-1-description}

Print the commit checksum that a revision names.

The command prints one 64-character checksum on each line, one for each REV, in order. A revision that does not resolve is an error. --single prints the one commit object of the repository and takes no REV.

## Arguments {#ostrya-rev-parse-1-arguments}

[`REV...`]{#ostrya-rev-parse-1-arg-rev}
:   The revisions to resolve. Required, unless --single is given.

    A revision is a full checksum, an abbreviated checksum of 1 to 63 lowercase hex characters, or a refspec. An abbreviated checksum must match exactly one commit. Each trailing `^` steps back one generation of ancestry. The command prints one commit checksum for each revision, in order.

## Options {#ostrya-rev-parse-1-options}

[`-S, --single`]{#ostrya-rev-parse-1-opt-single}
:   Print the one commit of the repository.

    An empty repository is an error, and so is a repository with more than one commit. The command refuses a REV argument with this switch.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-rev-parse-1-see-also}

[ostrya(1)](ostrya.1.md)
