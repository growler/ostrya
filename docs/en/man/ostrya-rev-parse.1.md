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

    A revision chain is a revision, then one or more entries, with `#` before each entry: REV#ENTRY#ENTRY. Each ENTRY is the name of an attachment in field 2 of the commit before it, and selects the commit of that attachment. The name of the attachment must be equal to the entry. The command refuses an empty entry, an entry with `^` after it, and an entry that is not a valid ref name. A commit before the last commit can be partial. A shell can read `#` as the start of a comment, so put a revision chain in quotes. To print each commit of the path, give the base, and the revision chain up to each entry, as REV arguments: `ostrya rev-parse main 'main#app' 'main#app#docs'`.

## Options {#ostrya-rev-parse-1-options}

[`-S, --single`]{#ostrya-rev-parse-1-opt-single}
:   Print the one commit of the repository.

    An empty repository is an error, and so is a repository with more than one commit. The command refuses a REV argument with this switch.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-rev-parse-1-see-also}

[ostrya(1)](ostrya.1.md)
