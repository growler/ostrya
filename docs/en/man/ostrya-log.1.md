# ostrya-log(1) {#ostrya-log-1}

## Name {#ostrya-log-1-name}

ostrya-log -- Show the log that starts at a commit or ref

## Synopsis {#ostrya-log-1-synopsis}

```text
ostrya log [OPTIONS] [REV]
```

## Description {#ostrya-log-1-description}

Show the log that starts at a commit or ref.

The command walks the parent chain, newest first. For each commit, it prints `commit <checksum>` and the commit report of `show`. If the object of a parent commit is not in the repository, the command prints `<< History beyond this commit not fetched >>` and exits 0.

## Arguments {#ostrya-log-1-arguments}

[`REV`]{#ostrya-log-1-arg-rev}
:   The revision to start at. Required.

    A revision chain is also valid, as the REV of `ostrya rev-parse` states.

## Options {#ostrya-log-1-options}

[`--raw`]{#ostrya-log-1-opt-raw}
:   Show the raw variant data.

    For each commit, the command prints the commit value in the GVariant text form, in place of the commit report.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-log-1-see-also}

[ostrya(1)](ostrya.1.md)
