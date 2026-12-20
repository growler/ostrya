# ostrya-prune(1) {#ostrya-prune-1}

## Name {#ostrya-prune-1-name}

ostrya-prune -- Delete the objects that no ref or commit of the repository reaches

## Synopsis {#ostrya-prune-1-synopsis}

```text
ostrya prune [OPTIONS]
```

## Description {#ostrya-prune-1-description}

Delete the objects that no ref or commit of the repository reaches.

The walk starts from each ref and from each commit in the store. The command deletes each loose object that the walk does not reach. --refs-only, --only-branch, --retain-branch-depth, and --keep-younger-than start the walk from the refs alone. The depth and date options then limit the history of each ref.

The config key `[ex-ostrya] gc-weak-references` is a list of ref patterns. If the walk starts from the refs alone, each ref that the list selects is weak: it is not a root, and the command deletes it if the walk does not reach its commit. An empty value and a list of `!` patterns alone are bad values. Each run reads the key, and a bad value stops the command before it deletes anything. [ostrya-config(1)](ostrya-config.1.md) states the key.

The related commits of each commit that the walk reaches are also roots, under the bound of --depth or --keep-younger-than. A related commit gets this bound also if --retain-branch-depth gives the commit that names it a different depth. Field 2 of a commit holds its attachments, which `commit --related` writes. The detached metadata key `ostrya.related` holds its supplements. The walk reads the two fields of each related commit too. An entry that names a commit that is not in the store gives no error. The command then keeps the detached metadata of that commit if it is in the store. For each defective value, the command writes a warning on standard error, and the defective value roots nothing. A detached metadata file that holds the key `ostrya.related` and does not parse fails the command. The command parses no detached metadata file that does not hold the key, so such a file that does not parse gives no error. A detached metadata file that is larger than the size cap of a metadata object fails the command, also if it does not hold the key.

The command also deletes each static delta whose target commit it deleted. A run with neither --no-prune nor --static-deltas-only also deletes each static delta and each `state/<commit>.commitpartial` marker whose commit is not in the store. If `[core] tombstone-commits` is true, the command writes a `.tombstone-commit` for each deleted commit.

The command prints the total number of objects. It then prints the number of deleted objects and the freed size, or `No unreachable objects`. If `[core] locking` is false, the command takes no repository lock and prints a warning on standard error.

## Options {#ostrya-prune-1-options}

[`--refs-only`]{#ostrya-prune-1-opt-refs-only}
:   Delete each commit and object that no ref reaches, directly or through a related commit.

    Without this option, each commit in the store is a root of the walk. A commit that no ref names then stays, with the objects that it reaches.

[`--depth DEPTH`]{#ostrya-prune-1-opt-depth}
:   The number of parents of each ref to keep.

    The value -1 keeps all history. The value 0 keeps only the commit that the ref names, and so does each negative value other than -1. The bound deletes commits only if the walk starts from the refs alone: with --refs-only, --only-branch, --retain-branch-depth, or --keep-younger-than. Default: -1.

[`--no-prune`]{#ostrya-prune-1-opt-no-prune}
:   Compute and print the statistics, and delete nothing.

    The command prints the number of objects that a prune deletes and the size that it frees. This option conflicts with --delete-commit.

[`--delete-commit DELETE_COMMIT`]{#ostrya-prune-1-opt-delete-commit}
:   Delete this specific, unreferenced commit before the sweep.

    The value is a revision. The command refuses a commit that a ref names. The sweep then deletes each object that only this commit reached. The command writes a `.tombstone-commit` for each commit that it deletes. This option conflicts with --no-prune. A revision chain is also valid, as the REV of `ostrya rev-parse` states.

[`--keep-younger-than DATE`]{#ostrya-prune-1-opt-keep-younger-than}
:   Delete the history of each ref that is older than DATE.

    DATE is `@SECONDS` since the Unix epoch, or a date and time with a UTC offset, for example `2024-05-01T12:00:00Z` or `2024-05-01 12:00+02:00`. The command refuses each other form. The commit that a ref names stays at all ages. The walk starts from the refs alone, as with --refs-only. For each branch that --retain-branch-depth does not set, this bound replaces --depth.

[`--static-deltas-only`]{#ostrya-prune-1-opt-static-deltas-only}
:   Delete only the static deltas whose target commit is --delete-commit.

    The command deletes no loose object, so the commit stays. This option requires --delete-commit.

[`--retain-branch-depth BRANCH=DEPTH`]{#ostrya-prune-1-opt-retain-branch-depth}
:   Keep DEPTH parents of BRANCH, in place of --depth for that branch.

    BRANCH is NAME, REMOTE:NAME, or @ID:NAME. @ID:NAME names the collection ref NAME of the collection ID, and it names the local ref NAME if ID is the collection id of the repository. DEPTH is a decimal integer with an optional leading `-`. The option can occur more than once, and the last value for a branch applies. The value 0 keeps the branch at --depth. The walk starts from the refs alone, as with --refs-only.

[`--only-branch BRANCH`]{#ostrya-prune-1-opt-only-branch}
:   Prune BRANCH alone. Every other branch keeps its whole ancestry.

    BRANCH is NAME, REMOTE:NAME, or @ID:NAME, as for --retain-branch-depth. The option can occur more than once. A branch that --retain-branch-depth names is also pruned, to its own depth. The walk starts from the refs alone, as with --refs-only. Each BRANCH is a ref name. The command fails if no ref has the name, for example for a checksum or `main^`.

[`--commit-only`]{#ostrya-prune-1-opt-commit-only}
:   Delete commit objects alone.

    The objects that a deleted commit reached stay. The totals count commit objects alone.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-prune-1-see-also}

[ostrya(1)](ostrya.1.md)
