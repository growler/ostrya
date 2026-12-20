# ostrya-refs(1) {#ostrya-refs-1}

## Name {#ostrya-refs-1-name}

ostrya-refs -- List, create, or delete refs

## Synopsis {#ostrya-refs-1-synopsis}

```text
ostrya refs [OPTIONS] [PREFIX]...
```

## Description {#ostrya-refs-1-description}

List, create, or delete refs.

Without an option, the command prints the local refs and the remote refs, one on each line, sorted by refspec. A remote ref prints as `remote:name`. Each PREFIX keeps the refs equal to it or below it, and the output groups the rows by PREFIX in the order given. -A lists the aliases, and -c lists the collection refs. --create and --delete write the refs and print nothing. --create wins over --delete.

After --create writes a ref that is not a remote ref, or after --delete removes such a ref, the command reads `[core] auto-update-summary`. If the key is true, the command writes the root summary and each summary of an item again. The key groups of `sign-summary` of `[ex-ostrya server]` sign them. The command writes no new `ostree-metadata` commit. An alias under `refs/heads/` or `refs/mirrors/` is such a ref. With --force, --create writes the summaries also if NEWREF already points at the commit. A removal that fails with an I/O error counts as a removal of the ref. A run that writes or removes no such ref does not read the key. If a PREFIX of --delete fails after an earlier PREFIX removed such a ref, the command prints the error, writes the summaries, and exits 1. After a run that writes or removes such a ref, a value that is not a boolean, or a failed write, makes the command exit 1. The refs stay as the run left them.

## Arguments {#ostrya-refs-1-arguments}

[`PREFIX...`]{#ostrya-refs-1-arg-prefix}
:   The ref-name prefixes to match, or the collection ids with -c.

    A PREFIX matches the ref with that name and each ref below it. `<remote>:` matches each ref of the remote. `@ID:` matches each ref of the collection ID under `refs/mirrors/ID`, and `@ID:PREFIX` matches the refs of ID by the rule of a PREFIX. If ID is the collection id of the repository, `@ID:PREFIX` is PREFIX, and `@ID:` matches each local ref. With no PREFIX, the command lists every local and remote ref. With --create, the one PREFIX is the revision that the new ref points at. Without -A, that revision can be a revision chain, as the REV of `ostrya rev-parse` states.

## Options {#ostrya-refs-1-options}

[`--delete`]{#ostrya-refs-1-opt-delete}
:   Delete the refs that each PREFIX matches.

    The command then lists no ref. At least one PREFIX is required. A PREFIX that matches nothing is not an error. With -A, each PREFIX selects the aliases that a -A listing prints for it. With -c, each PREFIX is a collection id. Without -c, if an alias under `refs/heads` names a local ref that a PREFIX matches, the command fails, and that PREFIX deletes nothing. Without -c, if a PREFIX `<remote>:` or `@ID:` matches a ref, the command fails, and that PREFIX deletes nothing. This applies to each ID, also to the collection id of the repository. Without -c and -A, if a PREFIX selects an alias, the command fails, and that PREFIX deletes nothing. With -c, if a PREFIX selects an alias, the command fails and deletes nothing, also with -A.

[`--list`]{#ostrya-refs-1-opt-list}
:   Print the whole name of each ref, with the matched PREFIX in it.

    Without this switch, the command prints the part of the name below the PREFIX. A ref whose name is equal to the PREFIX prints its whole name. A ref of a collection prints as `@ID:NAME` with and without this switch.

[`-r, --revision`]{#ostrya-refs-1-opt-revision}
:   Print the commit checksum of each ref after a tab.

    With -A, this switch adds nothing.

[`-A, --alias`]{#ostrya-refs-1-opt-alias}
:   List the aliases alone, each as `name -> target`.

    If a PREFIX names a ref, the command prints that ref with its commit checksum as the target. Each other PREFIX selects the aliases below it. With --create, the new ref is an alias. Its target must be a ref, and NEWREF must not name a remote ref. An alias is a local ref, so NEWREF and the target must not name a collection ref, and the command refuses an `@ID:` PREFIX. If ID is the collection id of the repository, `@ID:NAME` is the local ref NAME. -c wins over this switch.

[`--create NEWREF`]{#ostrya-refs-1-opt-create}
:   Create the ref NEWREF, and point it at the commit that PREFIX names.

    The command line must give exactly one PREFIX argument, which is a revision here. NEWREF is NAME, REMOTE:NAME, or @ID:NAME. @ID:NAME is the collection ref `refs/mirrors/ID/NAME`, or the local ref NAME if ID is the collection id of the repository. If NEWREF exists and --force is not given, the command fails. With -A, NEWREF is an alias of the ref that PREFIX names. With -c, NEWREF is `<collection-id>:<ref>`, and the command writes the collection ref `refs/mirrors/<collection-id>/<ref>`. If `<collection-id>` is the collection id of the repository, the command writes the local ref `refs/heads/<ref>`. The command refuses a NEWREF with `#` before it resolves NEWREF. This option wins over --delete.

[`-c, --collections`]{#ostrya-refs-1-opt-collections}
:   List collection refs as `(collection-id, ref)` pairs.

    Each PREFIX is then a collection id. The local refs carry the collection id of the repository. The listing leaves out the refs of `refs/mirrors/<collection-id>/` of that id. The refs of a remote carry the `collection-id` of the remote, if it is not the collection id of the repository. With --delete and the collection id of the repository, the command deletes only the local refs, and the refs of that directory stay. This switch wins over -A.

[`--force`]{#ostrya-refs-1-opt-force}
:   With --create, replace an existing ref. An alias is not replaced; remove it with -A --delete.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-refs-1-see-also}

[ostrya(1)](ostrya.1.md)
