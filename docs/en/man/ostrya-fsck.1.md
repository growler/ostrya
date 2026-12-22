# ostrya-fsck(1) {#ostrya-fsck-1}

## Name {#ostrya-fsck-1-name}

ostrya-fsck -- Verify object integrity and completeness across every commit

## Synopsis {#ostrya-fsck-1-synopsis}

```text
ostrya fsck [OPTIONS]
```

## Description {#ostrya-fsck-1-description}

Verify object integrity and completeness across every commit.

The command loads the commit of each ref, lists each commit in the store, and reads each object that these commits reach. Each object must be present, and its checksum must equal its name.

The command skips each commit that has a `state/<commit>.commitpartial` marker, and prints the number of these commits. An empty marker comes from a pull that did not take the full commit, and is not an error. Each other marker counts as a mark of fsck for a damaged commit, and the command exits 1.

The walk runs to its end and writes each finding on standard error. A ref to a missing commit, a missing dirtree, or a failed binding check ends the run early. If the command finds an error, or skips a commit with the marker of fsck, it exits 1.

A permission error on the read of an object ends the run with one `error:` line that names the path of the object, and exit status 1. Each read error on the commit of a ref or on a dirtree ends the run in the same way. The command then deletes no object, marks no commit, and adds no tombstone. Another read error is a finding of a corrupt object.

After the walk, the command checks the attachments in field 2 of each commit that it verified. It writes one line on standard error for each attachment that is absent, partial, or defective, and exits 1. An attachment is also partial if one of its own attachments is absent or partial, at each depth. The command marks a commit with an absent or a partial attachment as partial, so a later pull fetches the attachment. --no-mark-partial and --no-mark-attachments each stop these marks.

The refs of the `collection-id` of the repository are the local refs. For each ref under `refs/mirrors/<collection-id>/` of that id, the command writes the line `Ref under the own collection id, not read: refs/mirrors/ID/NAME` on standard output, also with --quiet. The ref resolve, the listing of `refs -c`, the ref listing, the summary, and the archive view of `serve` and `send` ignore such a ref, and a prune keeps its commit. The line is not an error. The command checks the commit of such a ref as the commit of each other collection ref.

## Options {#ostrya-fsck-1-options}

[`--no-mark-partial`]{#ostrya-fsck-1-opt-no-mark-partial}
:   Do not mark a commit partial for a missing object or an attachment.

    Without this option, the command writes the marker `state/<commit>.commitpartial` for each commit that reaches a missing object, or an object that --delete removed, and for each commit with an absent or a partial attachment. This option stops all of these marks.

[`--no-mark-attachments`]{#ostrya-fsck-1-opt-no-mark-attachments}
:   Do not mark a commit partial for an absent or a partial attachment.

    The command still reports each attachment that is absent, partial, or defective, and exits 1. It still marks each commit that reaches a missing object, or an object that --delete removed. A later run verifies again each commit that the run did not mark, and gives the same finding. --no-mark-partial also stops these marks.

[`--add-tombstones`]{#ostrya-fsck-1-opt-add-tombstones}
:   Delete each commit whose parent commit is missing, and add a tombstone.

    This step comes after the object walk. It writes a `.tombstone-commit` for each deleted commit, and a ref to a deleted commit stays. One run deletes one generation of commits. After a walk that found a corrupt object, the step runs only with -a or --delete. This option also stops the count of partial commits on standard output.

[`-q, --quiet`]{#ostrya-fsck-1-opt-quiet}
:   Do not print the lines that name each phase of the check.

    The command still prints the findings, the tombstone lines, the count of partial commits, and the final result line.

[`-a, --all`]{#ostrya-fsck-1-opt-all}
:   Let --add-tombstones run after a walk that found a corrupt object.

    The object walk always runs to its end and reports each error, with or without this option. --delete also gives this permission.

[`--delete`]{#ostrya-fsck-1-opt-delete}
:   Delete each corrupt object.

    A corrupt object is an object whose checksum differs from its name, or an object whose read or check failed. The command also marks each commit that reaches a deleted object as partial. A metadata object that does not parse stays, and the command reports it. A permission error on an object, and a read error on the commit of a ref or on a dirtree, end the run before the delete, so the command deletes no object and marks no commit.

[`--verify-bindings`]{#ostrya-fsck-1-opt-verify-bindings}
:   Verify that the commit of each ref is bound to that ref.

    The `ostree.ref-binding` metadata of the commit of each ref must hold the name of the ref. For a collection ref, the `ostree.collection-binding` of the commit must be the collection id of the ref. A commit with no binding key passes. A failure ends the run.

[`--verify-back-refs`]{#ostrya-fsck-1-opt-verify-back-refs}
:   Verify that the ref bindings of each commit resolve to that commit.

    For each commit in the store, each name in its `ostree.ref-binding` must name a ref that resolves to the commit. If the commit has an `ostree.collection-binding`, the collection ref with that id and that name must also resolve to the commit. This option does not include --verify-bindings. A failure ends the run.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-fsck-1-see-also}

[ostrya(1)](ostrya.1.md)
