# ostrya-pull-local(1) {#ostrya-pull-local-1}

## Name {#ostrya-pull-local-1-name}

ostrya-pull-local -- Import refs and their objects from another local repository

## Synopsis {#ostrya-pull-local-1-synopsis}

```text
ostrya pull-local [OPTIONS] [SRC_REPO] [REFS]...
```

## Description {#ostrya-pull-local-1-description}

Import refs and their objects from another local repository.

The command opens SRC\_REPO and imports each ref, the commits that --depth reaches, and the objects that these commits reach. When the link is possible, the pull hardlinks an object of the source into this repository. The pull writes local refs, or remote refs under --remote. With --remote, the verification keys of the remote apply to the pull. With `[ex-ostrya] keep-detached-related=false`, it drops `ostrya.related`.

The pull also imports the full set of attachments of each pulled commit, unless it takes --commit-metadata-only: the attachments that field 2 names, and the attachments of each attachment, level by level. It imports each one with no parent and no ref. For an attachment that this repository holds complete, it reads field 2 from the commit object of this repository, and imports each attachment that field 2 names. It reads no tree of such an attachment.

On success, the command prints one statistics line to standard output: `M metadata, C content objects imported; SIZE content written`. Under --require-static-deltas, the line has the form of a pull from a remote. The command writes no progress line.

After a pull that creates or moves a ref that is not a remote ref, the command reads `[core] auto-update-summary`. If the key is true, the command writes the root summary and each summary of an item again, after the statistics line. The key groups of `sign-summary` of `[ex-ostrya server]` sign them. The command writes no new `ostree-metadata` commit. A pull that creates or moves no such ref does not read the key. With --remote, a REF operand writes a remote ref, so a pull of REF operands alone writes no summary. After a pull that creates or moves such a ref, a value that is not a boolean, or a failed write, makes the command exit 1. The objects and the refs stay.

## Arguments {#ostrya-pull-local-1-arguments}

[`SRC_REPO`]{#ostrya-pull-local-1-arg-src_repo}
:   The repository to pull from. Required.

[`REFS...`]{#ostrya-pull-local-1-arg-refs}
:   The refs to pull.

    Each value is a ref NAME or @ID:NAME of the source. The pull reads the commit of a ref from the summary of the source first, also when the ref file names a newer commit. If the source has no summary, or the summary does not list the ref, the pull reads the ref file `refs/heads/NAME`. For @ID:NAME, the pull reads the summary if it states the collection id ID, else its collection map, else the ref file `refs/heads/NAME` if ID is the collection id of the source, else `refs/mirrors/ID/NAME`. With --gpg-verify-summary or --sign-verify-summary, or with such a key of the remote that --remote names, the pull reads no ref file, and a ref that the summary does not list fails the pull. An abbreviated checksum is a ref name.

    A value can also name a commit by its checksum, 64 lowercase hex characters. Such a commit operand is CHECKSUM or REF@CHECKSUM, where REF is NAME, REMOTE:NAME, or @ID:NAME. The pull reads no ref of the source for it. CHECKSUM writes no ref, also with --remote, and gets no binding check. REF@CHECKSUM writes the ref that REF writes. The ref-binding check reads NAME, or REMOTE:NAME for REMOTE:NAME@CHECKSUM. The commit of NAME@CHECKSUM and of REMOTE:NAME@CHECKSUM must be bound to the collection id of this repository, also with --disable-verify-bindings. If this repository has no collection id, the commit must have no collection binding. With --remote, the command refuses REMOTE:NAME@CHECKSUM. If each value is a commit operand, the pull reads no summary of the source.

    The command refuses REMOTE:NAME, a value with a `^` suffix, a value outside the ref-name rule, and a value with an `@` after its first character that does not end in `@` and 64 lowercase hex characters, after it opens the source, before it reads the summary, a ref, or an object of the source. The pull writes @ID:NAME to `refs/mirrors/ID/NAME`, or to the local ref NAME if ID is the collection id of this repository, also with --remote. The commit of @ID:NAME must hold the `ostree.collection-binding` ID, and --disable-verify-bindings does not change this. A value named two times counts one time. The command refuses two different values that write one ref, also NAME beside NAME@CHECKSUM, after it opens the source, before it reads a ref or an object of the source. With none, the pull takes every local ref of the source, under `refs/heads`, and reads the commit of each one by the same rule.

    A value can also be a revision chain: one of the values above, then one or more entries, each after a `#`. An example is `REF#release/appliance#role/mp`. Each entry is the name of an attachment in field 2 of the commit before it. The base commit gets the checks of a ref, and the pull writes the ref of the value before the first `#` at the base commit. The pull reads the commit object of each commit of the path. It hashes the commit object of each commit after the base commit that it reads from the source, also without --untrusted. Then it imports the tree of the final commit, and each of its attachments, with their attachments, as a pull of a ref does. The source can hold the base commit and the commits between partial. It must hold the final commit complete, unless this repository holds it complete. The base commit and the commits between stay partial with no tree and no static delta, and the pull imports no other attachment. A commit that this repository holds complete before the pull stays complete. With --commit-metadata-only, the pull imports the commit objects of the path alone, and the source can hold the final commit partial. After the pull, `rev-parse REF#ENTRY...` prints the final commit of the path. Values with the same text before the first `#` count as one ref, and REF beside REF#ENTRY imports the commit of REF complete. The command refuses a revision chain with a --depth other than 0, after it opens the source, before it reads a ref or an object of the source.

## Options {#ostrya-pull-local-1-options}

[`--remote REMOTE`]{#ostrya-pull-local-1-opt-remote}
:   Write the pulled refs under this remote name.

    The refs go to `refs/remotes/<remote>/<ref>`. Without this option, they are local refs. The verification keys of the `[remote "NAME"]` group apply to the pull, as they apply to `ostrya pull` (see [ostrya-config(1)](ostrya-config.1.md)). If the config has no group for the name, the pull makes only the checks that its switches ask for. Each switch wins over its key: --gpg-verify, --gpg-verify-summary, --sign-verify, and --sign-verify-summary turn a check on, and --no-gpg-verify, --no-gpg-verify-summary, --no-sign-verify, and --no-sign-verify-summary turn a configured check off. If the remote has the key `trust`, or if --trust is given, the keys of the commits come from the trust group. The command then refuses --gpg-verify and --sign-verify, and --no-gpg-verify and --no-sign-verify turn off that check of the group.

[`--trust NAME`]{#ostrya-pull-local-1-opt-trust}
:   Take the keys of the commits from the trust group `[ex-ostrya trust "NAME"]` (see [ostrya-config(1)](ostrya-config.1.md)).

    The option wins over the key `trust` of the remote that --remote names. It needs no --remote, and --remote still names the refs. With --remote, the summary keys of the remote apply, and the command refuses a key of the remote that turns on a commit check. Without --remote, the pull checks no summary, and the command refuses --gpg-verify-summary. The command refuses --gpg-verify and --sign-verify, and --no-gpg-verify and --no-sign-verify turn off that check of the group.

[`--depth DEPTH`]{#ostrya-pull-local-1-opt-depth}
:   The number of parents of each pulled commit to follow.

    0 takes the commit alone, and -1 takes the whole ancestry in the source. The command refuses a value less than -1 before it reads a ref or an object of the source. A revision chain takes 0 alone. Default: 0.

[`--commit-metadata-only`]{#ostrya-pull-local-1-opt-commit-metadata-only}
:   Import only the commit objects, and mark each commit partial.

    For a revision chain, the pull imports the commit objects of the path alone.

[`--untrusted`]{#ostrya-pull-local-1-opt-untrusted}
:   Verify the checksum of every imported object against its name.

    Without this switch, the pull links or copies an object with no hash. An object that the pull writes again in another form always gets a hash. A mismatch fails the pull. The keys of --remote and of --trust do not make the pull hash an object, so give this switch for a source that is not trusted.

[`--bareuseronly-files`]{#ostrya-pull-local-1-opt-bareuseronly-files}
:   Reject regular files with mode bits outside 0775.

    The switch refuses a world-writable, setuid, setgid, or sticky file. A symlink is exempt.

[`--disable-verify-bindings`]{#ostrya-pull-local-1-opt-disable-verify-bindings}
:   Do not check the ref binding of a pulled commit.

    Without this switch, the pull checks that the `ostree.ref-binding` list of each pulled commit names the ref that it is pulled under. A commit with no binding key passes.

[`--force-copy`]{#ostrya-pull-local-1-opt-force-copy}
:   Copy every object, and make no hardlink.

    Without this switch, the pull hardlinks an object of the source into this repository when the link is possible.

[`-L, --localcache-repo LOCALCACHE_REPO`]{#ostrya-pull-local-1-opt-localcache-repo}
:   Look in this repository for the objects that the source does not have.

    The option can occur more than once. The pull reads the source first, and then each such repository in command-line order. It takes an object from the first repository that holds it.

[`--disable-fsync`]{#ostrya-pull-local-1-opt-disable-fsync}
:   Do not sync anything that this pull writes.

    This switch changes no byte that the pull writes.

[`--per-object-fsync`]{#ostrya-pull-local-1-opt-per-object-fsync}
:   Sync the file of each content object when the pull stages it.

    The pull does not sync metadata objects or hardlinked objects one by one. Without this switch, `[core] per-object-fsync` applies. --disable-fsync and `[core] fsync=false` win over this switch.

    On macOS the switch has no effect, because with fsync on the pull syncs each regular file that it writes for an object, a metadata object included. [ostrya-config(1)](ostrya-config.1.md) states the key.

[`--gpg-verify`]{#ostrya-pull-local-1-opt-gpg-verify}
:   Require a GPG signature on the commits that the pull carries.

    The pull uses the keys of the remote that --remote names. Without --remote, the command refuses this switch. The switch takes no value. The pull checks no signature of an attachment, unless the attachment is also a target, a parent that --depth takes, or a commit of a chain of static deltas.

[`--gpg-verify-summary`]{#ostrya-pull-local-1-opt-gpg-verify-summary}
:   Require a GPG signature on the summary of the source.

    The pull uses the keys of the remote that --remote names. Without --remote, the command refuses this switch. The switch takes no value. The commit of each ref then comes from the summary, and the pull reads no ref file. A pull whose operands are all commit operands reads no summary, so the switch has no effect on it.

[`--sign-verify`]{#ostrya-pull-local-1-opt-sign-verify}
:   Require an ed25519 or spki signature on the commits that the pull carries.

    The switch selects every engine of this build, and a valid signature of one engine is sufficient. The trusted keys come from the `verification-<engine>-key` and `verification-<engine>-file` keys of the remote that --remote names, and from the system key store. The switch needs --remote and takes no value. The pull checks no signature of an attachment, unless the attachment is also a target, a parent that --depth takes, or a commit of a chain of static deltas.

[`--sign-verify-summary`]{#ostrya-pull-local-1-opt-sign-verify-summary}
:   Require an ed25519 or spki signature on the summary of the source.

    The switch selects every engine of this build, and takes the keys that --sign-verify takes. If the source has no `summary` or no `summary.sig`, the pull fails. The commit of each ref then comes from the summary, and the pull reads no ref file. A pull whose operands are all commit operands reads no summary, so the switch has no effect on it. The switch needs --remote and takes no value.

[`--no-gpg-verify`]{#ostrya-pull-local-1-opt-no-gpg-verify}
:   Do not require a GPG signature on the commits.

    The switch turns off the `gpg-verify` key of the remote that --remote names. With --trust, or if the remote has the key `trust`, the switch turns off the GPG check of the trust group. It needs --remote or --trust, and conflicts with --gpg-verify.

[`--no-gpg-verify-summary`]{#ostrya-pull-local-1-opt-no-gpg-verify-summary}
:   Do not require a GPG signature on the summary of the source.

    The switch turns off the `gpg-verify-summary` key of the remote that --remote names. It needs --remote and conflicts with --gpg-verify-summary.

[`--no-sign-verify`]{#ostrya-pull-local-1-opt-no-sign-verify}
:   Do not require an ed25519 or spki signature on the commits.

    The switch turns off the `sign-verify` key of the remote that --remote names. With --trust, or if the remote has the key `trust`, the switch turns off the sign-api check of the trust group. It needs --remote or --trust, and conflicts with --sign-verify.

[`--no-sign-verify-summary`]{#ostrya-pull-local-1-opt-no-sign-verify-summary}
:   Do not require an ed25519 or spki signature on the summary of the source.

    The switch turns off the `sign-verify-summary` key of the remote that --remote names. It needs --remote and conflicts with --sign-verify-summary.

[`--require-static-deltas`]{#ostrya-pull-local-1-opt-require-static-deltas}
:   Apply the static delta that the summary of the source advertises.

    If the source advertises no delta for a commit, the command refuses the pull. This includes each attachment that the pull imports and that this repository does not hold complete. The source must be an archive repository, with a summary unless each operand is a commit operand. Such a pull reads the delta of a REF@CHECKSUM operand through the delta index of the commit if the `config` of the source states `[core] indexed-deltas=true`, else by name. The command refuses a CHECKSUM operand that this repository does not hold complete, after it opens the source, before it reads a ref or an object of the source, unless --commit-metadata-only is given. With this switch, the statistics line has the form of a pull from a remote. This switch conflicts with --disable-static-deltas.

    For a revision chain, the switch applies to the final commit and its attachments alone. The final commit takes the delta from the final commit of the same entries below the commit that the ref of the value before the first `#` names before the pull. Without --commit-metadata-only, a final commit with no delta fails the pull.

[`--disable-static-deltas`]{#ostrya-pull-local-1-opt-disable-static-deltas}
:   Read no static delta.

    Without --require-static-deltas, the pull reads no static delta, so this switch changes nothing.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-pull-local-1-see-also}

[ostrya(1)](ostrya.1.md)
