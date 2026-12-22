# ostrya-media(1) {#ostrya-media-1}

## Name {#ostrya-media-1-name}

ostrya-media -- Copy collection refs onto removable media, or pull them from it

## Synopsis {#ostrya-media-1-synopsis}

```text
ostrya media [OPTIONS] <COMMAND>
```

## Description {#ostrya-media-1-description}

Copy collection refs onto removable media, or pull them from it.

The media carry the commits of collection refs to a host with no network. The media repository is `MOUNT/.ostree/repo` on a mounted volume, in the layout that `ostree create-usb` writes, so `ostree find-remotes --pull` reads it. `media import` also reads the media that `ostree create-usb` writes. A nested subcommand is necessary. This command is an extension of ostrya.

## Options {#ostrya-media-1-options}

The global options are listed in [ostrya(1)](ostrya.1.md).

## Commands {#ostrya-media-1-commands}

### media export {#ostrya-media-1-export}

Copy the commits of collection refs onto a mounted volume.

The command writes the media repository `MOUNT/.ostree/repo`. It does not check that MOUNT is a mount point. A new media repository is an archive repository. An existing media repository keeps its mode and its `collection-id`. The command reads the ref files of this repository alone. It reads no `summary` and no ref under `refs/remotes/`. The tip commit of each ref must have an `ostree.collection-binding` that states the collection id of the ref. If the commit has an `ostree.ref-binding`, the binding must hold the name of the ref.

The command copies each commit at depth 0, with its `.commitmeta` and the full set of its attachments: the attachments in field 2, and the attachments of each attachment, level by level, each with no parent and no ref. For an attachment that the media repository holds complete, it reads field 2 from the commit object of the media repository, and copies each attachment that field 2 names. It copies nothing of such an attachment, and reads no tree of it. It copies no static delta. It writes the ref NAME of the collection ID to `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when ID is the `collection-id` of the media repository. It moves a ref to an older commit with no error. Then it sets `[core] indexed-deltas=true`, writes the summary of the media repository with no `ostree-metadata` commit, and removes `summary.sig`.

Before the command creates a file on the volume, it checks and resolves each REF, and it reads the tip commit of each REF. It also checks the collection binding and the ref binding of each tip commit. It refuses a MOUNT whose `.ostree/repo` is this repository. If one of these checks fails, the command writes nothing on the volume. A failure after these checks can leave a repository with objects on the volume. Examples are a tip commit whose tree is not complete in this repository, and a full volume.

On success, the first line of standard output is the absolute path of the media repository. One line `@ID:NAME CHECKSUM` follows for each exported ref, in the order of the operands. On failure, the command writes one `error:` line to standard error and nothing to standard output, and exits 1.

```text
ostrya media export [OPTIONS] <MOUNT> <REF>...
```

Arguments:

[`MOUNT`]{#ostrya-media-1-export-arg-mount}
:   The directory where the volume is mounted.

[`REF...`]{#ostrya-media-1-export-arg-ref}
:   The refs to export.

    NAME is the local ref `refs/heads/NAME`. It goes onto the media as @OWN:NAME, where OWN is the `collection-id` of this repository, and a repository with no `collection-id` refuses it. @ID:NAME is the ref NAME of the collection ID: `refs/heads/NAME` when ID is the `collection-id` of this repository, and else `refs/mirrors/ID/NAME`. The command refuses REMOTE:NAME, and NAME with @OWN:NAME in one run. Without --commit, a REF that occurs two times is exported one time.

Options:

[`--commit CHECKSUM`]{#ostrya-media-1-export-opt-commit}
:   Export this commit as the one REF.

    CHECKSUM is a full commit checksum in lower case. The repository must hold the commit, and the ref need not exist. The commit can be older than the commit of the ref on the media. The command refuses an abbreviated checksum, a ref name, and more than one REF.

[`-c, --collection ID`]{#ostrya-media-1-export-opt-collection}
:   Put each plain REF in the collection ID.

    A plain NAME becomes @ID:NAME, and @ID:NAME stays. The command refuses @C:NAME with C other than ID.

### media import {#ostrya-media-1-import}

Pull collection refs from the media repository on a mounted volume.

Without --mount, the command reads the mount table of the process and probes each mount. It skips a mount whose directory any user can write, such as /tmp or /dev/shm. On each mount, it probes each entry of `.ostree/repos.d/`, then `.ostree/repo`, `ostree/repo`, and `var/lib/flatpak/repo`. The media repository of a mount is the first of these repositories whose summary lists a collection ref. For the collection id that the summary states, the command does not count the anchor ref `ostree-metadata`. The command skips a repository on another file system than the mount, a repository that it cannot read, and this repository. The command needs exactly one media repository. On macOS the command reads no mount table, so give --mount. Without --mount, the command on macOS finds no media repository, prints `error: no media repository found`, and exits 1.

A ref @ID:NAME is on the media when the ref files of the media repository and its summary both list it. For the collection id that the summary states, the command does not count the ref `ostree-metadata` as listed, because it is the anchor ref of the media repository. The commit of the ref is the commit that the summary lists. The command reads no `summary.sig`. With no REF and no -c, the command imports each ref on the media whose collection has a matched remote, and ignores each other collection.

The matched remote of the collection ID is the first remote, in the byte order of the names, whose `collection-id` is ID. If no remote has that `collection-id`, it is the first remote whose `mirrored-collection-ids` holds ID. The trust of the matched remote checks the commits of ID: `gpg-verify`, `sign-verify`, and their keys. If that trust checks no commit signature, the command checks the GPG signature of each commit with the keyring of the remote.

The command pulls each ref at depth 0, with its own transaction, and reads no static delta. It writes the ref @ID:NAME to `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when ID is the `collection-id` of this repository. The current ref is the ref at that place. A directory at that place, or a path to that place through a file, fails the read of the current ref. If this repository has no ref at that place, and the `collection-id` of the matched remote R is ID, the current ref is `refs/remotes/R/NAME`. A remote ref whose commit this repository does not store is no current ref. Under the `collection-id` of this repository, the command reads no ref under `refs/remotes/`. The command does not pull a ref whose current ref holds the commit of the media, if this repository holds that commit with no `state/<commit>.commitpartial` marker. It refuses a commit that is older than the commit of the current ref, a commit whose timestamp is not the timestamp that the summary lists for the ref, and a ref whose current ref it cannot read. If the command pulls a ref whose current ref is the ref at the place that the command writes, and this repository does not store the commit of the current ref, the command refuses the ref.

For a revision chain REF#ENTRY..., the commit of REF on the media is the base commit. It gets each check of a ref, and the pull writes the ref at the base commit. The command pulls the commit object and the detached metadata of each commit of the path. Then it pulls the tree of the final commit, and each of its attachments, with their attachments. The media repository must hold the final commit complete, unless this repository holds it complete. The base commit and the commits between stay partial with no tree, and the command pulls no other attachment. A commit that this repository holds complete before the pull stays complete. The command does not pull the ref of a revision chain if the current ref holds the commit of the media, and this repository holds the final commit of the path with no `state/<commit>.commitpartial` marker. After a pull of the ref, `rev-parse '@ID:NAME#ENTRY...'` prints the final commit of the path. For a ref that it does not pull, the command writes no ref. If the current ref of such a ref is `refs/remotes/R/NAME`, this repository has no ref @ID:NAME, and `rev-parse 'R:NAME#ENTRY...'` prints the final commit. A later import of REF with no entry pulls each commit of REF complete.

Before the first pull, the command checks each REF, finds the media repository, and finds each REF and the matched remote of each collection. If one of these checks fails, the command changes no ref, writes one `error:` line to standard error, and exits 1. When it finds no media repository, one line `PATH: REASON` follows for each repository that it skipped.

Standard output has one line `@ID:NAME CHECKSUM` for each pulled ref, in the order of the import. CHECKSUM is the commit of the ref, also for a revision chain. A ref that the command does not pull prints no line. A refused ref does not stop the import. After the last pull, the command writes one line `error: @ID:NAME: TEXT` to standard error for each refused ref, then exits 1.

After the last pull, if the command wrote a ref, it reads `[core] auto-update-summary`. If the key is true, the command writes the root summary and each summary of an item again, after the output lines and the `error:` lines of the refused refs. The key groups of `sign-summary` of `[ex-ostrya server]` sign them. The command writes no new `ostree-metadata` commit. A run that writes no ref does not read the key. If the command refuses a ref and writes another ref, it writes the summaries and then exits 1. After a run that writes a ref, a value that is not a boolean, or a failed write, makes the command exit 1. The objects and the refs stay.

```text
ostrya media import [OPTIONS] [REF]...
```

Arguments:

[`REF...`]{#ostrya-media-1-import-arg-ref}
:   The refs to import.

    NAME is the ref @OWN:NAME, where OWN is the `collection-id` of this repository, and a repository with no `collection-id` refuses it. @ID:NAME is the ref NAME of the collection ID. @ID: is each ref of the collection ID on the media. The command refuses REMOTE:NAME, and NAME with @OWN:NAME in one run. A REF that occurs two times is imported one time.

    A REF can also be a revision chain: NAME or @ID:NAME, then one or more entries, each after a `#`. The forms are NAME#ENTRY... and @ID:NAME#ENTRY..., and an example is `NAME#release/appliance#role/mp`. Each entry is the name of an attachment in field 2 of the commit before it. The text before the first `#` is a ref, also when it is a run of hex characters. The command refuses a `^`, REMOTE:NAME#ENTRY, @ID:#ENTRY, and an entry that is empty or is not a valid ref name, before it reads the media. It also refuses NAME#ENTRY with @OWN:NAME#ENTRY in one run. Revision chains of one ref count as one ref with one pull. NAME beside NAME#ENTRY, and @ID: beside @ID:NAME#ENTRY, import the commit of NAME complete. A shell can read `#` as the start of a comment, so put a revision chain in quotes.

Options:

[`--mount PATH`]{#ostrya-media-1-import-opt-mount}
:   Probe the directory PATH in place of the mount table.

    PATH need not be a mount point. The command probes PATH also if any user can write it. The command probes the same paths under PATH, and the path of each repository must cross no mount point under PATH.

[`-c, --collection ID`]{#ostrya-media-1-import-opt-collection}
:   Put each plain REF in the collection ID.

    A plain NAME becomes @ID:NAME, and @ID:NAME and @ID: stay. The command refuses @C:NAME and @C: with C other than ID. With no REF, the command imports each ref of ID on the media.

## See also {#ostrya-media-1-see-also}

[ostrya(1)](ostrya.1.md)
