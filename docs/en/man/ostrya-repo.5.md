# ostrya-repo(5) {#ostrya-repo-5}

## Name {#ostrya-repo-5-name}

ostrya-repo -- The layout of an ostrya repository

## Description {#ostrya-repo-5-description}

An ostrya repository is a directory.
It holds content-addressed objects, refs that name commits, and a configuration file.
The format is the on-disk format of an ostree repository.
The `ostree` tool reads the objects that `ostrya` writes, and `ostrya` reads the objects that the tool writes.
Some files and two modes are extensions of ostrya.
The section EXTENSIONS lists them.

`ostrya init` makes a repository.
The keys of the `config` file are in [ostrya-config(1)](ostrya-config.1.md).
In this page, `<repo>` is the repository directory.

## Modes {#ostrya-repo-5-modes}

The key `core.mode` of `config` sets the mode of the repository.
`ostrya init --mode` writes the key, and the default mode is `bare`.
ostrya refuses to make or to open a repository in the mode `bare-split-xattrs` of the `ostree` tool.
On Linux and on macOS, ostrya makes and opens a repository in each of the six modes below, `bare` included.
A mode with a difference on macOS states it.
The mode controls how a file object is stored.
An object has the same checksum in each mode other than `bare-user-only`.
In `bare-user-only` an object records no owner, no group, and no extended attributes, and the permission bits of a regular file or a directory are masked with 0755.
The checksum covers this reduced form.

[`bare`]{#ostrya-repo-5-modes-bare}
:   A file object is a regular file or a symbolic link.
    Its inode has the owner, the group, the mode, and the extended attributes of the committed file.
    A write of a correct owner needs root.
    On macOS a symbolic link has the committed permission bits.
    On macOS a user who is not root cannot write a symbolic link with no owner read bit, because macOS checks this bit on a read of the link.
    On macOS a write of a symbolic link with the setgid bit fails if the user is not in the group of the link.
    On Linux a symbolic link always has the mode 0777.
    On macOS the kernel adds the extended attribute `com.apple.provenance` to each file, and ostrya does not read this attribute.
    On macOS a write of a file object whose committed extended attributes include `com.apple.provenance` fails, and ostrya writes no object.

[`bare-user`]{#ostrya-repo-5-modes-bare-user}
:   A file object is a regular file that the writing user owns.
    The extended attribute `user.ostreemeta` holds the committed owner, group, mode, and extended attributes.
    The inode mode of a regular file is the committed permission bits masked with 0775, with the owner read bit set.
    A symbolic link is a regular file that holds the target and one NUL byte, with the inode mode 0644.

[`bare-user-only`]{#ostrya-repo-5-modes-bare-user-only}
:   A file object is a regular file or a symbolic link with no extended attributes.
    The owner and the group read back as 0.
    The inode mode of a regular file is the committed permission bits masked with 0755.
    On macOS a symbolic link has the committed permission bits.
    On macOS a user who is not root cannot write a symbolic link with no owner read bit, because macOS checks this bit on a read of the link.
    On macOS a write of a symbolic link with the setgid bit fails if the user is not in the group of the link.
    On Linux a symbolic link always has the mode 0777.
    A commit records the owner, the group, and the mode in this reduced form, so its checksums follow from that form.

[`archive` and `archive-z2`]{#ostrya-repo-5-modes-archive}
:   A file object is a `.filez` file.
    The file holds a header with the file metadata, then the content compressed with raw DEFLATE.
    The key `archive.zlib-level` sets the compression level.
    A symbolic link is the header alone.
    The inode mode of each object is 0644.
    `ostrya init` writes `archive` as `archive-z2`.
    An HTTP server can serve the repository as static files.
    On macOS, a static HTTP server serves no static delta of the repository, because the names on disk are in hex and a client requests the base64 names.
    `ostrya serve` serves each delta by its base64 name.

[`bare-user-shared`]{#ostrya-repo-5-modes-bare-user-shared}
:   An ostrya extension for development hosts where a group of users share one repository.
    A file object has the bytes and the `user.ostreemeta` attribute of `bare-user`.
    The inode mode of each object is 0644, and the committed mode is never applied to the inode.
    A checkout copies or reflinks each regular file.
    `checkout --require-hardlinks` refuses a regular file of non-zero length.
    The `ostree` tool does not know this mode string and refuses to open the repository.
    The section PERMISSIONS gives the modes of the directories and the lock files.

[`bare-user-private`]{#ostrya-repo-5-modes-bare-user-private}
:   An ostrya extension for a host that mounts its deployments with composefs.
    A file object has the bytes and the `user.ostreemeta` attribute of `bare-user`, and the same checksums.
    The inode mode of each file object is 0400, a symbolic link included.
    ostrya sets the attribute, then the fs-verity seal on Linux, then the mode.
    macOS has no fs-verity, so on macOS the write makes no seal.
    With `[ex-integrity] fsverity=yes` on macOS, the store of a new object that is a regular file fails before the write, and the store of an object that the repository holds succeeds, as [ostrya-config(1)](ostrya-config.1.md) states.
    A process that reads a file object must run as the owner of the object or as root.
    The load of a file object reads it, for example in `ostrya ls`, `ostrya cat`, `ostrya static-delta generate`, and `ostrya composefs-image`.
    A checkout, `ostrya fsck`, `ostrya export`, `ostrya serve`, `ostrya send`, and a local pull from the repository also read file objects.
    A checkout copies or reflinks each regular file.
    `checkout --require-hardlinks` refuses a regular file of non-zero length.
    A local pull makes a hard link of a file object only from a `bare-user-private` repository.
    Each metadata object gets 0644.
    The directories, the files in `deltas/`, and the files in `tmp/` follow the rules of `bare-user`, and the directories get no forced mode.
    The `ostree` tool does not know this mode string and refuses to open the repository.

In each mode, a metadata object is stored uncompressed with the inode mode 0644.

## Objects {#ostrya-repo-5-objects}

An object is a file below `objects/`.
Its name is the SHA-256 checksum of its content, in 64 lowercase hexadecimal characters.
The first two characters name a subdirectory, and the other 62 characters and the suffix name the file:

```text
objects/<first 2 hex>/<last 62 hex>.<suffix>
```

The suffix gives the object type:

[`.commit`]{#ostrya-repo-5-objects-commit}
:   A commit: the metadata, the parent, the related objects, the subject, the body, the time, and the root dirtree and dirmeta checksums.
    Ostrya uses the related objects for the attachments of the commit, which `ostrya commit --related` writes.
    `ostrya prune` and `ostrya remote prune` keep the attachments of each commit that they keep.
    `ostrya fsck` and `ostrya remote fsck` report each attachment that is absent, partial, or defective.
    `ostrya commit --generate-composefs` names the composefs image commit of the commit as the attachment `composefs`.
    The tree of the image commit holds one file, `/root.cfs`, which is the composefs image of the tree of the commit.
    The image commit has the subject `composefs image`, the time 0, and no parent.
    `ostrya commit --oci-config` names the OCI config commit of the commit as the attachment `oci/config`.
    The tree of the OCI config commit holds one file, `/oci.json`, which is the OCI image configuration of the commit.
    The OCI config commit has the subject `oci config`, the time 0, and no parent.

[`.dirtree`]{#ostrya-repo-5-objects-dirtree}
:   A directory listing: the names and checksums of the files and of the subdirectories.

[`.dirmeta`]{#ostrya-repo-5-objects-dirmeta}
:   The owner, the group, the mode, and the extended attributes of a directory.

[`.file`]{#ostrya-repo-5-objects-file}
:   A file object in each mode other than archive.

[`.filez`]{#ostrya-repo-5-objects-filez}
:   A file object in an archive repository.

[`.commitmeta`]{#ostrya-repo-5-objects-commitmeta}
:   The detached metadata of a commit, for example its signatures.
    The checksum of a commit does not include it, so a signature can be added after the commit.
    The key `ostrya.related`, an extension of ostrya, holds the supplements of the commit.
    `ostrya prune` keeps the supplements of each commit that it keeps.
    `ostrya composefs-image --add` names the composefs image commit of the commit as the supplement `composefs`.
    A transfer into a repository whose `config` sets `keep-detached-related=false` does not store the key, as [ostrya-config(1)](ostrya-config.1.md) states.
    The keys `ostrya.x509.chains` and `ostrya.x509.crls`, extensions of ostrya, hold the X.509 certificate chains and the CRLs that the spki signatures carry, also in `summary.sig` and in a signed static delta.

[`.tombstone-commit`]{#ostrya-repo-5-objects-tombstone-commit}
:   A marker that records a commit that a prune deleted.
    `ostrya prune` writes it when the key `core.tombstone-commits` is true.

The byte layout of each object type is in `docs/en/format/index.md` of the ostrya source tree.

## Layout {#ostrya-repo-5-layout}

`ostrya init` makes the directories `objects`, `tmp`, `tmp/cache`, `refs`, `refs/heads`, `refs/remotes`, `refs/mirrors`, `state`, and `extensions`, and the file `config`.
It refuses a path that holds an entry `config` of any type with `repository exists: PATH`, exits 1, and writes nothing.
In a directory that has entries and no `config`, it keeps each entry.
It refuses a symbolic link and an entry that is not a directory at each directory that it makes, and then writes no `config`.
If the file system does not support an operation that the write of `config` needs, the create fails in each mode with `unsupported: PATH: the file system does not support an operation that the write of config needs: <cause>`.
The create then writes no `config`, and the directories that it made stay.
An example is exFAT on macOS, which has no exclusive rename and no hard link.
Where the file system has `O_TMPFILE`, it links the new `config` into place through `/proc/self/fd`, so it needs `/proc`.
The other entries below appear when a command first needs them.

[`<repo>/config`]{#ostrya-repo-5-layout-repo-config}
:   The configuration file, in the key file format.
    A new repository gets the group `[core]` with `repo_version=1`, `mode`, and the optional `collection-id`.
    A create through the ostrya library with a remotes directory also writes the key `remotes-config-dir` in the group `[ex-ostrya]`.
    `ostrya init --remotes-config-dir` writes it.
    A create through the ostrya library can also write other keys that the program gives.
    The key names the remotes directory that each open reads.
    [ostrya-config(1)](ostrya-config.1.md) lists the keys.
    Each open refuses a symbolic link at `objects` and at `config`.

[`<repo>/.lock`]{#ostrya-repo-5-layout-repo-lock}
:   The repository lock.
    Each transaction takes a shared lock, so many commits and pulls can run at the same time.
    A prune takes an exclusive lock.
    A pull that failed makes one attempt to take an exclusive lock, and holds it while it removes its markers in `state/`.
    The keys `core.locking` and `core.lock-timeout-secs` control it.
    The first lock makes the file with the mode 0660 if it is absent.
    The open follows no symbolic link and needs write access to the file.
    A symbolic link, a FIFO, a socket, a device, or a directory at `.lock` fails the lock with the error `invalid format: .lock passes through a symlink; ostrya refuses a symlink in the repository` or `invalid format: .lock is not a regular file`, and the entry stays.
    If the process cannot open a FIFO, a socket, or a device at `.lock` for write, the error is `Permission denied` in place of `is not a regular file`.
    When `core.locking` is false, ostrya does not open the file.

[`<repo>/.update.lock`]{#ostrya-repo-5-layout-repo-update-lock}
:   An ostrya extension.
    An exclusive lock that serializes each write of refs, `config`, keyrings, `summary`, `summary.sig`, and `.commitmeta` files.
    `ostrya` takes it also when `core.locking` is false.
    The file opens by the rules of `.lock`, and the errors name `.update.lock`.

[`<repo>/objects/`]{#ostrya-repo-5-layout-repo-objects}
:   The object store.
    The section OBJECTS gives its layout.
    Each read of an object refuses a symbolic link at `objects/<xx>`, with the error `invalid format: objects/<xx>/<name> passes through a symlink; ostrya refuses a symlink in the repository`.
    It refuses a symbolic link at an object that the repository mode stores as a regular file, with the same error.
    It refuses each other object that is not a regular file, with the error `invalid format: objects/<xx>/<name> is not a regular file`.
    In a `bare` or `bare-user-only` repository, a symbolic link at a `.file` object is a symbolic link object.
    The read of a FIFO does not wait for a writer.
    A listing of the objects, the device and inode cache of `ostrya commit --link-checkout-speedup`, and the resolve of an abbreviated checksum refuse a symbolic link and an entry that is not a directory at `objects/<xx>`.
    Each write of an object, of a `.commitmeta`, and of a `.tombstone-commit` refuses a symbolic link and an entry that is not a directory at `objects/<xx>`.
    The commit of a transaction keeps an object that `objects/` holds, also when another writer put it there after the transaction wrote the object.
    A transaction moves each object into `objects/<xx>` with `renameat2` and `RENAME_NOREPLACE`, or with a hard link where the file system refuses the flag.
    On macOS the move is `renameatx_np` with `RENAME_EXCL`.
    On a file system with neither such a rename nor hard links, each object write fails.

[`<repo>/refs/heads/<ref>`]{#ostrya-repo-5-layout-repo-refs-heads-ref}
:   A local ref.
    The file holds the 64 hexadecimal characters of a commit checksum and a newline.
    A `/` in the ref name makes a subdirectory.
    The file holds 4096 bytes at most, and a larger file fails each read with the error `invalid format: <path> is larger than its cap of 4096 bytes`.
    An alias is a relative symbolic link to another ref.
    An alias can also be at `refs/remotes/<remote>/<ref>` or at `refs/mirrors/<collection-id>/<ref>`, and its target can be a ref in each of these directories.
    A read of an alias does not follow the link through the file system.
    The body of the link must resolve to a path below `refs/`, and the target must be a regular file that is not an alias, with no symbolic link on its path.
    An alias that breaks this rule, or whose target is absent, names no ref: the listings and `ostrya summary -u` leave it out, and `ostrya prune` and `ostrya fsck` read no root from it.
    `ostrya refs -A --create` refuses a target that is an alias, with the error `ref not writable: <ref>: targets an alias`.
    A directory, a FIFO, a socket, or a device at the path of a ref is not a ref, and `ostrya rev-parse` of its name gives the error `not a ref: <ref>: is not a regular file`.
    Each read, write, and removal of a ref refuses a symbolic link above the ref, at each directory from `refs/` down, also at `refs/` and `refs/heads/`.
    A read gives the error `invalid format: <path> passes through a symlink; ostrya refuses a symlink in the repository`.
    The ostrya library gives the error `ref not writable: <ref>: passes through an alias` for a write.
    The `ostrya` commands read the ref before they write it, so they give the error of the read.
    A push that `ostrya receive` takes gets the error `ref '<ref>' names a directory or a path below a ref file or an alias, which a ref write cannot replace`.
    `ostrya commit --tag` gives `--tag specified but ref <ref> already exists`.
    A file system that does not tell apart names that differ only in letter case or in Unicode normalization, such as APFS by default on macOS, finds the entry `Foo` for the name `foo`.
    Each write or removal of a ref or an alias under `refs/heads`, `refs/remotes`, and `refs/mirrors` compares the name of each existing directory on the path of the ref, and of the existing ref entry, with the name in the ref, byte for byte.
    A different name gives the error `ref not writable: <ref>: collides with the existing entry <path>: the file system does not tell apart names that differ only in letter case or in Unicode normalization`, where `<path>` is the existing entry, for example `refs/heads/Foo` for the ref `foo`.
    The write then writes no ref and makes no directory below that entry.
    A removal makes the check only if the lookup of the ref finds an entry, and then removes no file.
    The removal of an absent ref removes nothing and gives no error, also if a directory on its path has a stored name that differs.
    The other checks of the path come first.
    For example, with the ref `Foo`, `ostrya commit -b foo/bar` gives `passes through a file`, `ostrya refs --create=Foo/x` gives `refs/heads/Foo is not a directory`, and an alias at `foo` gives `names an alias`.
    A removal of the ref `foo` through the ostrya library gives the same error.
    `ostrya refs --delete foo` selects the refs that start with `foo` byte for byte, so it finds no ref and removes nothing.
    A file system that stores each name in one Unicode normalization, such as HFS+, stores a composed name in the decomposed form.
    Each write of a ref or an alias compares the stored name of each directory and ref entry that it makes with the name in the ref.
    A different name makes the write remove the new entry, and gives the error `ref not writable: <ref>: is stored as <path>: the file system stores the name in another form, so the write removes the new entry`.
    For example, on HFS+ a ref whose name is the composed character U+AC00 is refused, and a ref whose name is its decomposed form U+1100 U+1161 is written.
    A transaction checks the names of each of its refs before it writes or removes the first ref.
    A ref that collides with an existing entry thus fails the transaction, and the transaction changes no ref.
    A transaction can remove the ref `Foo` and then write the ref `foo`.
    The check reads the refs as they are before the transaction, and does not compare the refs of one transaction with each other.
    Thus the write or the removal of a ref can find an entry that an earlier ref of the transaction wrote, for example the ref `foo` after the ref `Foo`, and then fails.
    A new entry that HFS+ stores in another form is also refused at its write.
    In these two cases, the refs that the transaction wrote or removed before the refused ref stay.
    On Linux Ostrya makes neither check.
    `ostrya refs --create=foo` reads `refs/heads/Foo` before the write, and gives the error `--create specified but ref foo already exists`.

[`<repo>/refs/remotes/<remote>/<ref>`]{#ostrya-repo-5-layout-repo-refs-remotes-remote-ref}
:   A ref that a pull from the remote `<remote>` wrote.
    The refspec `<remote>:<ref>` names it.
    A symbolic link at `refs/remotes/<remote>` fails each listing of `refs/remotes`, also in `ostrya prune` and `ostrya fsck`, with the error `invalid format: refs/remotes/<remote> passes through a symlink; ostrya refuses a symlink in the repository`, and `ostrya prune` then deletes nothing.

[`<repo>/refs/mirrors/<collection-id>/<ref>`]{#ostrya-repo-5-layout-repo-refs-mirrors-collection-id-ref}
:   A collection ref.
    The summary lists these refs in its collection map.
    A directory under `refs/mirrors` whose name is not a collection id is not served and not listed.
    The alias listing of the ostrya library gives each alias under such a directory.
    A symbolic link at `refs/mirrors/<collection-id>` fails each listing of `refs/mirrors`, also in `ostrya summary -u`, `ostrya prune`, and `ostrya fsck`, with the error `invalid format: refs/mirrors/<collection-id> passes through a symlink; ostrya refuses a symlink in the repository`, and `ostrya prune` then deletes nothing.
    The ostrya library writes and removes an alias at `refs/mirrors/<collection-id>/<ref>`.
    The `ostrya` command writes no alias here, and `ostrya refs -A` does not list it.
    `ostrya refs -A` and `ostrya refs --delete` with no `-c` read the aliases under `refs/mirrors`.
    A symbolic link at `refs/mirrors` or directly under it, a directory under `refs/mirrors` that cannot be read and that is not the directory of the own collection id, and a link body larger than 4096 bytes fail these two commands, and `ostrya refs --delete` then removes nothing.
    A push to the collection `<collection-id>` writes it, when `<collection-id>` is not the `collection-id` of `[core]`.
    A pull with `--collection` and `refs -c --create` write it by the same rule.
    A pull with `--mirror` writes it by the same rule for each ref of the collection `<collection-id>` that the summary of the remote states, and for each ref of the collection map of that summary.
    The refs of the own collection id are the local refs: each writer writes `refs/heads/<ref>` for that id.
    A directory `refs/mirrors/` of the own collection id comes from outside ostrya, for example from a hand edit or from the `ostree` command.
    The readers of ostrya ignore it: the resolve, the listing of `refs -c`, the alias listing, the summary, the ref listing, and the archive view of `ostrya serve` and `ostrya send`, which serves no file in it.
    `ostrya fsck` prints a line for each ref in it, and the line is not an error.
    `ostrya prune` keeps the commit of each ref in it, and never deletes such a ref.
    Remove such a ref by hand.

[`<repo>/state/<checksum>.commitpartial`]{#ostrya-repo-5-layout-repo-state-checksum-commitpartial}
:   A marker of a commit that the repository does not hold in full.
    A pull writes it before it fetches the objects of the commit, and removes it when the pull completes.
    A pull that fails removes the marker of each commit that it marked and that the repository does not hold, if it gets the lock `.lock` exclusive at the first attempt.
    Else the marker stays, and a later `ostrya prune` removes it.
    When `core.locking` is false, the pull that fails removes these markers with no lock, and can remove the marker of another pull.
    A pull with `--subpath` or `--commit-metadata-only` keeps it.
    A pull of a revision chain keeps the marker of the base commit and of each commit before the last commit of the path.
    A pull writes it empty.
    `ostrya fsck` writes it with the one byte `f` when it finds a commit that misses an object, or that has an absent or a partial attachment.
    `ostrya fsck` skips each commit that has a marker.
    An empty marker is not an error.
    Each other entry at the name counts as the marker of a fsck, and `ostrya fsck` then exits 1.
    Each writer makes `state/` if it is absent, and keeps an entry of any type that is at the name.
    A pull creates the marker with `O_EXCL` and the mode 0644 less the umask.
    `ostrya fsck` writes the marker to a temporary file `tmp/.ostrya-tmp-<pid>-<6 characters>` with the mode 0644, which the umask does not reduce, and moves the file to the name of the marker.
    With `[core] fsync`, a pull syncs `state/` after the create of each marker.
    `ostrya fsck` syncs each temporary file before the move, and syncs `state/` one time after the markers of the commits that miss an object, and one time after the markers of the commits with a broken attachment.
    Each removal of markers by a pull, a receive, or `ostrya prune` syncs `state/` one time.
    `ostrya prune` removes each marker whose commit is absent, also a symbolic link or a FIFO at the name, and keeps a directory.
    Each read, write, and removal of a marker refuses a symbolic link at `state` and an entry there that is not a directory.

[`<repo>/tmp/`]{#ostrya-repo-5-layout-repo-tmp}
:   The staging area.
    Each transaction makes a staging directory and a lock file with the same name and the suffix `-lock`.
    On Linux the staging directory is `tmp/staging-<boot-id>-<6 characters>/`, where `<boot-id>` is the boot id that `/proc/sys/kernel/random/boot_id` holds.
    On macOS the staging directory is `tmp/staging-<6 characters>/`.
    A transaction writes its objects there and moves them into `objects/` when it commits.
    Where the file system has no `O_TMPFILE`, the temporary file of an object in a staging directory is `.ostrya-tmp-<pid>-<6 characters>`.
    A symbolic link object of a `bare` or `bare-user-only` repository and a `.commitmeta` that a pull stages always use such a temporary name.
    A repository handle opens `tmp/` at its first use and keeps it.
    The open makes `tmp/` and `tmp/cache/` if they are absent, and refuses a symbolic link and an entry that is not a directory at each of them.
    Each write of a `.commitmeta` outside a transaction and of a `.tombstone-commit`, and the fs-verity probe of `[ex-integrity] fsverity=maybe`, make their temporary file in that `tmp/`.
    Each write of `config`, `summary`, `summary.sig`, a keyring of a remote, a file under `extensions/ostrya/summary/` or `extensions/ostrya/x509-crl/`, and a file in `deltas/` or `delta-indexes/` also makes its temporary file there.
    Each ref write, also a ref write at the commit of a transaction, makes its temporary file there too, and each alias write makes its temporary symbolic link there.
    `ostrya fsck` makes the temporary file of a `.commitpartial` marker there.
    If another process removes `tmp/`, these writes of the handle fail, and the caller opens the repository again.
    Each transaction makes `tmp/` and `tmp/cache/` if they are absent, and refuses a symbolic link and an entry that is not a directory at each of them.
    The lock file of a staging directory opens by the rules of `.lock`.
    A new lock file gets the mode 0600 in place of 0660.
    In a `bare-user-shared` repository, ostrya sets the mode of a new lock file to 0660, as for `.lock`.
    At the start of a transaction, ostrya can reap `tmp/`: it removes the stale entries.
    Each run of an `ostrya` command reaps at its first transaction start.
    A command that runs for a long time, such as `ostrya serve`, reaps again at most every `min(core.tmp-expiry-secs, 300)` seconds.
    With `core.tmp-expiry-secs` of 0 or less, each transaction start reaps.
    The reap removes each staging directory whose lock is free.
    It removes a staging directory with no lock file, and each other entry except a staging lock file, when the entry is older than `core.tmp-expiry-secs`.
    A staging directory whose lock name holds a symbolic link, a FIFO, a socket, a device, or a directory stays, and its lock entry stays.
    An entry whose name is not valid UTF-8 stays.
    The removal follows no symbolic link: it removes a symbolic link as the link, and the target stays.
    The removal of a directory does not go into a mount: a mount point in the tree stops the removal, and the mount point and its content stay.
    `tmp/cache/` is never removed.

[`<repo>/extensions/`]{#ostrya-repo-5-layout-repo-extensions}
:   Reserved.
    `ostrya init` makes it empty, and `ostrya serve` serves its content as stored, except `extensions/ostrya/`.
    The repository holds no symbolic link.
    A ref alias and a symbolic link object of a `bare` or `bare-user-only` repository are entries of the format, and the rule does not apply to them.
    The rule also does not apply to these entries: `<repo>/<remote>.trustedkeys.gpg` and `<repo>/gpgkeys.gpg`, which can be symbolic links, and a remotes directory in the repository, each component of its path, and each entry in it.
    The read of a symbolic link object reads its target and does not follow it.
    Each read of the files under `extensions/ostrya/summary/` refuses a symbolic link at `extensions/`, `extensions/ostrya/`, `extensions/ostrya/summary/`, and each path below it.
    Each write and each removal of these files refuses a symbolic link at the same directories and at each directory below them.
    A write of a file under `extensions/ostrya/summary/` replaces a symbolic link at the file, and a removal removes a symbolic link at the file as the link.
    The target of the link stays.
    The error names the path that ostrya opens, relative to the repository: `invalid format: <path> passes through a symlink; ostrya refuses a symlink in the repository`.
    For a directory, the path is `extensions` or `extensions/ostrya/summary`.
    For a read of a file, the path is the path of the file.
    A read of `summary`, `summary.sig`, or a file under `extensions/ostrya/summary/` also refuses a FIFO, a socket, a device, or a directory at the file, with the error `invalid format: <path> is not a regular file`, and a FIFO does not block it.
    A read of a summary by `ostrya serve` refuses a symbolic link with no error, and the server answers 404, as for a summary that does not exist.
    `ostrya serve` and `ostrya send` open `extensions/ostrya/summary/` as a directory, so they need read permission on it.

Each read, write, and removal of a file under `extensions/ostrya/x509-crl/` refuses a symbolic link at `extensions/`, `extensions/ostrya/x509-crl/`, each directory below it, and each file whose name is a CRL file name, with the same error.
A read also refuses a CRL file that is not a regular file or that is larger than 1 MiB.
The error fails the operation.

[`<repo>/extensions/ostrya/summary/`]{#ostrya-repo-5-layout-repo-extensions-ostrya-summary}
:   The summaries of the authentication items of the client groups.
    `ostrya summary -u` makes the directory and writes its files, and a summary write under `auto-update-summary` does the same.
    In the names below, `<hex>` is the SHA-256 digest, in 64 lowercase hex digits, of the text of an item.
    `ostrya summary -u` removes the files of each item that has no summary, and leaves each other entry.
    `ostrya serve` serves no path under `extensions/ostrya/`.

[`<repo>/extensions/ostrya/summary/<hex>`, `<hex>.sig`]{#ostrya-repo-5-layout-repo-extensions-ostrya-summary-hex}
:   The summary of an item, `anonymous` included, and its signatures, in the formats of `summary` and `summary.sig`.
    The summary states the mode `archive-z2`, and in a mode other than archive it names no static delta.
    `ostrya serve` and `ostrya send` serve these files as `summary` and `summary.sig`.

[`<repo>/extensions/ostrya/summary/<hex>.access`]{#ostrya-repo-5-layout-repo-extensions-ostrya-summary-hex-access}
:   The access digest of an item, in 64 lowercase hex digits and a newline.
    Each item with a summary has this file, `anonymous` included.
    `ostrya serve` and `ostrya send` serve the summary of the item only when the file holds the access digest of the current client groups.

[`<repo>/extensions/ostrya/x509-crl/`]{#ostrya-repo-5-layout-repo-extensions-ostrya-x509-crl}
:   The X.509 CRL cache of the `spki` engine.
    A pull, `ostrya pull-local`, `ostrya media import`, `ostrya static-delta apply-offline`, the receive endpoint, and `ostrya receive --one-way` make the directory and write its files: the CRLs that the X.509 check of an admission selects, also for an object that the check refuses.
    `ostrya remote fsck` of a bucket repository reads the cache and writes nothing.
    Each verify of a commit, a summary, or a static delta of the repository reads the cache.
    A verify reads only the directories of its candidate CRL signers: each anchor and each intermediate certificate of the trust, and each certificate below the leaf certificate of each chain of the signature.
    ostrya ignores each entry whose name is not 64 lowercase hex digits.
    `ostrya serve` serves no path under `extensions/ostrya/`.

[`<repo>/extensions/ostrya/x509-crl/<issuer>/`]{#ostrya-repo-5-layout-repo-extensions-ostrya-x509-crl-issuer}
:   The CRLs of one issuer and one signer key.
    `<issuer>` is the SHA-256 digest, in 64 lowercase hex digits, of the DER of the issuer name of the CRL followed by the DER of the SubjectPublicKeyInfo of the trusted signer whose key verifies the CRL.
    So the CRLs of two CA keys with one name are in two directories, and the CRL of one key does not replace the CRL of the other.
    ostrya ignores each entry whose name is not 40 lowercase hex digits.

[`<repo>/extensions/ostrya/x509-crl/<issuer>/<number>`]{#ostrya-repo-5-layout-repo-extensions-ostrya-x509-crl-issuer-number}
:   One CRL in DER.
    `<number>` is the `cRLNumber` of the CRL in lowercase hex, padded with zeros to 40 digits.
    A read takes the file with the highest number of the directory.
    A write links a new file into place, and keeps a file that exists with the same name.
    It writes no CRL when the directory holds a file with the same number or a higher number.
    After the write, it removes each file of the directory with a lower number, and never a file with a higher number, so concurrent writers need no lock.

[`<repo>/deltas/`]{#ostrya-repo-5-layout-repo-deltas}
:   The static deltas.
    `ostrya static-delta generate` writes them.
    The section STATIC DELTAS gives the layout.

[`<repo>/delta-indexes/<to 2>/<to rest>.index`]{#ostrya-repo-5-layout-repo-delta-indexes-to-2-to-rest-index}
:   The index of the static deltas that end at the commit `<to>`.
    The names take the form of the delta directories, as the section STATIC DELTAS states.
    `ostrya static-delta reindex` writes it.
    Each entry maps a delta name to the SHA-256 checksum of its superblock.

ostrya opens each path in `deltas/` and `delta-indexes/` with openat2(2), `RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS`, and opens each file with `O_NONBLOCK`.
A symbolic link at `deltas` or at `delta-indexes`, also a dangling one, stops each command that reads or writes there, also `ostrya summary -u` and `ostrya prune`, with the error `invalid format: <path> passes through a symlink; ostrya refuses a symlink in the repository`.
A symbolic link at a fanout directory that a command names stops the command with the same error.
A symbolic link at a delta directory that a command names also stops the command, but `ostrya static-delta delete` removes the link and keeps its target.
A symbolic link at a `superblock` stops each read and each listing of the delta, and `ostrya static-delta generate -n`, with the same error.
`ostrya static-delta generate` replaces a symbolic link at `superblock` with a regular file.
The listings skip a symbolic link at a fanout directory or at a delta directory.
A file at `deltas` stops each command with the error `invalid format: deltas is not a directory`.
A local pull reads the superblocks, the index files, and the part files of its source repository by the same rules, and a FIFO there stops the pull with the error `invalid format: <path> is not a regular file`.
The temporary files of a write are in `tmp/`, so `deltas/`, `delta-indexes/`, and each directory below them must be on the file system of `tmp/`.

[`<repo>/summary`]{#ostrya-repo-5-layout-repo-summary}
:   The root summary: each ref and its commit, the static deltas, and the repository metadata.
    It holds each local ref and each collection ref, whatever the client groups, and states the mode of the repository.
    `ostrya summary -u` writes it, and `ostrya summary -u -c` leaves it as it is.
    Under the key `auto-update-summary`, `ostrya receive`, `ostrya serve`, `ostrya commit`, `ostrya pull`, `ostrya pull-local`, `ostrya refs`, and `ostrya media import` also write it after a change of a ref, as [ostrya-config(1)](ostrya-config.1.md) states.
    `ostrya pull --mirror` with no ref copies the `summary` of the remote to it.
    `ostrya summary -v` and a local pull read it.
    A local pull reads `summary` and `summary.sig` of its source repository with no symbolic link followed, and refuses a file that is not a regular file.
    `ostrya serve` and `ostrya send` never serve it.
    A web server that serves the repository directory as files serves it, and with it the name of each ref.
    A summary is at most 64 MiB: `ostrya summary -u` refuses a larger summary, and ostrya refuses to read a larger file.

[`<repo>/summary.sig`]{#ostrya-repo-5-layout-repo-summary-sig}
:   The signatures of the summary.
    `ostrya summary -u --sign` and `--gpg-sign` write it.
    A summary write under `auto-update-summary` writes it with the key groups that `sign-summary` of `[ex-ostrya server]` names.
    `ostrya pull --mirror` with no ref copies the `summary.sig` of the remote to it.
    If the remote has no `summary.sig`, this file stays as it is.
    A regeneration of the summary with no key removes it.
    `ostrya summary -u -c` leaves it as it is.

[`<repo>/<remote>.trustedkeys.gpg`]{#ostrya-repo-5-layout-repo-remote-trustedkeys-gpg}
:   The trusted GPG keyring of the remote `<remote>`.
    `ostrya remote gpg-import` writes it, and `ostrya remote delete` removes it.
    A signature check takes it only as a binary OpenPGP keyring, and refuses an armored keyring by its name.
    When it exists, ostrya does not read the keyring of the remote in the remotes directory.
    The keyring can be a symbolic link, also to a file outside the repository.
    A read follows the link, opens the file with `O_NONBLOCK`, and then checks that it is a regular file.
    A read of a device at the name, also through a symbolic link, opens the device before the type check, and the open of a device with a driver can have side effects.
    ostrya refuses such a keyring as a file that is not a regular file if the open succeeds or if the device has no driver.
    Each other error of the open, for example `EACCES` for a device on a `nodev` mount, gives the error `the keyring '<remote>.trustedkeys.gpg' cannot be opened`.
    A symbolic link to an absent file is no keyring.
    `ostrya remote gpg-import` replaces a symbolic link with a regular file, and the target keeps its content.
    `ostrya remote delete` removes a symbolic link as the link, and the target stays.
    On a file system that does not tell apart names that differ only in letter case or in Unicode normalization, such as APFS by default on macOS, the keyring files of the remotes `origin` and `Origin` are one entry.
    ostrya reads the stored name of the entry before each read, write, and removal of a keyring.
    A stored name that differs from `<remote>.trustedkeys.gpg` is the keyring of another remote.
    For the remote `Origin`, a signature check, `ostrya remote gpg-list-keys`, and `ostrya remote gpg-import` then fail with the error `signature: the keyring 'Origin.trustedkeys.gpg' collides with the existing entry 'origin.trustedkeys.gpg': the file system does not tell apart names that differ only in letter case or in Unicode normalization`, and ostrya writes nothing.
    `ostrya remote delete` then removes no keyring, and removes the remote.

[`<repo>/gpgkeys.gpg`]{#ostrya-repo-5-layout-repo-gpgkeys-gpg}
:   A keyring that `ostrya show` and `ostrya log` read to check a GPG signature, when `--gpg-verify-remote` is not given.
    No command writes it.
    The keyring is a binary or an armored OpenPGP keyring of at most 4 MiB.
    When no file is at the name, ostrya trusts no key of this keyring.
    It can be a symbolic link, also to a file outside the repository.
    A read follows the link, opens the file with `O_NONBLOCK`, and then checks that it is a regular file, so a FIFO does not block it.
    ostrya refuses a file that is not a regular file with the error `the keyring 'gpgkeys.gpg' is not a regular file`.
    A symbolic link to an absent file is no keyring.
    On a file system that does not tell apart names that differ only in letter case or in Unicode normalization, ostrya also refuses an entry whose stored name differs from `gpgkeys.gpg`, for example `GPGKEYS.gpg`, as for `<remote>.trustedkeys.gpg`.

To change `config`, a ref, `summary`, `summary.sig`, a keyring of a remote, a file under `extensions/ostrya/summary/`, a file in `deltas/` or `delta-indexes/`, a `.commitmeta`, or a `.tombstone-commit`, ostrya writes a temporary file `tmp/.ostrya-tmp-<pid>-<6 characters>` and renames it over the target.
A file under `extensions/ostrya/x509-crl/` is an anonymous temporary file in `tmp/` that ostrya links into place, or a named temporary file where the file system has no `O_TMPFILE`.
A symbolic link at the target is replaced.
With `core.fsync` on, ostrya syncs the temporary file with fsync(2) before the rename.
`ostrya summary -u` removes a file `<name>.tmp-<pid>-<n>` of a summary file under `extensions/ostrya/summary/`, which an interrupted write of an older version of ostrya left there.
Such a file at the repository root stays.
`ostrya static-delta generate` removes a file `.<name>.tmp-<pid>-<n>` from a delta directory when it is one hour old or older, which an interrupted write of an older version of ostrya left there.

## Static deltas {#ostrya-repo-5-static-deltas}

A static delta holds the objects that change between two commits, or all the objects of one commit.
Its path uses a modified base64 form of the commit checksums: standard base64 with `/` changed to `_` and no trailing `=`, 43 characters in all.
On macOS the path uses the lowercase hex form of the commit checksums, 64 characters in all.

[`deltas/<to 2>/<to rest>/`]{#ostrya-repo-5-static-deltas-deltas-to-2-to-rest}
:   A delta that makes the commit `<to>` from no commit.
    `<to 2>` is the first two characters of the form of `<to>`, and `<to rest>` is the other characters.

[`deltas/<from 2>/<from rest>-<to>/`]{#ostrya-repo-5-static-deltas-deltas-from-2-from-rest-to}
:   A delta from the commit `<from>` to the commit `<to>`.

The base64 form holds upper and lower case letters.
A file system that does not tell apart names that differ only in letter case, such as APFS by default on macOS, keeps two names such as `Ab` and `aB` in one directory.
Thus ostrya on macOS reads and writes the hex form alone, and ostrya on each other system reads and writes the base64 form alone, as ostree(1) does.
A repository that is copied between macOS and another system keeps the form of the system that wrote it.
On macOS, if a delta directory of the base64 form holds a `superblock`, `ostrya static-delta list`, `ostrya summary -u`, and `ostrya static-delta reindex` fail.
`ostrya prune` keeps such a directory.
`ostrya static-delta reindex` removes each index file of the base64 form.
ostrya on macOS reads a fanout name in another letter case, such as `E4`, as its lowercase form.
The summary and the index files name each delta by the hex form on each system.
A client requests the files of a delta by the base64 path on each system, and `ostrya serve` on macOS reads the file at the hex path.

A delta directory holds the file `superblock` and the parts `0`, `1`, and up.
The superblock holds the metadata of the delta, the target commit, and the list of the parts.
A signed delta has the same file names, and its superblock is wrapped in a signed envelope.
`static-delta generate --inline` puts each part into the superblock and writes no part file.
A part starts with one byte that names its compression: 0 for none, or `x` for xz.

In the summary and in an index, the name of a delta is the hexadecimal `<to>` or `<from>-<to>`.
`ostrya prune` removes a delta when its target commit is not in the repository.

## Permissions {#ostrya-repo-5-permissions}

In each mode other than `bare-user-shared`, ostrya makes a directory with the mode 0775 less the umask.
An `objects/<xx>/` directory and a directory that a ref write makes below `refs/` get 0777 less the umask.
It writes `config`, each ref file, each metadata object, `summary`, `summary.sig`, each file in `extensions/ostrya/summary/` and `extensions/ostrya/x509-crl/`, and each file in `deltas/` and `delta-indexes/` with the mode 0644.
The section MODES gives the inode mode of a file object in each mode.

In each mode other than `bare-user-shared`, `deltas/`, `delta-indexes/`, and each directory below them get 0755 less the umask.

In a `bare-user-shared` repository, ostrya sets these modes with fchmod after it makes each entry, so the umask has no effect:

[Directories: 02770]{#ostrya-repo-5-permissions-directories-02770}
:   The repository root, if ostrya made it, each directory that `ostrya init` makes, each `objects/<xx>/` directory, each directory below `refs/`, `tmp/`, each staging directory, `extensions/`, `extensions/ostrya/`, `extensions/ostrya/summary/`, `extensions/ostrya/x509-crl/` and each directory below it, `deltas/`, `delta-indexes/`, and each directory below `deltas/` or `delta-indexes/`.
    The setgid bit makes each new entry take the group of its directory.

[Lock files: 0660]{#ostrya-repo-5-permissions-lock-files-0660}
:   `.lock`, `.update.lock`, and the lock file of each staging directory.
    Each member of the group can then take the locks.

[Objects: 0644]{#ostrya-repo-5-permissions-objects-0644}
:   Each object and each `.commitmeta`.

[Markers: 0644]{#ostrya-repo-5-permissions-markers-0644}
:   Each `state/<checksum>.commitpartial`.

[Summaries: 0644]{#ostrya-repo-5-permissions-summaries-0644}
:   `summary`, `summary.sig`, and each file in `extensions/ostrya/summary/`.

[CRLs: 0644]{#ostrya-repo-5-permissions-crls-0644}
:   Each file in `extensions/ostrya/x509-crl/`.

[Static deltas: 0640]{#ostrya-repo-5-permissions-static-deltas-0640}
:   Each `superblock`, each part file, and each index file in `deltas/` and `delta-indexes/`.
    A file that ostrya replaces gets this mode.

An entry that exists keeps its mode and its group.
ostrya sets no group owner.

## Served files {#ostrya-repo-5-served-files}

`ostrya serve` and `ostrya send` read the repository through an archive view.
The view serves these paths:

- `config`, which the view makes and does not read from disk: `[core]` with `repo_version=1`, `mode=archive-z2`, and the `collection-id` key of the repository if it is set.
  In an archive repository, the view also copies the `indexed-deltas` key if it is set.
- `refs/` and `extensions/`, as stored.
  An alias ref is served as its target.
  `extensions/ostrya/` is not served.
- `summary` and `summary.sig`: the files of the summary of the authentication item of the client, as stored.
  This summary states the mode `archive-z2`.
  In a mode other than archive, it names no static delta.
- The metadata objects, as stored.
- The `.filez` objects.
  In an archive repository the view serves them as stored, and in another mode it makes them on request.
- `deltas/` and `delta-indexes/`, in an archive repository alone.
  A client names a delta file by its base64 path.
  On macOS the view reads the file at the hex path, and a path that is not the base64 path of a delta file is not found.

The view refuses `tmp/`, `state/`, each name that starts with `.`, and each other path.

The client groups of the config give the read rights of each client, as [ostrya-config(1)](ostrya-config.1.md) states in "Read access".
A ref under `refs/heads/` or `refs/mirrors/ID/` is served when the group of the client has `r` on its name.
The view serves no file under `refs/mirrors/` of the own collection id, also to a client that reads the local ref of the same name.
`refs/remotes/` and each other path under `refs/` are not served.
`summary` and `summary.sig` give the files of the item of the client under `extensions/ostrya/summary/`, `anonymous` included.
The view never serves `summary` and `summary.sig` of the repository root.
An item with no summary, and an item whose `.access` file does not hold its access digest, get the answer of an absent path.
Objects, deltas, `config`, and the other files under `extensions/` are served to each identified client.
`ostrya serve` also serves `/_ostrya/refs/v1`, a list of refs that match a pattern, and `/_ostrya/receive/v1/`, the endpoint of a push over HTTP.
These two are not files of the repository.

## Bucket repositories {#ostrya-repo-5-bucket-repositories}

A bucket repository is a repository in archive form in an S3 bucket, at the address `s3://BUCKET[/PREFIX]`.
Each file of the repository is one object of the bucket.
The key of the object is the path of the file under `PREFIX/`.
`ostrya remote init` creates a bucket repository, `ostrya push` writes commits to it, `ostrya push-tree` writes a directory to it as a new commit, and `ostrya pull`, `ostrya remote refs`, and `ostrya remote summary` read it.
`ostrya remote fsck` checks it, and with `--delete` repairs it.
`ostrya remote prune` deletes the objects that no root reaches.
The prune roots on the attachments in the related objects of each commit that it reaches, and reads them from the commit object alone.
It reads no `.commitmeta`, so it keeps a supplement only if a ref or another root keeps it.
`ostrya remote summary -u` writes its summary.
The init, the two pushes, the repair, the prune, and the summary update take the writer lock of the bucket repository.
The prune takes the lock also with `--no-prune`.
`ostrya push-tree` makes the commit on the client, with the parent from the ref file of the branch, and signs no commit.
In the ostrya library, the feature `s3` gives the read, the init, the writer lock, the fsck, the prune, and the summary update, and the features `s3` and `push` give the two pushes.
The `ostrya` command built without its feature `s3` refuses an `s3://` address.

A push that stops before its end can leave an incomplete multipart upload, which holds storage in the bucket.
`ostrya remote prune` aborts each such upload of the repository.
Also set a lifecycle rule `AbortIncompleteMultipartUpload` on the bucket, so that the S3 server aborts such an upload after a number of days.

A bucket repository has the layout of a static archive repository, so the `ostree` command pulls it over HTTP, and the bucket needs no change.
The URL of the remote in the `ostree` command is `https://BUCKET.s3.REGION.amazonaws.com/PREFIX`, or `ENDPOINT/BUCKET/PREFIX` in path style.
The `ostree` command sends no signature, so the bucket policy must give anonymous `s3:GetObject` on `PREFIX/config`, `PREFIX/summary`, `PREFIX/summary.sig`, `PREFIX/objects/*`, `PREFIX/refs/*`, `PREFIX/deltas/*`, and `PREFIX/delta-indexes/*`.
Give no anonymous read under `PREFIX/extensions/`.
The writer lock under `PREFIX/extensions/` holds the host name and the pid of the writer, and the `ostree` command reads no key under `PREFIX/extensions/`.
A Deny statement on `PREFIX/extensions/*` for each principal also refuses the signed read of the writer lock by a writer.

S3 answers a read of an absent key with 403 when the caller has no `s3:ListBucket` on the bucket.
The `ostree` command reads a 403 for `summary.sig`, `summary`, a delta index, the superblock of a static delta, and a `.commitmeta` object as an absent file, and the pull continues.
So the anonymous policy needs no `s3:ListBucket`.
After a summary, the `ostree` command reads `config`, and a 403 for it stops the pull.
The init writes `config`, and the anonymous `s3:GetObject` on `PREFIX/config` gives it.

The `ostrya` command pulls a bucket repository from its `s3://` address with signed requests.
Its HTTP pull reads a bucket repository under this policy as the `ostree` command does: a 403 for an optional file marks the file absent, and a 403 for `config` stops the pull.

These are the keys of a bucket repository:

[`config`]{#ostrya-repo-5-bucket-repositories-config}
:   The config of the repository.
    The init writes it with the group `[core]` and the keys `repo_version=1` and `mode=archive-z2`, and with `collection-id` when the caller gives a collection id, for example with `ostrya remote init --collection-id`.
    With a zlib level, for example with `ostrya remote init --zlib-level`, the group `[archive]` with the key `zlib-level` follows.
    A bucket repository with a collection id is the primary server of that collection.
    The init refuses a bucket that holds a `config`, so the collection id of a bucket repository never changes.
    A push, a prune, and a summary update need the `config`, and refuse a mode other than `archive-z2` and `archive`, a collection id that fails the collection-id rule, a `tombstone-commits`, `indexed-deltas`, or `keep-detached-related` that is not a boolean, and a `zlib-level` that is not an integer.
    A push builds each `.filez` that it uploads at the `zlib-level` of this `config`, 6 when the key is absent.
    A push of commits from an archive repository uploads each `.filez` as it is stored.
    A push removes `ostrya.related` from each `.commitmeta` that it uploads when this `config` sets `keep-detached-related=false` in `[ex-ostrya]`.
    A prune also refuses a `config` that sets `tombstone-commits=true` in `[core]`.

[`summary`, `summary.sig`]{#ostrya-repo-5-bucket-repositories-summary}
:   The summary of the repository and its signatures.
    `ostrya remote summary -u` writes them, `summary` first and then `summary.sig` when it has a signing key.
    The summary holds the refs of `refs/heads/`, the refs of each `refs/mirrors/<id>/` in its collection map, and each static delta with a superblock.
    The update never deletes `summary.sig`, so a bucket repository that holds one refuses an update with no signing key.
    Between the two writes, a pull that verifies the summary refuses it.
    If the write of `summary.sig` fails after the write of `summary`, the update fails with an error that states that the two keys can fail to match, and an update again with the same signing keys writes a matching pair.
    A push and a prune write no summary, and leave these two keys as they are.
    A prune keeps each commit that the summary names, with no parent, and the attachments of that commit.
    A summary that names a static delta that a prune deleted stays as it is until an update of the summary.
    A pull of a named ref with no summary check reads the ref file when the summary does not list the ref.
    A pull that verifies the summary reads no ref file.
    A pull of a ref that the summary lists takes the commit of the summary, so after a push moves that ref, the pull takes the old commit until an update of the summary.
    A pull with `--mirror` and no named ref, a pull that verifies the signature of the summary, `ostrya pull --collection`, `ostrya remote refs`, and `ostrya remote summary` need a summary.
    A commit operand names a commit by its checksum, as [ostrya-pull(1)](ostrya-pull.1.md) states.
    A pull and `ostrya pull --collection` whose operands are all commit operands read no summary, and need none.
    `ostrya pull --collection` reads the refs of the collection from the summary alone.
    In a pull with no operand or with an operand that is not a commit operand, it skips a bucket repository with no summary.
    `ostrya remote fsck` reports a summary that differs from the ref files or from the deltas as a note, and a summary that names a commit or a delta that the bucket does not hold as an error.

[`objects/<xx>/<62 hex digits>.<ext>`]{#ostrya-repo-5-bucket-repositories-objects-xx-62-hex-digits-ext}
:   The objects, in lowercase hex.
    `<ext>` is `commit`, `commitmeta`, `dirtree`, `dirmeta`, `filez`, or `tombstone-commit`.
    Each other key under `objects/` is a stray key.
    `ostrya remote fsck` reports each stray key, and no command deletes one.
    `ostrya remote prune` deletes each object that no root reaches, and leaves each `tombstone-commit`.

[`refs/heads/<name>`]{#ostrya-repo-5-bucket-repositories-refs-heads-name}
:   The refs of the repository, and of its own collection.

[`refs/mirrors/<id>/<name>`]{#ostrya-repo-5-bucket-repositories-refs-mirrors-id-name}
:   The refs of the collection `<id>`, which the repository mirrors.
    `<id>` passes the collection-id rule and is at most 255 bytes.
    No writer writes `refs/mirrors/` of the own collection id.
    A push and `ostrya remote summary -u` skip each key of that directory.
    `ostrya remote prune` keeps the commit of each ref of that directory, and `ostrya remote fsck` gives each such key a note.
    A push reads the ref files of the ref directory that it writes alone, and refuses a key in that directory that is not a ref name.
    It does not check the keys under `refs/` outside that directory.

[`deltas/`, `delta-indexes/`]{#ostrya-repo-5-bucket-repositories-deltas}
:   The static deltas and their index files, in the layout of the section STATIC DELTAS.
    `ostrya remote prune` deletes each delta whose target commit is not in the bucket after the prune, the `superblock` first, also a delta with no superblock.
    It leaves each key under `deltas/` that is not a key of a bucket repository, and each key under `delta-indexes/`.

[`state/<checksum>.commitpartial`]{#ostrya-repo-5-bucket-repositories-state-checksum-commitpartial}
:   The marker of a commit whose tree misses objects, with the one byte `0x66`, in lowercase hex.
    `ostrya remote fsck --delete` writes it for each commit that reaches a missing or a bad object of a tree, before it deletes the bad objects, and deletes the marker of each commit whose tree is whole.
    A push of a ref whose commit has a marker uploads the objects of the tree that the bucket lacks, and then deletes the marker.
    After a repair that failed, run `ostrya remote fsck --delete` again before a push: until then, the bad objects of a commit with a marker can stay in the bucket, and a push uploads no object that the bucket holds.
    `ostrya remote prune` deletes the marker of each commit that is not in the bucket after the prune, and keeps each other key under `state/`.
    Each other commit object of a bucket repository has its whole tree in the bucket.

[`extensions/ostrya/lock`]{#ostrya-repo-5-bucket-repositories-extensions-ostrya-lock}
:   The writer lock.
    A writer holds it while it changes the repository, and removes it at the end.
    A read takes no lock.
    The lock is a key file with the group `[lock]` and the keys `id`, `host`, `pid`, `operation`, and `started`.
    `id` is 64 lowercase hex digits, and identifies one run of one writer.
    `operation` is `init`, `push`, `prune`, `summary`, or `fsck`.
    `started` is the time at which the writer took the lock, in seconds since the epoch, UTC.
    The lock has no expiry time: a lock that a writer leaves stays until a break of the lock removes it.
    The `ostree` tool does not read this key.

[`extensions/ostrya/lock-probe`]{#ostrya-repo-5-bucket-repositories-extensions-ostrya-lock-probe}
:   The probe of the writer lock.
    Its body is 18 ASCII bytes: the text `ostrya lock probe` and a line feed.
    Before a writer sends a request to the lock, it writes the probe with `If-None-Match: *`, and writes it again if the first request wrote it.
    A server that writes the second request ignores the header, so the lock gives no exclusion: the writer stops, and it writes no lock.
    A take of the lock writes the key if it is absent, and no writer deletes it.
    Do not delete the key, and do not set an expiry rule on it: a delete between the two requests of a probe stops the writer.
    The `ostree` tool does not read this key.

## Removable media {#ostrya-repo-5-removable-media}

Removable media carry the commits of collection refs to a host with no network.
The media repository is `MOUNT/.ostree/repo` on a mounted volume, in the layout that `ostree create-usb` writes, so `ostree find-remotes --pull` reads it.
`ostrya media export` writes it, and the ostrya library writes it with `Repo::export_media`.

A new media repository is an archive repository, with `indexed-deltas=true` in `[core]`.
An existing media repository keeps its mode and its `collection-id`, and gets `indexed-deltas=true`.
Each ref of the collection `<id>` is `refs/mirrors/<id>/<name>`, or `refs/heads/<name>` when `<id>` is the `collection-id` of the media repository.
The media repository holds each commit at depth 0, with its `.commitmeta` and the full set of its attachments as loose objects.
The full set is the attachments of its related objects, and the attachments of each attachment.
It holds no static delta of the export.
The summary of the media repository is unsigned: an export removes `summary.sig`.
The summary holds no `ostree-metadata` anchor commit, and the export writes no file under `extensions/ostrya/summary/`.

A vfat or an exFAT volume keeps no modes, no owner, no hardlink, no symlink, and no xattr.
The modes of the files and the directories come from the mount options `fmask` and `dmask`.
With `fmask=0177,dmask=0077`, the owner of the mount alone can read the media repository.
FAT32 refuses a file of 4 GiB or more.
vfat and exFAT compare names with no case.

The media finder of the client reads these paths on each mounted volume, in this order: each entry of `MOUNT/.ostree/repos.d/` in the byte order of the names, `MOUNT/.ostree/repo`, `MOUNT/ostree/repo`, and `MOUNT/var/lib/flatpak/repo`.
The path of a candidate must not cross a mount point.
A btrfs subvolume of the volume is no mount point.
The finder reads the `summary` of each candidate, and the `config` of a candidate whose summary lists a collection ref.
The media repository of a volume is the first candidate whose summary lists a collection ref.
The finder skips the client repository.
`ostrya media import` finds the media repository with the media finder of the client.

## Extensions {#ostrya-repo-5-extensions}

These parts of the layout are extensions of ostrya:

- the mode `bare-user-shared` and its permissions;
- the mode `bare-user-private` and the mode 0400 of its file objects;
- the lock file `.update.lock`;
- the directory `extensions/ostrya/summary/` and its files;
- the X.509 CRL cache `extensions/ostrya/x509-crl/` and its files;
- the writer lock `extensions/ostrya/lock`, its probe `extensions/ostrya/lock-probe`, and the markers `state/<checksum>.commitpartial` of a bucket repository;
- the temporary names `tmp/.ostrya-tmp-*` and `<name>.tmp-<pid>-<n>`;
- the config groups `[ex-ostrya]`, `[ex-ostrya server]`, `[ex-ostrya client "NAME"]`, `[ex-ostrya trust "NAME"]`, and `[ex-ostrya key "NAME"]`;
- the remote keys `push-url`, `push-branches`, `pull-branches`, `ssh-command`, `receive-command`, `push-token-file`, `push-user`, `pull-url`, `send-command`, `s3-region`, `s3-endpoint`, `s3-addressing`, and `s3-profile`.

The `ostree` tool keeps the extension keys when it writes `config`, and ignores them.

ostrya does not write these entries of the ostree layout: `tmp/cache/summaries/`, `uncompressed-objects-cache/`, and `.payload-link` objects.

## Files {#ostrya-repo-5-files}

ostrya also reads these files outside the repository, and writes the files of the remotes directory:

[`<remotes-dir>/*.conf`]{#ostrya-repo-5-files-remotes-dir-conf}
:   The remotes of the remotes directory of the repository.
    The `ostrya` command selects the directory in this order: the option `--remotes-config-dir`, the key `remotes-config-dir` of `[ex-ostrya]` in `config`, then `/etc/ostree/remotes.d` for the system repository.
    A relative value of the key names a directory in the repository directory, and a relative value with a `..` component is refused.
    A relative value of `--remotes-config-dir` is relative to the current directory.
    A program gives the directory through the ostrya library, and the library detects no system repository.
    ostrya follows a symbolic link at each component of the path of the directory.
    A read also follows a symbolic link at each entry in the directory.
    A write replaces a symbolic link at an entry with a regular file, and a removal removes the link, and the target of the link stays.
    Each open of the repository reads each file, and refuses a file larger than 1 MiB.
    `ostrya remote add` writes a new remote into the file `<remote>.conf`, at mode 0666 with the umask applied, when `add-remotes-config-dir` of `[core]` is true in effect.
    Else it writes the remote into `config`.
    [ostrya-config(1)](ostrya-config.1.md) states the value in effect of the key.
    It creates an absent directory and each absent parent at mode 0777 with the umask applied.
    In a `bare-user-shared` repository, each directory that it creates for a relative value of the key gets mode 02770.
    ostrya writes each file through a temporary file `.ostrya-tmp-<pid>-<6 characters>` in the directory and a rename.
    With `core.fsync` on, ostrya syncs the temporary file and the directory with fsync(2).
    A rewrite of a regular file keeps its permission bits, and does not keep its owner.
    A rewrite of a symbolic link replaces the link with a regular file at mode 0666 with the umask applied, and the target keeps its content.
    On a file system that does not tell apart names that differ only in letter case or in Unicode normalization, such as APFS by default on macOS, a write of `<remote>.conf` refuses an existing entry whose name differs from `<remote>.conf` in this way, for example `origin.conf` for the remote `Origin`.
    The error is `i/o error: <dir>/Origin.conf collides with the existing entry <dir>/origin.conf: the file system does not tell apart names that differ only in letter case or in Unicode normalization`, and ostrya writes nothing.
    On a file system that stores each name in one Unicode normalization, such as HFS+, ostrya compares the stored name of a new `<remote>.conf` with the name.
    A different name makes ostrya remove the new file, and gives the error `i/o error: <dir>/<remote>.conf is stored as <dir>/<stored name>: the file system stores the name in another form, so the write removes the new entry`.
    ostrya makes the temporary file in the remotes directory, outside `tmp/`.
    A crash can leave a temporary file, and ostrya does not remove it.
    The update lock of the repository covers each write.
    Two repositories that share one remotes directory do not exclude each other.
    [ostrya-config(1)](ostrya-config.1.md), "Remotes directory", gives the rules of the read and the write.

[`/etc/ostree/remotes.d/*.conf`]{#ostrya-repo-5-files-etc-ostree-remotes-d-conf}
:   The remotes directory of the system repository.
    The system repository is the directory of `/ostree/repo`, by device and inode, also through a symlink or a bind mount.
    The `ostrya` command uses this directory for the system repository when no option and no key give a remotes directory.
    The `ostree` tool uses it for the system repository alone.

[`<remotes-dir>/<remote>.trustedkeys.gpg`]{#ostrya-repo-5-files-remotes-dir-remote-trustedkeys-gpg}
:   The trusted GPG keyring of the remote `<remote>` in the remotes directory of the repository.
    ostrya reads it only when `<repo>/<remote>.trustedkeys.gpg` is absent, and never writes it.
    A repository with no remotes directory reads no such file.
    A signature check and `ostrya remote gpg-list-keys` read it.
    A signature check takes it only as a binary OpenPGP keyring, as it takes `<remote>.trustedkeys.gpg` in the repository, and refuses an armored keyring by its path.
    On a file system that does not tell apart names that differ only in letter case or in Unicode normalization, a file whose stored name differs from `<remote>.trustedkeys.gpg` is the keyring of another remote.
    The read then fails with an error that names both files, as for the keyring in the repository, and reads no key of the file.

[`<path in a key>`]{#ostrya-repo-5-files-path-in-a-key}
:   The keys `gpgkeypath`, `verification-ENGINE-file`, `verification-spki-ca-file`, `verification-spki-intermediates-file`, `verification-spki-crl-file`, `tls-ca-path`, `tls-client-cert-path`, `tls-client-key-path`, and `push-token-file` of a remote, `gpgkeypath`, `verification-ENGINE-file`, `verification-spki-ca-file`, `verification-spki-intermediates-file`, and `verification-spki-crl-file` of a trust group, and `secret-key-file`, `certificate-chain-file`, and `crl-file` of a key group name files.
    A relative path in `config` is relative to the repository root, and a relative path in a `.conf` file is relative to the remotes directory.
    A relative path with a `..` component is refused.
    A read follows a symbolic link at each component of the path, also to a file outside the repository, and refuses each file that is not a regular file.
    ostrya never writes these files.
    [ostrya-config(1)](ostrya-config.1.md), "Paths in keys", gives the rules.

[`/usr/share/ostree/trusted.gpg.d/*.gpg`]{#ostrya-repo-5-files-usr-share-ostree-trusted-gpg-d-gpg}
:   The global trusted GPG keyrings.
    If `OSTREE_GPG_HOME` is set and is not empty, ostrya reads the keyrings in that directory in place of this one.
    ostrya reads each regular file whose name ends in `.gpg`, in name order, and skips a symlink and a subdirectory.
    Each file must be a binary OpenPGP keyring, and ostrya refuses an armored file by its path.
    A remote reads these keyrings only when neither `<remote>.trustedkeys.gpg` exists, in the repository or in the remotes directory.
    An empty `<remote>.trustedkeys.gpg` exists, and stops the read of this directory.

[`/etc/ostree/trusted.<engine>`, `/etc/ostree/trusted.<engine>.d/`]{#ostrya-repo-5-files-etc-ostree-trusted-engine}
[`/usr/share/ostree/trusted.<engine>`, `/usr/share/ostree/trusted.<engine>.d/`]{#ostrya-repo-5-files-usr-share-ostree-trusted-engine}
:   The system trusted keys of the signature engine `<engine>`, which is `ed25519` or `spki`.

[`/etc/ostree/revoked.<engine>`, `/etc/ostree/revoked.<engine>.d/`]{#ostrya-repo-5-files-etc-ostree-revoked-engine}
[`/usr/share/ostree/revoked.<engine>`, `/usr/share/ostree/revoked.<engine>.d/`]{#ostrya-repo-5-files-usr-share-ostree-revoked-engine}
:   The system revoked keys of the signature engine `<engine>`.
    Each file of the trusted and revoked keys, and each file in a `.d` directory, has the form of its engine.
    An `ed25519` file holds one base64 key on each line.
    An `spki` file holds PEM `PUBLIC KEY` blocks, and ostrya ignores the text outside the blocks.
    An empty file, or a file of white space only, adds no keys.
    In an `spki` file, white space is space, horizontal tab, line feed, form feed, and carriage return.
    ostrya refuses an `spki` file with a block of another label, a block that does not decode, or no block.
    A refused file fails the verify, also a file of the revoked keys.

[`/etc/ostree/trusted.x509`, `/etc/ostree/trusted.x509.d/`]{#ostrya-repo-5-files-etc-ostree-trusted-x509}
[`/usr/share/ostree/trusted.x509`, `/usr/share/ostree/trusted.x509.d/`]{#ostrya-repo-5-files-usr-share-ostree-trusted-x509}
:   The system X.509 trust anchors of the `spki` engine, in PEM `CERTIFICATE` blocks.
    A remote with `verification-spki-identity` trusts them, and a remote without it reads none.
    A trust group reads none.
    `ostrya sign --verify --remote=NAME` and `ostrya summary --verify --remote=NAME` read them by the rule of the remote.
    `ostrya sign --verify`, `ostrya summary --verify`, `ostrya static-delta verify`, and `ostrya static-delta apply-offline` with `--x509-identity` and no key read them too, and the files of the same names in each `--keys-dir`.
    ostrya reads `/etc/ostree` first, then `/usr/share/ostree`.
    In each directory, it reads the file, then each regular file of the `.d` directory in name order, and skips a symlink in the `.d` directory.
    The key of each certificate is of a key type of the engine.
    An empty file, or a file of white space only, adds no anchor.
    ostrya refuses a file with a block of another label, a block that does not decode, a certificate of another key type, or no block.
    A key in `revoked.spki` removes each anchor that holds it.
    A certificate that more than one file gives, byte for byte, is one anchor.
    `/usr/share/ostree` comes with the OS image, so its anchors change with the OS.
    [ostrya-config(1)](ostrya-config.1.md), "Rotation of an X.509 root", gives the procedure to replace a root.

[`/etc/ostree/crl.x509`, `/etc/ostree/crl.x509.d/`]{#ostrya-repo-5-files-etc-ostree-crl-x509}
[`/usr/share/ostree/crl.x509`, `/usr/share/ostree/crl.x509.d/`]{#ostrya-repo-5-files-usr-share-ostree-crl-x509}
:   The system X.509 CRLs of the `spki` engine, in PEM `X509 CRL` blocks.
    A remote with an X.509 trust reads them.
    A trust group reads none.
    A verify with `--remote=NAME` reads them by the rule of the remote.
    `ostrya sign --verify`, `ostrya summary --verify`, `ostrya static-delta verify`, and `ostrya static-delta apply-offline` read them when the run has an anchor, also with a key, and a run with no key also reads the files of the same names in each `--keys-dir`.
    ostrya reads `/etc/ostree` first, then `/usr/share/ostree`.
    In each directory, it reads the file, then each regular file of the `.d` directory in name order, and skips a symlink in the `.d` directory.
    A file has a cap of 1.5 MiB.
    An empty file, or a file of white space only, adds no CRL.
    ostrya refuses a file with a block of another label, a block that does not decode, or no block, and a file with a CRL that the path check does not use: a CRL with no `cRLNumber`, a `cRLNumber` longer than 20 octets, or an issuing distribution point, or a CRL that the parser refuses.
    The error is `the CRL file '<path>': x509 CRL <n>: <reason>`.

[`/proc/sys/kernel/random/boot_id`]{#ostrya-repo-5-files-proc-sys-kernel-random-boot-id}
:   The boot id of the system.
    ostrya reads it on Linux alone, at the start of a transaction, and keeps the id for each later transaction of the process.
    ostrya puts the id in the name of each staging directory.
    If the read fails or gives an empty id, the transaction fails at its start.
    The removal of a stale staging directory does not read it.
    macOS has no such file.

[`/proc/self/mountinfo`]{#ostrya-repo-5-files-proc-self-mountinfo}
:   The mount table of the process.
    The media finder reads the mount point and the file system type of each mount, and refuses a table larger than 16 MiB.
    For each mount point, it uses the last line of the table alone.
    It skips the root mount, the pseudo file systems, and the network file systems.
    It also skips a mount whose directory any user can write, with or without the sticky bit, such as `/tmp`, `/dev/shm`, or a tmpfs with the mode 1777.
    ostrya reads it on Linux alone.
    On macOS the media finder reads no mount table, so `ostrya media import` finds a media repository only with `--mount`.

[`~/.aws/credentials`, `~/.aws/config`]{#ostrya-repo-5-files-aws-credentials}
:   The shared AWS credentials file and config file of a command that reads or writes a bucket repository at an `s3://` address.
    The `ostrya` command built without its feature `s3` refuses an `s3://` address, and does not read them.
    `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE` name other paths.
    ostrya reads the section `[PROFILE]` of the credentials file, and the sections `[default]`, `[profile NAME]`, and `[services NAME]` of the config file.
    ostrya reads at most 1 MiB of each file, and refuses a larger file.
    ostrya does not write these files.

`ostrya serve` also reads the files that these keys of `[ex-ostrya server]` name, in the repository directory or outside it:

[`tls-cert`, `tls-key`, `tls-client-ca`]{#ostrya-repo-5-files-tls-cert}
:   The PEM certificate chain of the server, its private key, and the CA certificates that verify a client certificate.
    A relative path in a key is relative to the repository root, and ostrya refuses a relative path with a `..` component.
    An option of `ostrya serve` with the name of a key replaces the key, and a relative path in an option is relative to the current directory.
    The read follows a symbolic link at each component of the path, also to a file outside the repository.
    It opens the file with `O_NONBLOCK`, and refuses each file that is not a regular file, so a FIFO does not block it.
    `ostrya serve` reads each file one time, at start, and refuses a file larger than 1 MiB.

## See also {#ostrya-repo-5-see-also}

[ostrya(1)](ostrya.1.md),
[ostrya-config(1)](ostrya-config.1.md),
[ostrya-init(1)](ostrya-init.1.md)
