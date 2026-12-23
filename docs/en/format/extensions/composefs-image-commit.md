# The composefs image commit {#format-extensions-composefs-image-commit}

A commit of Ostrya can name a second commit that holds the composefs image of
its tree. This document calls the first commit A and the second commit C, the
image commit. The tool writes no image commit. It reads C as a usual commit.

You can verify each fact below with these sources:

- a run of `ostrya commit --generate-composefs` and of `ostrya composefs-image
  --add`
- the library calls `Transaction::write_composefs_commit`,
  `Repo::add_composefs_supplement`, and `Repo::open_composefs_image`
- a check of the objects

The shape of C:

- The root directory holds one entry, the regular file `root.cfs`. Its content
  is the image that an export of the tree writes with the verity digests of the
  files ([composefs](../composefs.md)). If the caller of
  `Transaction::write_composefs_commit` gives an entry hook, the content is the
  image of the same export with that hook.
- The file object of `root.cfs` has the owner `0:0`, the mode `0100400`, and no
  extended attributes. In `archive` mode it is a `.filez` object, and in each
  other mode it is a loose `.file` object with the raw image.
- The root dirmeta has the owner `0:0`, the mode `040755`, and no extended
  attributes.
- The commit has the subject `composefs image`, an empty body, the timestamp 0,
  and no parent. Its metadata dict is empty: it holds no
  `ostree.composefs.digest.v0` and no `ostree.sizes`. Field 2 is empty, and the
  write adds no detached metadata.
- The shape is fixed. As a result, the same image gives the same C in each
  transaction.
- The write streams the image to an unnamed temp file in the staging directory,
  and then streams that file into the content object. The content object gets
  the seal, the compression, and the sync of the repository mode.
- A completed write of C adds no entry to the `ostree.sizes` of A ([The
  `ostree.sizes` key](../metadata-objects.md "The `ostree.sizes` key")).

The names:

- A names C by the name `composefs`, as the attachment `composefs` in field 2
  ([Related commits](related-commits.md)), as the supplement `composefs` in
  `ostrya.related`, or as both.
- If A has both, the attachment has priority.
- Each transfer that carries the attachments of a commit carries the attachment
  `composefs` and C with it. No transfer follows a supplement, so the supplement
  `composefs` is local to a repository.

The writers:

- `ostrya commit --generate-composefs` builds the image of the tree of A one
  time. In the transaction of A, it writes C, and then A with the key
  `ostree.composefs.digest.v0` and the attachment `composefs` that names C. The
  key is the fs-verity digest of `/root.cfs`. The option turns on
  `--generate-composefs-metadata`. The attachment makes A different from the
  commit that `--generate-composefs-metadata` alone writes for the same tree.
  The command refuses `--related`, `--replace-related`, and `--drop-related`
  with the name `composefs` before it takes the repository lock. C replaces an
  attachment `composefs` that `--inherit-relateds` copies. If the repository
  holds C and marks it partial, the command refuses C with the reason
  `which is partial` of the attachment check. In that case, it writes no object
  and no ref. With `--skip-if-unchanged` and a tree that is equal to the tree of
  the parent, the command builds the image and compares C and the other
  attachments with the attachments of the parent. If they are equal, the command
  skips the commit and writes nothing, also when the repository holds C partial
  or does not hold C.
- `ostrya composefs-image --add A` writes C and the supplement `composefs` of A,
  in one transaction:
  1. It refuses an A whose field 2 has the attachment `composefs`, with the text
     `commit A names its composefs image commit C as an attachment; a supplement
     is not written`. It then refuses an A that carries no key
     `ostree.composefs.digest.v0`, with the text `commit A carries no
     ostree.composefs.digest.v0; a supplement is not written (commit
     --generate-composefs-metadata or --generate-composefs writes a commit that
     carries the key)`. The lookup below refuses a supplement of such an A.
  2. If A has the supplement `composefs` and its C passes the checks of the
     lookup below, the command writes nothing. In `archive` mode, the check of
     the digest inflates the `.filez` object of `root.cfs` and streams it
     through the fs-verity hasher. The seal rule of the lookup does not apply in
     this mode. If the check fails with the defect of a `/root.cfs` with no
     seal, the command streams the file through the fs-verity hasher. If the
     digest is the value of the key, the build gives the same object. The
     command then fails with that defect and writes nothing. Else the command
     replaces the entry, as it does for each other defect. An object with no
     seal can come from a write before the repository set `[ex-integrity]
     fsverity=yes`.
  3. Else it builds the image of the tree of A. If the fs-verity digest of the
     image is not the value of the key, it refuses A and names both digests.
     With `fsverity=yes`, the object of `root.cfs` of the built C must have the
     seal of the lookup. The transaction does not write an object that the
     repository already holds, so this object can have no seal. If the object
     has no seal, the command fails with the defect of a `/root.cfs` with no
     seal and writes nothing. This check does not apply in `archive` mode.
  4. It writes C and sets the supplement `composefs` of A to C. If A has an
     entry `composefs`, the C of that entry failed a check in step 2, and the
     new entry replaces it. The write of the supplement keeps the other entries
     of `ostrya.related` and the other keys of the `.commitmeta`. The
     transaction does not write an object that the repository already holds. If
     the entry names the C that the build gives, and the object of its
     `root.cfs` is changed on disk, the command writes the same entry. The
     changed object stays in the repository. A changed object is a defect that
     `fsck` reports. With `fsverity=yes`, step 3 refuses such an object if it
     has no seal.
  5. If the repository marked C partial before the command, the command removes
     the partial marker after the transaction commits. On a refusal, the command
     writes no object and no supplement.
- Both writers accept an `archive` repository, where `root.cfs` is a `.filez`
  object.

A pull with the default config copies the `.commitmeta` of A, with the
supplement `composefs`, and does not copy C. The lookup then fails with the
defect `which the repository does not hold` until `composefs-image --add` writes
C again. If `[ex-ostrya] keep-detached-related` of the destination repository is
`false`, the pull drops `ostrya.related`, and A names no image commit ([The
switch of the destination](related-commits.md "The switch of the destination")).

The key `ostree.composefs.digest.v0` of A is optional. It records the fs-verity
digest of the image that an export of the tree of A writes with the verity
digests of the files and no entry hook. The digest of an image with labels or
other metadata of an entry hook never goes under the key. Such an image can only
be the attachment of A. The lookup uses the key only for a supplement. It
compares the key with the digest of `/root.cfs`. For an attachment, the lookup
does not read the key. The checksum chain from A to C, the tree of C, and
`/root.cfs` binds the image to A. The lookup builds no image to check the key of
A. The mount daemon also compares the key with the digest of a built image under
`[ex-integrity] fsverity=yes`, as [The mount daemon
protocol](mountd-protocol.md) states.

The lookup of the image of A:

1. The lookup refuses an `archive` repository before it reads a file. The
   repository stores `/root.cfs` compressed, and a mount needs the raw image.
2. It reads the commit object of A and each entry of field 2. A defective entry
   fails the lookup, even if its name is not `composefs`. Two entries with the
   name `composefs` fail the lookup.
3. If field 2 has the entry `composefs`, C is that entry. The lookup does not
   read the `.commitmeta` of A.
4. Else the lookup reads the `.commitmeta` of A and each entry of
   `ostrya.related`, with the same rules. If `ostrya.related` has the entry
   `composefs`, C is that entry.
5. Else A names no image commit, and the lookup gives no image. It does not read
   `[ex-integrity] fsverity`.
6. The lookup reads the key of A only if A names C as a supplement. It does not
   check the state of A, so a partial A gives its image.
7. It checks C in the order below. Each failure is an error that names A, the
   source, C, and the defect. After a failure, the lookup does not try the other
   source. The checks and the texts of their defects are:
   - For a supplement, A carries the key. The text of the defect is `and the
     commit carries no ostree.composefs.digest.v0`. The lookup reads no part of
     C before this check.
   - The repository holds C: `which the repository does not hold`.
   - The repository does not mark C partial: `which is partial`.
   - The root directory holds the entry `root.cfs`: `whose tree holds no
     /root.cfs`.
   - The entry `root.cfs` is not a directory: `whose /root.cfs is not a regular
     file`.
   - The root directory holds no other entry: `whose tree holds the entry NAME
     next to /root.cfs`.
   - The file object of `root.cfs` is not a symlink: `whose /root.cfs is not a
     regular file`.
   - If the repository sets `[ex-integrity] fsverity=yes`, the file object of
     `root.cfs` is sealed with fs-verity with SHA-256, 4096-byte blocks, no
     salt, and its full size, for both sources: `whose /root.cfs has no
     fs-verity seal with SHA-256, 4096-byte blocks, no salt, and its full size`.
   - For a supplement, the fs-verity digest of `/root.cfs` is the value of the
     key: `whose /root.cfs has the fs-verity digest ACTUAL, and the commit
     records EXPECTED`.
8. If the repository holds C complete and does not hold the root dirtree of C or
   the file object of `root.cfs`, the lookup fails with the error of the read.

The full text of a refusal is `composefs image of commit A: SOURCE composefs
names commit C, DEFECT`, where `SOURCE` is `attachment` or `supplement`.

The lookup does not check the owners, the modes, or the extended attributes of
C. For an attachment, the lookup gives `/root.cfs` with no check of its content.

For a supplement, the digest of `/root.cfs` comes from the kernel if the file is
sealed with fs-verity with SHA-256, 4096-byte blocks, no salt, and its full
size. Else the lookup streams the file through the fs-verity hasher in chunks of
128 KiB, one time. The lookup measures the digest through the descriptor that it
gives, at offset 0.
