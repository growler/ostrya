# The OCI config commit {#format-extensions-oci-config-commit}

A commit of Ostrya can name a second commit that holds an OCI image
configuration. The configuration gives the command, the environment, and the
other settings of a container that runs the tree of the first commit. This
document calls the first commit A and the second commit C, the OCI config
commit. The tool reads C as a usual commit.

You can verify each fact below with these sources:

- a run of `ostrya commit --oci-config`
- the library calls `Transaction::write_oci_config_commit` and
  `Repo::read_oci_config`
- a check of the objects

The shape of C:

- The root directory holds one entry, the regular file `oci.json`. Its content
  is the JSON text that the caller gives, with no change. The text has at most
  1,048,576 bytes.
- The file object of `oci.json` has the owner `0:0`, the mode `0100644`, and no
  extended attributes.
- The root dirmeta has the owner `0:0`, the mode `040755`, and no extended
  attributes.
- The commit has the subject `oci config`, an empty body, the timestamp 0, and
  no parent. Its metadata dict is empty: it holds no `ostree.sizes`. Field 2 is
  empty, and the write adds no detached metadata.
- The shape is fixed. As a result, the same text gives the same C in each
  transaction and in each repository mode. A change of the whitespace gives
  another C.

An example of the text, 78 bytes with no newline at the end:

```json
{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}
```

This text gives these objects:

- the file object
  `29a9e5b5c8306c613f0bf7936488e346e9277dfe619697a25fcc2f0b04240e04`
- the root dirmeta
  `446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488`
- the root dirtree
  `f96c62c9a91bcb6997cabb695f3786795b5391ede7172ee6188cf0b6e05cec36`
- the commit `46004cf52c0f0d2679ca661e72046511aec3b0610ddde0d1852d347e01c0d37c`

The tool writes the same commit from a directory `tree` of the mode `0755` that
holds this text as the file `oci.json` of the mode `0644`:

```sh
ostree commit --repo=repo --orphan --no-bindings --subject='oci config' \
  --timestamp=@0 --owner-uid=0 --owner-gid=0 --no-xattrs tree
```

The name:

- A names C as the attachment `oci/config` in field 2 ([Related
  commits](related-commits.md)).
- Each transfer that carries the attachments of a commit carries the attachment
  `oci/config` and C with it.

The writers:

- `Transaction::write_oci_config_commit` checks the text before it stages an
  object, and refuses a text that fails a check. The text must be one JSON
  object in UTF-8. The checked fields are `architecture`, `os`, `os.features`,
  and `rootfs`, and in `config` the fields `User`, `WorkingDir`, `StopSignal`,
  `Env`, `Entrypoint`, `Cmd`, `Labels`, `Volumes`, `ExposedPorts`,
  `Healthcheck`, `Memory`, `MemorySwap`, `CpuShares`, and `ArgsEscaped`. The
  writer ignores each other field, for example `created` and `history`.
- The caller of `Transaction::write_oci_config_commit` writes the attachment. C
  does not name A.
- In a `bare` repository, the file object has the owner `0:0` on disk. If the
  repository does not hold the file object, the write sets this owner, and fails
  if the process cannot set it. For a user who is not root, the error is
  `EPERM`.
- If the repository marks C partial, the write keeps the marker.
- A completed write of C adds no entry to the `ostree.sizes` of A ([The
  `ostree.sizes` key](../metadata-objects.md "The `ostree.sizes` key")).
- `ostrya commit --oci-config=FILE` reads FILE one time and checks its text
  before it takes the repository lock. In the transaction of A, it writes C, and
  then A with the attachment `oci/config` that names C. The command refuses
  `--related`, `--replace-related`, and `--drop-related` with the name
  `oci/config` before it takes the repository lock. C replaces an attachment
  `oci/config` that `--inherit-relateds` copies. If the repository holds C and
  marks it partial, the command refuses C with the reason `which is partial` of
  the attachment check. In that case, it writes no object and no ref. With
  `--skip-if-unchanged` and a tree that is equal to the tree of the parent, the
  command compares C and the other attachments with the attachments of the
  parent. If they are equal, the command skips the commit and writes nothing,
  also when the repository holds C partial or does not hold C.

The lookup of the configuration of A, `Repo::read_oci_config`:

- The lookup reads the commit object of A and checks each entry of field 2. A
  defective entry fails the lookup, also if its name is not `oci/config`. Two
  entries with the name `oci/config` fail the lookup.
- If field 2 has no entry `oci/config`, A names no configuration. The lookup
  does not read the `.commitmeta` of A, so a supplement `oci/config` has no
  effect.
- The lookup does not check the state of A, so a partial A gives its
  configuration.
- The lookup works in each repository mode. It reads at most 1,048,577 bytes of
  the content of `oci.json`, after the inflate in an `archive` repository.
- The fixed fields of C are a rule for the writer. The lookup accepts each
  subject, body, timestamp, parent, metadata dict, and field 2 of C, and each
  owner, mode, and extended attribute of the file. It does not read the root
  dirmeta.

The lookup checks C in the order of this list. If a check fails, the error is
`OCI config of commit A: attachment oci/config names commit C, DEFECT`, where
`DEFECT` is the text of the check:

1. The repository holds the commit object of C: `which the repository does not
   hold`.
2. The repository does not mark C partial: `which is partial`.
3. The root directory holds the entry `oci.json`: `whose tree holds no
   /oci.json`.
4. The entry is not a directory: `whose /oci.json is not a regular file`.
5. The root directory holds no other entry: `whose tree holds the entry NAME
   next to /oci.json`. `NAME` gives at most the first 256 characters of the
   name. If the name is longer, `...` follows them. A character that does not
   print, a quote, and a backslash are escapes in `NAME`, for example `\n` and
   `\'`.
6. The file object is not a symlink: `whose /oci.json is not a regular file`.
7. The content passes the checks of the writer: `whose /oci.json is not a valid
   OCI config: TEXT`, where `TEXT` names the defect of the content.

If the repository holds a complete C and does not hold its root dirtree or its
file object, `DEFECT` is `whose DirTree object CHECKSUM the repository does not
hold` or `whose File object CHECKSUM the repository does not hold`.
