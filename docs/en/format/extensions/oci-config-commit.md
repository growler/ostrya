# The OCI config commit {#format-extensions-oci-config-commit}

A commit of Ostrya can name a second commit that holds an OCI image
configuration. The configuration gives the command, the environment, and the
other settings of a container that runs the tree of the first commit. This
document calls the first commit A and the second commit C, the OCI config
commit. The tool reads C as a usual commit.

You can verify each fact below with a run of the library call
`Transaction::write_oci_config_commit` and a check of the objects.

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

The writer:

- `Transaction::write_oci_config_commit` checks the text before it stages an
  object, and refuses a text that fails a check. The text must be one JSON
  object in UTF-8. The checked fields are `architecture`, `os`, `os.features`,
  and `rootfs`, and in `config` the fields `User`, `WorkingDir`, `StopSignal`,
  `Env`, `Entrypoint`, `Cmd`, `Labels`, `Volumes`, `ExposedPorts`,
  `Healthcheck`, `Memory`, `MemorySwap`, `CpuShares`, and `ArgsEscaped`. The
  writer ignores each other field, for example `created` and `history`.
- The caller writes the attachment. C does not name A.
- In a `bare` repository, the file object has the owner `0:0` on disk. If the
  repository does not hold the file object, the write sets this owner, and fails
  if the process cannot set it. For a user who is not root, the error is
  `EPERM`.
- If the repository marks C partial, the write keeps the marker.
