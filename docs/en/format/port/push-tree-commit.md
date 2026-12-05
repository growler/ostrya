# The commit of `push-tree` {#format-port-push-tree-commit}

`ostrya push-tree` walks a local directory on the client, and the server makes
one commit over its tree. The tool has no such command. The commit is a server
commit ("Commit and CommitReply", "Server commit"), and its bytes follow the
rules of that section. `ostrya-push-tree(1)` states the options and the output
of the command.

The client does these steps:

1. It walks and hashes the tree. It builds no commit object and no detached
   metadata.
2. It opens the session with the branch of `--onto`, then each `--tag`, each as
   `NAME` or `@ID:NAME` in `Hello`. `--collection=ID` adds `@ID:` to a plain
   branch and to each plain tag ("Server commit").
3. It sends the objects of the tree that the server does not hold.
4. It sends a `Commit` with the server commit: the branch, the tags, the names
   of `--bind-ref`, the root dirtree and the root dirmeta, the subject, the
   body, the metadata entries in order, the timestamp, and `orphan`.

These rules are specific to `push-tree`:

- The metadata entries are each `--add-metadata-string` entry, then each
  `--add-metadata` entry. The command has no `--keep-metadata`, so no entry
  comes from a parent. The command refuses the keys `ostree.ref-binding` and
  `ostree.collection-binding`, because the server writes them.
- The timestamp is the value of `--timestamp`, else the value of the
  `SOURCE_DATE_EPOCH` environment variable. When neither is set, the server
  commit holds no timestamp, and the server takes its system clock.
- The branch and each tag are in one namespace, after the server maps the refs
  of its collection id to the local refs.
- The server writes `ostree.ref-binding` with the name part of the branch and of
  each tag, and each bound name, sorted. It writes `ostree.collection-binding`
  with the id of the namespace of the branch: `ID` for `@ID:NAME`, and the
  collection id of the server for a local ref. The key is absent for a local ref
  of a server with no collection id. The collection id of a local repository has
  no effect.
- The parent is the tip of the branch on the server. With `--orphan`, the commit
  has no parent.
- `--owner-uid`, `--owner-gid`, and `--canonical-permissions` apply to each
  entry of the walk, the root directory included, so they change the root
  dirmeta too. The canonical rule comes first: owner 0:0, no extended
  attributes, and the mode `type | (perm & 0o755)` for each entry other than a
  symlink. Each declared owner id comes after it. The tool applies the options
  to the root dirmeta in the same way.
- The walk reads no extended attributes. The commit checksum depends on the
  tree, the owner, the modes, the subject, and the body. It also depends on the
  metadata options, the timestamp, the parent, the bound names, and the
  collection of the namespace. With equal inputs, the commit checksum is equal
  to the checksum of `ostree commit --no-xattrs -b BRANCH` with the same parent,
  in a repository whose `collection-id` is the collection of the namespace. Each
  tag and each bound name is one `--bind-ref`, and `--orphan` is
  `--parent=none`.

Observed behavior: with `SOURCE_DATE_EPOCH=1700000000` on both sides and no
collection id on either side, both checksums are equal. The checks cover
`--canonical-permissions`, `--owner-uid=0 --owner-gid=0`, `--body-file` alone
and next to `-m`, an explicit `--timestamp`, a second push onto the same branch,
`--tag` and `--bind-ref` against `--bind-ref` of the tool, and `--orphan` on a
new branch against `--parent=none`.
