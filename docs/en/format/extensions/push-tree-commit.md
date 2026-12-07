# The commit of `push-tree` {#format-extensions-push-tree-commit}

`ostrya push-tree` walks a local directory on the client. The server then makes
one commit over the tree of that directory. The tool has no such command.

The commit is a server commit ([Commit and
CommitReply](push-session.md "Commit and CommitReply"), [Server
commit](push-session.md "Server commit")). Its bytes follow the rules of [Server
commit](push-session.md "Server commit"). `ostrya-push-tree(1)` states the
options and the output of the command.

The client does these steps:

1. It walks and hashes the tree. It builds no commit object and no detached
   metadata.
2. It opens the session with a `Hello` message. `Hello` names the branch of
   `--onto`, then each `--tag`. Each name has the form `NAME` or `@ID:NAME`.
   `--collection=ID` adds `@ID:` to a plain branch and to each plain tag
   ([Server commit](push-session.md "Server commit")).
3. It sends the objects of the tree that the server does not hold.
4. It sends a `Commit` with the server commit. The server commit holds these
   fields:
   - the branch and the tags;
   - the names of `--bind-ref` (the bound names);
   - the root dirtree and the root dirmeta;
   - the subject and the body;
   - the metadata entries, in order;
   - the timestamp;
   - `orphan`.

These rules are specific to `push-tree`:

- The metadata entries are each `--add-metadata-string` entry, then each
  `--add-metadata` entry. The command has no `--keep-metadata`, so no entry
  comes from a parent. The command refuses the keys `ostree.ref-binding` and
  `ostree.collection-binding`, because the server writes them.
- The timestamp is the value of `--timestamp`. If `--timestamp` is not set, the
  timestamp is the value of the `SOURCE_DATE_EPOCH` environment variable. If
  neither is set, the server commit holds no timestamp. The server then uses the
  current time of its system clock.
- The branch and each tag must be in one namespace, after the server maps the
  refs of its collection id to the local refs. Else the client refuses the push
  before it offers an object. The server refuses such a commit with `protocol`
  ([Server commit](push-session.md "Server commit")).
- The server writes `ostree.ref-binding`. Its value is the name part of the
  branch, the name part of each tag, and each bound name, in sorted order.
- The server writes `ostree.collection-binding` with the id of the namespace of
  the branch. For a branch `@ID:NAME`, the id is `ID`. For a local ref, the id
  is the collection id of the server. If the branch is a local ref and the
  server has no collection id, the key is absent. The collection id of a local
  repository has no effect.
- The parent is the tip of the branch on the server. With `--orphan`, the commit
  has no parent.
- `--owner-uid`, `--owner-gid`, and `--canonical-permissions` apply to each
  entry of the walk and to the root directory. Thus they also change the root
  dirmeta. The tool applies the options to the root dirmeta in the same way.
- The rule of `--canonical-permissions` applies first: owner 0:0, no extended
  attributes, and the mode `type | (perm & 0o755)` for each entry other than a
  symlink. Each owner id of `--owner-uid` and `--owner-gid` applies after it.
- The walk reads no extended attributes.
- The commit checksum depends on the tree, the owner, the modes, the subject,
  and the body. It also depends on the metadata options, the timestamp, the
  parent, the bound names, and the collection of the namespace.
- With equal inputs, the commit checksum is equal to the checksum of `ostree
  commit --no-xattrs -b BRANCH`. That command runs with the same parent, in a
  repository whose `collection-id` is the collection of the namespace. In that
  command, each tag and each bound name is one `--bind-ref`, and `--orphan` is
  `--parent=none`.

Observed behavior: with `SOURCE_DATE_EPOCH=1700000000` on both sides and no
collection id on either side, both checksums are equal. The checks cover these
cases:

- `--canonical-permissions`;
- `--owner-uid=0 --owner-gid=0`;
- `--body-file` alone and together with `-m`;
- an explicit `--timestamp`;
- a second push onto the same branch;
- `--tag` and `--bind-ref`, against `--bind-ref` of the tool;
- `--orphan` on a new branch, against `--parent=none`.
