# Use the command {#guide}

This part is for the operator who makes commits, keeps a repository, and
transfers commits with the `ostrya` command. Each page is about one area of work
and gives a procedure for each task. Each page starts in an empty working
directory. As a result, you can use each page alone.

- [Commit and check out](commit.md): commit a directory or a tar archive, read a
  commit, check it out, and export it as a tar stream.
- [Refs and collections](refs.md): list, create, and delete refs, make aliases,
  and use collection refs and ref patterns.
- [Sign and verify](signing.md): sign commits, summaries, and static deltas, and
  set the keys that a pull trusts.
- [Maintain a repository](maintain.md): check a repository, remove objects,
  write the summary, keep static deltas, and share a repository in a group.
- [composefs images and mounts](composefs.md): write the composefs image of a
  commit, seal objects with fs-verity, and mount a commit.
- [Run a commit as a container](containers.md): commit a tree with an OCI
  config, attach it to a host commit, and run it with Podman or with
  systemd-nspawn.

The part [Push and pull](../transfer/index.md) has these pages:

- [Pull](../transfer/pull.md): add a remote, and pull over HTTP, over ssh, and
  from a local repository.
- [Serve a repository](../transfer/serve.md): serve a repository, give each
  client its refs, and serve HTTPS with client certificates.
- [Collection refs and mirrors](../transfer/collections.md): pull a collection
  ref from more than one server, and mirror a repository.
- [Push](../transfer/push.md): push over ssh and over HTTP, and let the server
  make the commit.
- [Bucket repositories](../transfer/bucket.md): push to and pull from a
  repository in an S3 bucket.
- [Transfer with no network](../transfer/offline.md): move commits as a one-way
  stream, on removable media, and as a static delta.
- [Attachments and supplements](../transfer/related.md): attach a commit to a
  commit, and see how each transfer treats related commits.

:::include
## [Commit and check out](commit.md)
## [Refs and collections](refs.md)
## [Sign and verify](signing.md)
## [Maintain a repository](maintain.md)
## [composefs images and mounts](composefs.md)
## [Run a commit as a container](containers.md)
:::
