# Use of the command {#guide}

This part is for the operator who makes commits and keeps a repository with the
`ostrya` command. Each page gives one task with its procedure. Each procedure
starts in an empty working directory, so you can run each page alone.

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

:::include
## [Commit and check out](commit.md)
## [Refs and collections](refs.md)
## [Sign and verify](signing.md)
## [Maintain a repository](maintain.md)
## [composefs images and mounts](composefs.md)
:::
