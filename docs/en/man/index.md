# Manual pages {#man}

The manual pages are the reference of the `ostrya` command, of its
configuration file, of the layout of a repository, of the launcher
`ostrya-container`, and of the commands of `ostrya-mountd`. The page of a
command gives each option and each argument of the command.

## Commands {#man-commands}

- [ostrya(1)](ostrya.1.md) -- Command-line front-end for the ostrya library
- [ostrya-init(1)](ostrya-init.1.md) -- Initialize a new empty repository
- [ostrya-commit(1)](ostrya-commit.1.md) -- Commit a tree into the repository and print the new commit checksum
- [ostrya-checkout(1)](ostrya-checkout.1.md) -- Check a commit out onto the file system, or write its composefs image
- [ostrya-export(1)](ostrya-export.1.md) -- Write the tree of a commit as a tar stream, to stdout or to --output
- [ostrya-refs(1)](ostrya-refs.1.md) -- List, create, or delete refs
- [ostrya-rev-parse(1)](ostrya-rev-parse.1.md) -- Print the commit checksum that a revision names
- [ostrya-cat(1)](ostrya-cat.1.md) -- Write the content of files of a commit to stdout
- [ostrya-show(1)](ostrya-show.1.md) -- Print the report of an object, or one part of its commit metadata
- [ostrya-log(1)](ostrya-log.1.md) -- Show the log that starts at a commit or ref
- [ostrya-ls(1)](ostrya-ls.1.md) -- List the file paths of a commit
- [ostrya-config(1)](ostrya-config.1.md) -- Read or write a repository configuration value
- [ostrya-remote(1)](ostrya-remote.1.md) -- Manage the configured remotes and their trusted GPG keys
- [ostrya-prune(1)](ostrya-prune.1.md) -- Delete the objects that no ref or commit of the repository reaches
- [ostrya-fsck(1)](ostrya-fsck.1.md) -- Verify object integrity and completeness across every commit
- [ostrya-diff(1)](ostrya-diff.1.md) -- Report the paths that changed between two revisions or directories
- [ostrya-sign(1)](ostrya-sign.1.md) -- Add or verify signatures on a commit
- [ostrya-summary(1)](ostrya-summary.1.md) -- Regenerate, sign, or verify the repository summary
- [ostrya-static-delta(1)](ostrya-static-delta.1.md) -- List, generate, apply, or index static deltas
- [ostrya-pull(1)](ostrya-pull.1.md) -- Fetch refs and their objects from a remote over HTTP, over ssh, or from a local repository
- [ostrya-pull-local(1)](ostrya-pull-local.1.md) -- Import refs and their objects from another local repository
- [ostrya-composefs-image(1)](ostrya-composefs-image.1.md) -- Write the composefs image of a commit as an image commit
- [ostrya-media(1)](ostrya-media.1.md) -- Copy collection refs onto removable media, or pull them from it
- [ostrya-receive(1)](ostrya-receive.1.md) -- Receive one push session, or one one-way stream with --one-way
- [ostrya-push(1)](ostrya-push.1.md) -- Push commits to a remote over ssh or HTTP, or to a bucket repository
- [ostrya-push-tree(1)](ostrya-push-tree.1.md) -- Push a directory as a new commit to a server or a bucket repository
- [ostrya-serve(1)](ostrya-serve.1.md) -- Serve the repository over HTTP as an archive repository for pull
- [ostrya-send(1)](ostrya-send.1.md) -- Serve one pull session over standard input and standard output
- [ostrya-container(1)](ostrya-container.1.md) -- Run a commit of an ostree repository as a container

## File formats {#man-file-formats}

- [ostrya-repo(5)](ostrya-repo.5.md) -- The layout of an ostrya repository

## System administration commands {#man-admin}

- [ostrya-mountd(8)](ostrya-mountd.8.md) -- Mount composefs trees of ostrya repositories for unprivileged callers
- [mount.ostrya(8)](mount.ostrya.8.md) -- Mount a commit of an ostrya repository as a read-only composefs tree

:::include
## [ostrya(1)](ostrya.1.md)
## [ostrya-init(1)](ostrya-init.1.md)
## [ostrya-commit(1)](ostrya-commit.1.md)
## [ostrya-checkout(1)](ostrya-checkout.1.md)
## [ostrya-export(1)](ostrya-export.1.md)
## [ostrya-refs(1)](ostrya-refs.1.md)
## [ostrya-rev-parse(1)](ostrya-rev-parse.1.md)
## [ostrya-cat(1)](ostrya-cat.1.md)
## [ostrya-show(1)](ostrya-show.1.md)
## [ostrya-log(1)](ostrya-log.1.md)
## [ostrya-ls(1)](ostrya-ls.1.md)
## [ostrya-config(1)](ostrya-config.1.md)
## [ostrya-remote(1)](ostrya-remote.1.md)
## [ostrya-prune(1)](ostrya-prune.1.md)
## [ostrya-fsck(1)](ostrya-fsck.1.md)
## [ostrya-diff(1)](ostrya-diff.1.md)
## [ostrya-sign(1)](ostrya-sign.1.md)
## [ostrya-summary(1)](ostrya-summary.1.md)
## [ostrya-static-delta(1)](ostrya-static-delta.1.md)
## [ostrya-pull(1)](ostrya-pull.1.md)
## [ostrya-pull-local(1)](ostrya-pull-local.1.md)
## [ostrya-composefs-image(1)](ostrya-composefs-image.1.md)
## [ostrya-media(1)](ostrya-media.1.md)
## [ostrya-receive(1)](ostrya-receive.1.md)
## [ostrya-push(1)](ostrya-push.1.md)
## [ostrya-push-tree(1)](ostrya-push-tree.1.md)
## [ostrya-serve(1)](ostrya-serve.1.md)
## [ostrya-send(1)](ostrya-send.1.md)
## [ostrya-container(1)](ostrya-container.1.md)
## [ostrya-repo(5)](ostrya-repo.5.md)
## [ostrya-mountd(8)](ostrya-mountd.8.md)
## [mount.ostrya(8)](mount.ostrya.8.md)
:::
