# ostrya(1) {#ostrya-1}

## Name {#ostrya-1-name}

ostrya -- Command-line front-end for the ostrya library

## Synopsis {#ostrya-1-synopsis}

```text
ostrya [OPTIONS] [COMMAND]
```

## Description {#ostrya-1-description}

Command-line front-end for the ostrya library.

ostrya reads and writes ostree repositories. A repository keeps file trees as commits. Each file, directory, and commit is stored as objects, and the SHA-256 checksum of an object is its name. A ref is a name that points to a commit. The on-disk format is the format of the `ostree` command.

Each subcommand operates on one repository. The command finds the repository in this order: the --repo option, the current directory, the `OSTREE_REPO` environment variable, and the system repository `/ostree/repo`. Run `ostrya <COMMAND> --help` to see the options of a subcommand.

## Options {#ostrya-1-options}

The options below are global. Each one is accepted before and after
the subcommand name.

[`--repo REPO`]{#ostrya-1-opt-repo}
:   The path of the repository to operate on.

    The option is accepted before and after the subcommand name. If both positions give a value, the value after the name wins. Without this option, the command opens the current directory if it is a repository. Else, if `OSTREE_REPO` is set and not empty, the command opens that path, and no other source follows. Else, if the command cannot find an entry named `config` in the current directory (a stat of the entry fails), it opens the system repository `/ostree/repo`. A source that does not open gives no repository. If no source gives a repository, the command prints its usage text and `error: Command requires a --repo argument`, then exits 1.

    `init` takes an explicit --repo as given. Without the option, `init` takes the path of the repository that the same sources give, and refuses it because a repository exists there. Each other subcommand exits 1 if an explicit --repo does not open as a repository.

[`--remotes-config-dir PATH`]{#ostrya-1-opt-remotes-config-dir}
:   The remotes directory of the repository.

    This option is an extension of ostrya. The remotes directory holds one `NAME.conf` file for each remote. A relative PATH is relative to the current directory. The command refuses an empty PATH. The option has no environment variable.

    The command selects the remotes directory of the repository in this order: this option, then the key `[ex-ostrya] remotes-config-dir` in `config`, then `/etc/ostree/remotes.d` if the repository is the system repository, then no remotes directory. A relative value of the key is relative to the repository directory. The system repository is the directory of `/ostree/repo`, also through a symlink or a bind mount.

    `init` writes the absolute path of PATH into the key of a new `config`. `remote add` writes into the remotes directory only when `[core] add-remotes-config-dir` is true, or for the system repository with no option when `config` does not set that key. The option applies to the repository of the command alone. The source repository of `pull-local` and each --localcache-repo take their remotes directory from the key alone.

[`-v, --verbose`]{#ostrya-1-opt-verbose}
:   Write extra information to standard error.

    Most subcommands write the line `ostrya: using repository PATH` when they open the repository. `push` and `push-tree` also write a statistics line after the push. `receive` and `send` write nothing more.

[`--version`]{#ostrya-1-opt-version}
:   Print version information and exit.

## Commands {#ostrya-1-commands}

[ostrya-init(1)](ostrya-init.1.md)
:   Initialize a new empty repository

[ostrya-commit(1)](ostrya-commit.1.md)
:   Commit a tree into the repository and print the new commit checksum

[ostrya-checkout(1)](ostrya-checkout.1.md)
:   Check a commit out onto the file system, or write its composefs image

[ostrya-export(1)](ostrya-export.1.md)
:   Write the tree of a commit as a tar stream, to stdout or to --output

[ostrya-refs(1)](ostrya-refs.1.md)
:   List, create, or delete refs

[ostrya-rev-parse(1)](ostrya-rev-parse.1.md)
:   Print the commit checksum that a revision names

[ostrya-cat(1)](ostrya-cat.1.md)
:   Write the content of files of a commit to stdout

[ostrya-show(1)](ostrya-show.1.md)
:   Print the report of an object, or one part of its commit metadata

[ostrya-log(1)](ostrya-log.1.md)
:   Show the log that starts at a commit or ref

[ostrya-ls(1)](ostrya-ls.1.md)
:   List the file paths of a commit

[ostrya-config(1)](ostrya-config.1.md)
:   Read or write a repository configuration value

[ostrya-remote(1)](ostrya-remote.1.md)
:   Manage the configured remotes and their trusted GPG keys

[ostrya-prune(1)](ostrya-prune.1.md)
:   Delete the objects that no ref or commit of the repository reaches

[ostrya-fsck(1)](ostrya-fsck.1.md)
:   Verify object integrity and completeness across every commit

[ostrya-diff(1)](ostrya-diff.1.md)
:   Report the paths that changed between two revisions or directories

[ostrya-sign(1)](ostrya-sign.1.md)
:   Add or verify signatures on a commit

[ostrya-summary(1)](ostrya-summary.1.md)
:   Regenerate, sign, or verify the repository summary

[ostrya-static-delta(1)](ostrya-static-delta.1.md)
:   List, generate, apply, or index static deltas

[ostrya-pull(1)](ostrya-pull.1.md)
:   Fetch refs and their objects from a remote over HTTP, over ssh, or from a local repository

[ostrya-pull-local(1)](ostrya-pull-local.1.md)
:   Import refs and their objects from another local repository

[ostrya-composefs-image(1)](ostrya-composefs-image.1.md)
:   Write the composefs image of a commit as an image commit

[ostrya-media(1)](ostrya-media.1.md)
:   Copy collection refs onto removable media, or pull them from it

[ostrya-receive(1)](ostrya-receive.1.md)
:   Receive one push session, or one one-way stream with --one-way

[ostrya-push(1)](ostrya-push.1.md)
:   Push commits to a remote over ssh or HTTP, or to a bucket repository

[ostrya-push-tree(1)](ostrya-push-tree.1.md)
:   Push a directory as a new commit to a server or a bucket repository

[ostrya-serve(1)](ostrya-serve.1.md)
:   Serve the repository over HTTP as an archive repository for pull

[ostrya-send(1)](ostrya-send.1.md)
:   Serve one pull session over standard input and standard output

## Environment {#ostrya-1-environment}

[`OSTREE_REPO`]{#ostrya-1-environment-ostree-repo}
:   The repository to operate on when `--repo` is not given and the
    current directory is not a repository.
    If the variable is set and not empty, the command does not fall back to the system repository `/ostree/repo`.
    If the variable is not set or is empty, and the command cannot find an entry named `config` in the current directory (a stat of the entry fails), the command opens `/ostree/repo`.

## Examples {#ostrya-1-examples}

Create an archive repository, commit a directory to the ref `main`, and
show the log of the ref:

```text
ostrya --repo=repo init --mode=archive
ostrya --repo=repo commit -b main -s 'First commit' tree/
ostrya --repo=repo log main
```

## See also {#ostrya-1-see-also}

[ostrya-config(1)](ostrya-config.1.md),
[ostrya-repo(5)](ostrya-repo.5.md)
