# ostrya-init(1) {#ostrya-init-1}

## Name {#ostrya-init-1-name}

ostrya-init -- Initialize a new empty repository

## Synopsis {#ostrya-init-1-synopsis}

```text
ostrya init [OPTIONS]
```

## Description {#ostrya-init-1-description}

Initialize a new empty repository.

The command creates the directory at the --repo path if it does not exist. The parent directory must exist. Then the command writes the directories of the repository layout and the `config` file. The `[core]` group of `config` holds `repo_version=1`, `mode`, and `collection-id` if --collection-id is given. With the global option --remotes-config-dir, the `[ex-ostrya]` group holds `remotes-config-dir` with the absolute path of its value.

The command creates a new repository only. If the path holds an entry named `config` of any type, the command prints `error: repository exists: PATH`, exits 1, and writes nothing. In a directory that has entries and no `config`, the command keeps each part of the layout that exists. Without --repo, each source of the global option --repo gives a repository, so the command refuses it, or prints `error: Command requires a --repo argument` and exits 1. It prints nothing on success.

## Options {#ostrya-init-1-options}

[`--mode MODE`]{#ostrya-init-1-opt-mode}
:   The storage mode of the new repository.

    The values are `archive`, `archive-z2`, `bare`, `bare-user`, `bare-user-only`, `bare-user-shared`, and `bare-user-private`. `archive` is an alias for `archive-z2`, and the `config` file records `archive-z2`. `bare-user-shared` and `bare-user-private` are ostrya extensions. The command refuses any other value and exits 1. Default: bare.

[`--collection-id COLLECTION_ID`]{#ostrya-init-1-opt-collection-id}
:   A globally unique id for this repository as a collection of refs.

    The command writes the value to `[core] collection-id` in the `config` file. `commit` records this id in the `ostree.collection-binding` metadata key of each commit, unless --no-bindings is given. The command refuses an id that fails the collection-id rule, exits 1, and writes no repository.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-init-1-see-also}

[ostrya(1)](ostrya.1.md)
