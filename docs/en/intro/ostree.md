# Relation to ostree {#intro-ostree}

This page is for the operator who knows the `ostree` command. It states what
Ostrya and ostree share, how the `ostrya` command compares with the `ostree`
command, and where the design of Ostrya comes from.

## The repository format {#intro-ostree-format}

Ostrya and the `ostree` command use the same repository format. The `ostree`
command reads each repository that Ostrya writes, and Ostrya reads each
repository that the `ostree` command writes.

The modes `bare-user-shared` and `bare-user-private` are the exceptions. Only
Ostrya writes them, and the `ostree` command refuses to open a repository in one
of these modes. See [Modes](../man/ostrya-repo.5.md#ostrya-repo-5-modes) in
`ostrya-repo(5)`.

Ostrya reads the mode `bare-split-xattrs`. It does not commit into that mode, so
`ostrya init` does not make a `bare-split-xattrs` repository.

The [Format reference](../format/index.md) gives the source of each fact of the
format.

## Compatibility of the command {#intro-ostree-command}

The `ostrya` command is functionally compatible with the `ostree` command. A
command that `ostrya` carries:

- takes the same option names and values;
- does the same work;
- writes the same bytes into the repository.

Where a command makes a commit, the commit checksum shows that the bytes are the
same. The text that a command writes to the terminal can be different. The
reference for this comparison is `ostree` 2026.1.

## Differences outside the scope {#intro-ostree-scope}

The repository must be the same byte for byte. The terminal output can be
different. These differences are outside the scope of compatibility:

- the words, the punctuation, and the character offsets of a diagnostic;
- the exit path of a refusal, if the command exits with a non-zero status and
  writes no object and no ref;
- the dialect of an option value that the `ostree` command reads through a C
  library that Ostrya does not link;
- the limits of such a library;
- the order of the lines that the `ostree` command writes from a hash container.

## Values that the command refuses {#intro-ostree-refuse}

Where `ostrya` cannot accept a value with the meaning that `ostree` gives it,
`ostrya` refuses the value and exits with a non-zero status. A value that
`ostrya` reads with a different meaning writes different bytes into the
repository. A refusal costs the caller one command line and keeps the repository
correct.

## Commands with no counterpart {#intro-ostree-no-counterpart}

These `ostree` commands have no counterpart in `ostrya`:

- `admin`, the sysroot and deployment functions;
- `reset` and `checksum`;
- `remote add-cookie`, `remote delete-cookie`, and `remote list-cookies`.

These `ostree` commands also have no counterpart in `ostrya`. Other `ostrya`
commands do all or part of their work:

`create-usb`
:   `ostrya media export` does the same work, with its own operands and output.
    It writes the media layout of `create-usb`.

`find-remotes`
:   `ostrya pull --collection=ID` does the work of `find-remotes --pull` with
    the configured remotes. `ostrya media import` does this work with the media
    on the mounted volumes. No `ostrya` command finds remotes and pulls nothing.

`gpg-sign`
:   `ostrya sign --sign-type=gpg` does the same signing work, with different
    option names. `gpg-sign --delete` has no counterpart, because no `ostrya`
    command removes a signature.

## Clean-room provenance and license {#intro-ostree-clean-room}

Ostrya is a clean-room implementation. Its design comes only from two sources:

- the public ostree documentation at <https://ostreedev.github.io/ostree/>;
- the observed behavior of the `ostree` command, which is its output and the
  bytes that it writes on disk.

The developers did not read the LGPL source of libostree at any stage.

The on-disk format is an interoperability interface. A run of a command can
verify the facts of the [Format reference](../format/index.md):

- A run of the `ostree` command verifies each fact outside the part "Ostrya
  extensions". A fact with the label "Not observed" or "Design target" is the
  exception.
- A run of Ostrya verifies each fact of the part [Ostrya
  extensions](../format/extensions/index.md).

Ostrya is under the MIT license. The text of the license is in the file
[LICENSE](https://github.com/growler/ostrya/blob/main/LICENSE).

## Reference {#intro-ostree-reference}

- [ostrya(1)](../man/ostrya.1.md): the subcommands of `ostrya`.
- [ostrya-repo(5)](../man/ostrya-repo.5.md): the layout and the modes of a
  repository.
- [Format reference](../format/index.md): the byte format that the two commands
  share.
- [Ostrya extensions](../format/extensions/index.md): the formats that only
  Ostrya writes.
- [Project](../project.md): the license and the source repository.
