---
title: Ostrya
logo: /ostrya.svg
---
# Ostrya {#ostrya}

Ostrya is a complete system for ostree repositories, written in Rust. It has
these parts:

- The library `ostrya` reads and writes ostree repositories from async Rust
  code.
- The command `ostrya` makes commits, signs them, pushes and pulls them, and
  serves them over HTTP.
- The mount daemon `ostrya-mountd` and the mount helper `mount.ostrya` mount a
  commit as a read-only tree.
- The launcher `ostrya-container` runs the tree of a commit as a container with
  Podman or with systemd-nspawn.

The library and the command write the same bytes on disk that the `ostree`
command writes.

This site describes Ostrya version 0.22.0.

The user guide is for the operator. It describes the repository, the relation of
Ostrya to ostree, the installation, and a first procedure. See [User
guide](user-guide.md).

The manual pages are for the operator. They give each option of each command,
each key of the configuration file, and the layout of a repository. See [Manual
pages](man/index.md).

The library guide is for the developer who calls the library from Rust code. It
gives task pages with examples, and a page for each published crate. See
[Library guide](library/index.md).

The format reference is for the implementer who writes or checks a different
implementation. It specifies the byte layout of each object, each checksum rule,
and each protocol. See [Format reference](format/index.md).

The project pages are for all readers. They give the license, the roadmap, the
changelog, and the procedures for work on the source tree. See
[Project](project.md).

The source code is in the repository <https://github.com/growler/ostrya>. The
crate `ostrya` is on crates.io: <https://crates.io/crates/ostrya>.

:::include
# [User guide](user-guide.md)
# [Manual pages](man/index.md)
# [Library guide](library/index.md)
# [Format reference](format/index.md)
# [Project](project.md)
:::
