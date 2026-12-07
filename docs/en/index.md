---
title: Ostrya
---
# Ostrya {#ostrya}

Ostrya is a pure-Rust, async implementation of the ostree repository system,
written from scratch. It has two parts: the library `ostrya`, which reads and
writes ostree repositories, and the command `ostrya`, which does the work of the
`ostree` command. The library and the command write the same bytes on disk that
the `ostree` command writes.

This site describes Ostrya version 0.20.0.

The user guide is for the operator. It describes the repository, the relation to
ostree, the install, and a first procedure. See [User guide](user-guide.md).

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
## [User guide](user-guide.md)
## [Manual pages](man/index.md)
## [Library guide](library/index.md)
## [Format reference](format/index.md)
## [Project](project.md)
:::
