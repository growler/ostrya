# The repository {#repository}

This part is for the operator who wants to know what a repository holds and how
it stores its data. Read the pages in this order:

1. [The repository model](model.md) describes the objects, the commit graph, the
   refs, the summary, the static deltas, the modes, and the transactions. It
   gives the concepts that each task page uses.
2. [ostrya-repo(5)](../man/ostrya-repo.5.md) gives the layout of a repository:
   each file and directory, the modes, the objects, and the permissions.
3. [A tour of the byte formats](../format/tour.md) gives the reading order of
   the format reference and the chapter of each object and file. It shows the
   bytes of one commit and of its root directory, with a note for each field.
4. The chapters of the [Format reference](../format/index.md) specify the byte
   layout of each object, each checksum rule, and each protocol.

:::include
## [The repository model](model.md)
:::
