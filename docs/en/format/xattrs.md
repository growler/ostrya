# Extended attributes {#format-xattrs}

The storage form of extended attributes (xattrs) is the GVariant `a(ayay)`: an
array of (name bytes, value bytes). A stored name holds the namespace prefix and
one terminating NUL. The name before the NUL is not empty and holds no NUL.
Observed behavior: the tool commits a file with a `user.demo` xattr into a
`bare-user` repository. In the `user.ostreemeta` blob of the file, one `\0`
follows the name bytes `user.demo`.

Canonicalization sorts the names by byte-wise comparison. It runs before each
serialization and each hash. It refuses a duplicate name and a name that is not
in the stored form. [Write path: loose-object inode modes and
durability](write-path.md) and [bare-split-xattrs mode](bare-split-xattrs.md)
state where each repository mode stores the xattrs.

When a commit modifier carries a label callback, the commit removes an existing
`security.selinux` xattr. Then it applies the label that the callback returns.
As a result, the checksum counts the label once. If the commit modifier has no
label callback, the commit records the `security.selinux` xattr from disk with
no change. Ostrya has no SELinux policy backend.
