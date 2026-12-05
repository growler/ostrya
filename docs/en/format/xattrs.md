# Extended attributes {#format-xattrs}

The storage form is the GVariant `a(ayay)`: an array of (name bytes, value
bytes). A stored name holds the namespace prefix and one terminating NUL. The
name before the NUL is not empty and holds no NUL. Observed behavior: a file
with a `user.demo` xattr is committed into a `bare-user` repository. In its
`user.ostreemeta` blob, the name bytes `user.demo` are followed by one `\0`.

Canonicalization sorts the names by byte-wise comparison. It runs before each
serialization and each hash. It refuses a duplicate name and a name that is not
in the stored form. "Write path: loose-object inode modes and durability" and
"bare-split-xattrs mode" give the place of the xattrs in each repository mode.

When a commit modifier carries a label callback, the commit removes an existing
`security.selinux` xattr and applies the label that the callback returns. The
checksum thus counts the label once. With no label callback, the commit records
a `security.selinux` xattr read from disk as it is. The port has no SELinux
policy backend (`conformance/cli-surface.md`, "P2", `commit`).
