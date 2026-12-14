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
durability](write-path.md) states where each repository mode stores the xattrs.

When a commit modifier carries a label callback, the commit removes an existing
`security.selinux` xattr. Then it applies the label that the callback returns.
As a result, the checksum counts the label once. If the commit modifier has no
label callback, the commit records the `security.selinux` xattr from disk with
no change. Ostrya has no SELinux policy backend.

On macOS, the kernel adds the xattr `com.apple.provenance` to each new file,
directory, and symlink. It also keeps the name: a removal of the name and a
write of another value give success and change nothing. Each xattr read of
Ostrya on macOS leaves out this name: the walk of a source tree, the load of a
`bare` object, and the compare of a checkout with the stored object. Thus a
commit of a tree on macOS does not record the name, and its checksum does not
change with the program that wrote the files. Each other `com.apple.*` name, for
example `com.apple.quarantine`, is a normal xattr, and a commit records it.

On macOS, a checkout does not apply a value of `com.apple.provenance` that a
commit records. Each entry of the checkout keeps the value of the kernel. A
commit of the checkout tree records no such name. Thus its checksum is equal to
the checksum of the source commit only if the source commit records no such
name.

On macOS, Ostrya refuses to store a content object in a `bare` repository if the
object records `com.apple.provenance`. A `bare` object keeps its xattrs on its
inode, where the kernel keeps its own value of the name. The other modes keep
the xattrs in the object header and store such an object.
