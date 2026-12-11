# Foundational constants {#format-constants}

- SHA-256 digest: 32 raw bytes, 64 lowercase hex characters (`[0-9a-f]`).
- Metadata size cap: 128 MiB. The cap applies to fetched or loaded metadata.
- File mtime: the content model holds no timestamp.
  - No file header and no dirmeta holds an mtime.
  - Ostrya sets no mtime on a stored object or on a checkout file. On macOS,
    a clone keeps the mtime of its source object. So a file of a copy
    checkout or an object of a local pull can have the mtime of the source
    object.
  - A composefs image gives each inode mtime 0 ([composefs](composefs.md)).
  - A tar export gives each member the commit timestamp. The exception is a
    hardlink member, which gets mtime 0 ([tar](tar.md)).
  - The mtime that the tool gives to these items is not observed: a stored
    object, a checkout file, and a tar hardlink member.
