# Foundational constants {#format-constants}

- SHA-256 digest: 32 raw bytes, 64 lowercase hex characters (`[0-9a-f]`).
- Metadata size cap: 128 MiB (limit on fetched or loaded metadata).
- File mtime: the content model holds no timestamp. No file header and no
  dirmeta holds an mtime. The port sets no mtime on a stored object or on a
  checkout file. A composefs image gives each inode mtime 0 ("composefs"). A tar
  export gives each member the commit timestamp, except a hardlink member, which
  gets mtime 0 ("tar"). Not observed: the mtime that the tool gives a stored
  object, a checkout file, and a tar hardlink member.
