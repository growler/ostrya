# ostrya-composefs-image(1) {#ostrya-composefs-image-1}

## Name {#ostrya-composefs-image-1-name}

ostrya-composefs-image -- Write the composefs image of a commit as an image commit

## Synopsis {#ostrya-composefs-image-1-synopsis}

```text
ostrya composefs-image [OPTIONS] --add <REV>
```

## Description {#ostrya-composefs-image-1-description}

Write the composefs image of a commit as an image commit.

\--add writes the image commit of a commit and names it as the supplement `composefs` of the commit. The option is required.

The command prints nothing on success. If the action fails, the command writes one `error:` line to standard error and exits 1. This command is an extension of ostrya.

## Options {#ostrya-composefs-image-1-options}

[`--add REV`]{#ostrya-composefs-image-1-opt-add}
:   Write the image commit of the commit REV, and name it as the supplement `composefs` of REV.

    The command refuses a commit that names an image commit as the attachment `composefs`. It also refuses a commit that carries no `ostree.composefs.digest.v0`, because the lookup of the image refuses the supplement of such a commit. The options `--generate-composefs-metadata` and `--generate-composefs` of `commit` write a commit with the key. If the supplement `composefs` names a valid image commit, the command does nothing. Else the command builds the image of the tree, writes the image commit, and sets the supplement `composefs` of REV to it. This replaces an entry that names another image commit, an image commit that the repository does not hold or holds partial, or an image commit whose tree has a defect.

    The command does not write again an object that the repository already holds. If the entry names the image commit that the build gives, and the object of its `/root.cfs` is changed on disk, the command writes the same entry and exits 0, and the changed object stays. A changed object is a defect that `fsck` reports.

    With `[ex-integrity] fsverity=yes`, the command also checks the fs-verity seal of `/root.cfs`. If the supplement names an image commit whose `/root.cfs` has no seal, the command hashes the file. If the digest is the value of `ostree.composefs.digest.v0`, the build gives the same object, so the command refuses REV. Else it replaces the entry. After the build, the command refuses REV if the repository holds the `/root.cfs` of the built image commit with no seal, also a changed object. Such an object can come from a write before the repository set `fsverity=yes`. In `archive` mode, the seal checks do not apply.

    If the fs-verity digest of the built image is not the value of `ostree.composefs.digest.v0`, the command refuses REV and names both digests. A refusal writes no object and no supplement. The command works in each repository mode. It does not refuse a partial commit, and the build fails if an object of the tree is absent.

    No transfer copies a supplement. A pull of REV copies its detached metadata, and not the image commit. REV can be a revision chain, as the REV of `ostrya rev-parse` states.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-composefs-image-1-see-also}

[ostrya(1)](ostrya.1.md)
