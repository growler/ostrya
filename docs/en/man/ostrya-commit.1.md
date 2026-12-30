# ostrya-commit(1) {#ostrya-commit-1}

## Name {#ostrya-commit-1-name}

ostrya-commit -- Commit a tree into the repository and print the new commit checksum

## Synopsis {#ostrya-commit-1-synopsis}

```text
ostrya commit [OPTIONS] [PATH]...
```

## Description {#ostrya-commit-1-description}

Commit a tree into the repository and print the new commit checksum.

The command reads one or more tree sources: a directory, a tar archive, or a committed tree. With no --tree option and no PATH, it reads a tar stream from standard input. It writes the objects of the tree and the commit object. If signing options name keys, it signs the commit. Then it points the --branch ref at the new commit, and creates each --tag ref at the new commit.

The command needs --branch or --orphan. Without --parent, the parent is the branch name resolved as a revision. On success, standard output carries the commit checksum, or the --table-output block. If the command refuses its input, it exits 1, moves no ref, and creates no ref.

After a run that writes a tag or a branch that is not a remote ref, the command reads `[core] auto-update-summary`. If the key is true, the command writes the root summary and each summary of an item again. The key groups of `sign-summary` of `[ex-ostrya server]` sign them. The command writes no new `ostree-metadata` commit. A run that writes no such ref does not read the key. After a run that writes such a ref, a value that is not a boolean, or a failed write, makes the command exit 1. The commit and the refs stay.

## Arguments {#ostrya-commit-1-arguments}

[`PATH...`]{#ostrya-commit-1-arg-path}
:   The directory to commit.

    If a --tree option is present, the command ignores this argument. It also ignores each argument after the first. With no --tree option and no PATH, the command reads a tar stream from standard input. The command refuses a symlink to a directory.

## Options {#ostrya-commit-1-options}

[`--parent PARENT`]{#ostrya-commit-1-opt-parent}
:   The parent commit (a checksum or a ref), or `none` for a root commit.

    Without this option, the parent is the branch name resolved as a revision, unless --orphan is given: the commit that a short lowercase hexadecimal name abbreviates, or else the current tip of the branch. The command refuses a name that abbreviates more than one commit. A branch that names no ref and abbreviates no commit gives a root commit. Only the lowercase `none` asks for a root commit, and each other value is a revision. A revision chain is also valid, as the REV of `ostrya rev-parse` states.

[`-b, --branch BRANCH`]{#ostrya-commit-1-opt-branch}
:   Point this branch at the new commit and bind it into the commit.

    The command needs --branch or --orphan. BRANCH is NAME, REMOTE:NAME, or @ID:NAME. @ID:NAME is the ref NAME of the collection ID, under `refs/mirrors/ID`, or the local ref NAME if ID is the collection id of the repository. The branch name goes into the `ostree.ref-binding` metadata key, unless --no-bindings is given. For @ID:NAME, the key holds NAME. The help of --tag states the namespace rule and the `ostree.collection-binding` key. The command refuses a name that the ref-name rule refuses, and a local name of 64 lowercase hexadecimal characters. It checks the name after it reads the tree. A refused name gives no new object and no ref.

[`--orphan`]{#ostrya-commit-1-opt-orphan}
:   Take no implicit parent, and permit a commit that names no branch.

    The commit has no parent unless --parent names one. Without --branch, the command moves no branch, but it creates each --tag ref. Without --branch, --tag, and --bind-ref, the `ostree.ref-binding` key holds an empty list.

[`-s, --subject SUBJECT`]{#ostrya-commit-1-opt-subject}
:   The commit subject.

    Without this option and without --editor, the subject is empty. With --editor, the value goes into the editor file, and the edit replaces it.

[`-m, --body BODY`]{#ostrya-commit-1-opt-body}
:   The commit body.

    If the option occurs more than once, the last value wins. --body-file wins over this option, and --editor replaces both. Without --body, --body-file, and --editor, the body is empty.

[`-F, --body-file FILE`]{#ostrya-commit-1-opt-body-file}
:   Read the commit body from this file.

    This option wins over --body in either order. The full file becomes the body, byte for byte. The file must be valid UTF-8 with no NUL byte, and 128 MiB or less. If the option occurs more than once, the last value wins. --editor replaces the body.

[`-e, --editor`]{#ostrya-commit-1-opt-editor}
:   Write the subject and the body in an editor.

    The editor text replaces both. The command runs the first of `OSTREE_EDITOR`, `VISUAL`, and `EDITOR` that is set, else `vi`, through `/bin/sh -c`. The command ignores each line that starts with `#`. The first line that is not blank is the subject, and the lines after it are the body. An empty subject, or a non-zero exit of the editor, stops the commit. The command runs the editor before it reads the tree, and holds no repository lock during the edit.

[`--no-bindings`]{#ostrya-commit-1-opt-no-bindings}
:   Do not write any ref bindings.

    The commit then has no `ostree.ref-binding` key and no `ostree.collection-binding` key.

[`--bind-ref BRANCH`]{#ostrya-commit-1-opt-bind-ref}
:   Bind this ref name into the commit beside the branch.

    The option can occur more than once. The `ostree.ref-binding` key holds the --branch name, each --tag name, and each --bind-ref name, sorted byte by byte. The command moves no ref for a --bind-ref name.

[`--tag NAME`]{#ostrya-commit-1-opt-tag}
:   Create the ref NAME at the new commit, and bind NAME into it.

    NAME is a local ref NAME, or @ID:NAME, the ref NAME of the collection ID. @ID:NAME is the local ref NAME if ID is the collection id of the repository. The option can occur more than once. Each name goes into the `ostree.ref-binding` key, as a --bind-ref name does. For @ID:NAME, the key holds NAME. After the command publishes the objects, it writes the --branch ref and then each ref NAME, under `refs/heads` or `refs/mirrors/ID`, one ref at a time. A name that is also a --bind-ref name occurs two times in the key.

    The refs of --branch and --tag are in one namespace: the local refs, or the refs of one collection ID. A REMOTE:NAME branch is in the local namespace. The command refuses refs of two namespaces. The `ostree.collection-binding` key holds the ID of the namespace, or the collection id of the repository for the local namespace.

    NAME passes the ref-name rule, is not REMOTE:NAME, and is not a local name of 64 lowercase hexadecimal characters. NAME is not the --branch ref, and each ref occurs one time. No ref of --branch and --tag is a path below another of these refs. The command refuses a NAME that has an entry at its path: a ref, an alias (also a dangling one), a directory, or a special file. It also refuses a NAME below a ref file, a special file, or an alias. A symbolic link at `refs`, `refs/heads`, `refs/mirrors`, or `refs/mirrors/ID` is above the path of NAME, and the command refuses NAME with the same error, also when the target of the link holds no entry for NAME. A NAME refused before the publish gives no new object and no ref. The command reads the path of each NAME again before it publishes the objects. After this read, another writer can create such an entry at the path, or a ref file, a special file, or an alias above it. The command then refuses NAME with the same error and writes no ref. The published objects stay until a prune. The option conflicts with --no-bindings and --skip-if-unchanged.

[`--related NAME=CHECKSUM`]{#ostrya-commit-1-opt-related}
:   Name an attachment of the commit in field 2 of the commit object.

    The argument splits at its last `=`, so NAME can hold `=`. CHECKSUM is 64 lowercase hexadecimal characters. By convention, NAME has the form `<class>/<name>`, for example `container/fe`. The option can occur more than once. The commit holds the entries sorted by name in byte order.

    The command refuses an argument with no `=`, a CHECKSUM of another form, and a NAME that occurs two times in --related, --replace-related, and --drop-related before it takes the repository lock. With --inherit-relateds, it also refuses a NAME that the inherited attachments hold. It refuses an empty NAME and an attachment that the repository does not hold complete before it reads the tree. The command does not check the attachments of an attachment. With --generate-composefs, the command refuses the NAME `composefs` before it takes the repository lock. With --oci-config, the command refuses the NAME `oci/config` before it takes the repository lock. A refusal gives no new object and no ref. This option is an extension of ostrya.

[`--inherit-relateds REV`]{#ostrya-commit-1-opt-inherit-relateds}
:   Copy the attachments of the commit REV into field 2 of the commit object.

    REV is a revision of the repository, and can be a revision chain. The command copies the name and the checksum of each attachment. It copies no signature, no supplement, no metadata, and no parent of REV. REV is independent of the parent and of the tree sources. --related adds an attachment, --replace-related gives an inherited attachment a new checksum, and --drop-related removes one. The order of the options does not change the commit.

    REV can be partial. The repository must hold each attachment of the new commit complete. The command does not check an attachment that it drops or replaces.

    The attachment `composefs` of REV is the image of the tree of REV. With --generate-composefs, the attachment that the command generates replaces it. Without --generate-composefs, the command refuses a REV that has this attachment, unless --replace-related or --drop-related names it. With --oci-config, the attachment that the command generates replaces the attachment `oci/config` of REV.

    The command refuses a REV that does not exist, and a REV that has two attachments of one name, before it takes the repository lock. A refusal gives no new object and no ref. This option is an extension of ostrya.

[`--replace-related NAME=CHECKSUM`]{#ostrya-commit-1-opt-replace-related}
:   Give the inherited attachment NAME the checksum CHECKSUM.

    The argument has the form of --related. The option can occur more than once, and needs --inherit-relateds. The command refuses a NAME that the commit of --inherit-relateds does not have. With --generate-composefs, it refuses the NAME `composefs`. With --oci-config, it refuses the NAME `oci/config`. This option is an extension of ostrya.

[`--drop-related NAME`]{#ostrya-commit-1-opt-drop-related}
:   Remove the inherited attachment NAME.

    NAME is the full argument, so it can hold `=`. The option can occur more than once, and needs --inherit-relateds. The command refuses a NAME that the commit of --inherit-relateds does not have. With --generate-composefs, it refuses the NAME `composefs`. With --oci-config, it refuses the NAME `oci/config`. This option is an extension of ostrya.

[`--add-metadata-string KEY=VALUE`]{#ostrya-commit-1-opt-add-metadata-string}
:   Add a string-valued key to the commit metadata.

    The argument splits at its first `=`, so the value can hold `=`. The option can occur more than once, and a repeated key stays as a separate entry. The command refuses an argument with no `=` and an empty key. The metadata holds these entries first, then the --add-metadata entries, then the --keep-metadata entries.

[`--add-metadata KEY=VALUE`]{#ostrya-commit-1-opt-add-metadata}
:   Add a key to the commit metadata, with a value in GVariant text form.

    The argument splits at its first `=`. The type of the value comes from the text. The command refuses an argument with no `=`, a value that does not parse, and an empty key. A repeated key stays as a separate entry.

[`--keep-metadata KEY`]{#ostrya-commit-1-opt-keep-metadata}
:   Carry this metadata key over from the parent commit.

    The value keeps its bytes. The option needs a parent, from --parent or from the tip of --branch. The command refuses a key that the parent does not hold.

[`--add-detached-metadata-string KEY=VALUE`]{#ostrya-commit-1-opt-add-detached-metadata-string}
:   Add a string-valued key to the detached commit metadata.

    The argument splits at its first `=`. These entries replace all detached metadata of the commit, so a signature that an earlier run left on the same commit checksum goes. The signatures of this run come after these entries.

[`--canonical-permissions`]{#ostrya-commit-1-opt-canonical-permissions}
:   Record owner 0:0, modes of `perm & 0755`, and no extended attributes.

    The commit then does not depend on the owner or on the host. A symlink keeps its mode. The mode reduction applies after --mode-ro-executables and --statoverride. The command refuses a non-zero --owner-uid or --owner-gid with this switch.

[`--owner-uid UID`]{#ostrya-commit-1-opt-owner-uid}
:   Set the user id of the owner of the committed files.

    The value is a C `int` in decimal, in hexadecimal with `0x`, or in octal with a leading `0`. A negative value keeps the owner of the source. The command refuses a value that does not parse before it opens the repository.

[`--owner-gid GID`]{#ostrya-commit-1-opt-owner-gid}
:   Set the group id of the owner of the committed files.

    The value is a C `int` in decimal, in hexadecimal with `0x`, or in octal with a leading `0`. A negative value keeps the group of the source. The command refuses a value that does not parse before it opens the repository.

[`--no-xattrs`]{#ostrya-commit-1-opt-no-xattrs}
:   Do not import extended attributes.

[`--statoverride PATH`]{#ostrya-commit-1-opt-statoverride}
:   Change the modes of the paths that this file lists.

    Each line is `[=]<decimal mode> <absolute in-tree path>`. All text after the first space is the path, and the command ignores blank lines. Without the `=` prefix, the command ORs the value into the mode. With the `=` prefix, the value replaces the permission bits. If both forms name a path, only the OR value applies. An OR entry for a directory below the root applies to a member of a tar archive alone.

    The file must be valid UTF-8, and the command refuses a line with no space. After the command reads the tree, it refuses an OR entry whose path the walk did not reach. It names each such path on standard error. If the option occurs more than once, the last value wins.

[`--skip-list PATH`]{#ostrya-commit-1-opt-skip-list}
:   A file with the paths to leave out, one absolute in-tree path per line.

    A listed directory prunes its whole subtree. The command ignores blank lines, and the file must be valid UTF-8. After the command reads the tree, it refuses a listed path that the walk did not reach. It names each such path on standard error. A line `/` prunes every source, so the commit holds the --base tree alone, and without --base the command refuses the empty tree. If the option occurs more than once, the last value wins.

[`--mode-ro-executables`]{#ostrya-commit-1-opt-mode-ro-executables}
:   Clear the write bits of every regular file that has an execute bit.

    The switch applies before --statoverride, so a --statoverride entry sets the final mode of its path.

[`--skip-if-unchanged`]{#ostrya-commit-1-opt-skip-if-unchanged}
:   Skip the commit if the tree and the attachments are equal to the parent.

    The parent is the commit of --parent, else the tip of --branch. With --orphan and no --parent, there is no parent. The command compares the root contents, the root metadata, and the attachments. The attachments are the entries that --related, --inherit-relateds, --replace-related, --drop-related, and --generate-composefs give. Their order has no effect. A new commit with no attachment is different from a parent that has one. With --generate-composefs and an equal tree, the command builds the image before it compares the attachments. With --oci-config, the OCI config commit is also one of the attachments.

    The command does not compare the subject, the body, the commit metadata, the detached metadata, and the signatures. So a new subject alone gives no new commit. Do not use the option to guarantee a new commit or a new signature.

    On a skip, the command prints the parent checksum. It writes no commit, moves no ref, makes no signature, and keeps each source of --consume. With no parent, the command writes the commit. With --table-output, the block shows the parent checksum and a zero for each count. The option conflicts with --tag.

[`--link-checkout-speedup`]{#ostrya-commit-1-opt-link-checkout-speedup}
:   Find a source file by its inode among the stored content objects.

    If a source file is a hardlink to a loose content object of this repository, the command does not read the file. It applies the commit modifiers to the metadata of the stored object. If the result differs, it writes a new object from the stored content. An `archive` repository stores each content object compressed, so the switch has no effect there.

[`-I, --devino-canonical`]{#ostrya-commit-1-opt-devino-canonical}
:   Use an inode match as the whole identity of a file.

    The commit modifiers then do not apply to that file, and the stored object goes into the commit as it is. This switch implies --link-checkout-speedup.

[`--timestamp TIMESTAMP`]{#ostrya-commit-1-opt-timestamp}
:   Set the timestamp of the commit.

    The value is `@SECONDS` since the Unix epoch, or a date and time with a UTC offset, for example `2020-01-02T03:04:05Z`. The offset is `Z`, `+HH`, `+HH:MM`, or `+HHMM`, or one of these forms with `-`. The command drops a fractional second, and refuses a value that it cannot read. Without this option, the commit uses `SOURCE_DATE_EPOCH` if it is set, else the current time.

[`--fsync POLICY`]{#ostrya-commit-1-opt-fsync}
:   Set the fsync policy of this commit with a boolean word.

    The words are `true`, `yes`, `1`, `false`, `no`, and `0`, in any letter case. A false word turns off fsync for this commit. A true word keeps the `[core] fsync` value of the repository config, so the option never turns on fsync that the config turns off. The command refuses any other word before it opens the repository.

[`--table-output`]{#ostrya-commit-1-opt-table-output}
:   Report the commit and the object counts in a `KEY: VALUE` block.

    Without this switch, the command prints the checksum alone. The block has seven lines in this order: `Commit`, `Metadata Total`, `Metadata Written`, `Content Total`, `Content Written`, `Content Cache Hits`, and `Content Bytes Written`. The last count is the content size of the regular files that the commit wrote, before compression.

[`--generate-sizes`]{#ostrya-commit-1-opt-generate-sizes}
:   Store the sizes of the objects of the commit in `ostree.sizes`.

    Only an `archive` repository writes this key. The key holds the objects that the last tree source adds, and the directory objects of the tree. A content object from an earlier source or from --base is not in the key.

[`--bootable`]{#ostrya-commit-1-opt-bootable}
:   Store `ostree.linux` and `ostree.bootable` in the commit metadata.

    The command reads the kernel version from the committed tree. The version is the name of the one directory under `/usr/lib/modules` that holds a `vmlinuz` entry. The command refuses a tree with no such directory, or with more than one. `ostree.bootable` is `true`. The two keys come first in the metadata, and replace a value that another option gives for the same key.

[`--generate-composefs-metadata`]{#ostrya-commit-1-opt-generate-composefs-metadata}
:   Store the composefs image digest of the tree in the commit metadata.

    The key is `ostree.composefs.digest.v0`, and the value is the fs-verity digest of the image as a byte array. The value depends on the committed tree alone. `archive`, `bare`, and `bare-user` commit the same tree and give the same digest. `bare-user-only` canonicalizes the tree, so it can give another digest. It replaces a value that --add-metadata-string, --add-metadata, or --keep-metadata gives for the same key.

[`--generate-composefs`]{#ostrya-commit-1-opt-generate-composefs}
:   Write the composefs image of the tree as an image commit, and name it as the attachment `composefs` of the commit.

    The option turns on --generate-composefs-metadata. The command builds the image of the tree one time. In the same transaction, it writes the image commit, whose tree holds the image as the file `/root.cfs`. The commit carries `ostree.composefs.digest.v0` with the fs-verity digest of the image, and names the image commit as the attachment `composefs` in field 2. The attachment makes the commit different from the commit that --generate-composefs-metadata alone writes for the same tree. Each transfer that carries attachments carries the image commit.

    The command refuses --related, --replace-related, and --drop-related with the name `composefs` before it takes the repository lock. The image commit replaces an attachment `composefs` of --inherit-relateds. The command refuses an image commit that the repository marks partial. A run that --skip-if-unchanged skips does not refuse it. The option works in each repository mode. In `archive` mode, the image file is compressed, and a mount refuses the repository. This option is an extension of ostrya.

[`--oci-config FILE`]{#ostrya-commit-1-opt-oci-config}
:   Write the OCI image configuration in FILE as an OCI config commit, and name it as the attachment `oci/config` of the commit.

    FILE holds the JSON text of one OCI image configuration. It gives the command, the environment, and the user of a container that runs the tree of the commit. In the transaction of the commit, the command writes the OCI config commit, whose tree holds the text, unchanged, as the file `/oci.json`. The commit names it as the attachment `oci/config` in field 2. The same text gives the same OCI config commit, and a change of the whitespace gives another one. Each transfer that carries attachments carries the OCI config commit.

    The command reads FILE one time, before it takes the repository lock. FILE can be a pipe, and holds at most 1 MiB. The command refuses a text that is not a valid configuration. It does not compare the architecture and the operating system with the host. A refusal gives no new object and no ref.

    The command refuses --related, --replace-related, and --drop-related with the name `oci/config` before it takes the repository lock. The OCI config commit replaces an attachment `oci/config` of --inherit-relateds. The command refuses an OCI config commit that the repository marks partial. A run that --skip-if-unchanged skips does not refuse it. In a `bare` repository that does not hold the file `/oci.json`, the write needs root. The option can occur one time. This option is an extension of ostrya.

[`--tree dir=PATH or tar=TARFILE or ref=COMMIT`]{#ostrya-commit-1-opt-tree}
:   Add a tree source: a directory, a tar archive, or a committed tree.

    The option can occur more than once. `tar=-` and `tar=/dev/stdin` read standard input. The command overlays the sources in command-line order. A later source replaces the files of the same name and the directory metadata of an earlier source. The command refuses a name that is a directory in one source and a file in another. With this option, the command ignores PATH. The COMMIT of `ref=` can be a revision chain, as the REV of `ostrya rev-parse` states.

[`--base REV`]{#ostrya-commit-1-opt-base}
:   Start from the given commit as a base.

    No modifiers apply to the base. The base is the bottom layer at any position on the command line, and the tree sources go on top of it. An entry that no source changes keeps the mode, the owner, and the extended attributes of the base. If the option occurs more than once, the last value wins. REV can be a revision chain, as the REV of `ostrya rev-parse` states.

[`--consume`]{#ostrya-commit-1-opt-consume}
:   Remove each directory source after the commit.

    The command first writes the commit and the refs, and prints its output. Then it removes each `dir=` source and PATH, with all files in it. The command does not open or remove an entry that --skip-list names, and it keeps each directory that holds such an entry. A line `/` keeps the whole source. If the last component of the path is `.`, for example `.`, `./`, or `a/.`, the command removes the contents and keeps the directory. A `tar` or `ref` source ignores this switch. If the command writes no commit, it removes no source. If a removal fails, the command prints the path and the error, removes the other sources, and exits 1. The commit and the refs stay.

[`--tar-autocreate-parents`]{#ostrya-commit-1-opt-tar-autocreate-parents}
:   Create the missing parent directories of the members of a tar archive.

[`--tar-pathname-filter REGEX,REPLACEMENT`]{#ostrya-commit-1-opt-tar-pathname-filter}
:   Rename the members of a tar archive with REGEX,REPLACEMENT.

    The value splits at its first comma. REGEX is a PCRE2 expression with UTF and Unicode properties on. The command replaces each match in the path name of each member. In REPLACEMENT, `\0` to `\9`, `\g<name>`, and `\g<number>` insert the text of a group, and `\\` inserts a backslash. The command reads the value only when it reads a tar source. If the option occurs more than once, the last value wins.

[`--gpg-sign KEY-ID`]{#ostrya-commit-1-opt-gpg-sign}
:   The GPG key ID to sign the commit with.

    Each occurrence adds one signature under `ostree.gpgsigs` in the detached metadata, in command-line order. The key ID must name exactly one secret key, and the command refuses a key ID of less than 8 bytes. These signatures come after the --sign and --sign-from-file signatures. If a key cannot sign, the command writes no object and moves no ref.

[`--gpg-homedir HOMEDIR`]{#ostrya-commit-1-opt-gpg-homedir}
:   The GPG home directory that holds the keyrings.

    \--gpg-sign reads it, and so do --sign and --sign-from-file under --sign-type=gpg. It wins over `GNUPGHOME`. Without this option, gpg uses its own home directory.

[`--sign KEY_ID`]{#ostrya-commit-1-opt-sign}
:   Sign the commit with this key.

    For `ed25519` and `spki`, the key is the base64 of the secret key. An `ed25519` secret key is 64 bytes: the 32-byte seed, then the 32-byte public key. An `spki` secret key is a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key, and its base64 can hold line breaks. For `gpg`, the key is a key ID. Each occurrence adds one signature. The --sign-type before the key selects its engine. The command reads every key before it makes the first signature, so a bad key gives no signature. The order is the --sign keys, then the --sign-from-file keys, then the --gpg-sign keys.

[`--sign-from-file PATH`]{#ostrya-commit-1-opt-sign-from-file}
:   Sign the commit with the key of this file.

    Each occurrence adds one signature. For ed25519 and gpg, the key is on the first line of the file, and the command ignores the rest of the file. A NUL byte ends the line, and the command refuses a first line of more than 65536 bytes. For spki, the file holds one PEM `PRIVATE KEY` block, a PKCS#8 DER, and the command ignores the text outside the block. The command refuses an spki file of more than one block. The spki file is a regular file of at most 1 MiB. The command refuses an empty path with a message of its own. The --sign-type before the path selects the engine.

[`--sign-type NAME`]{#ostrya-commit-1-opt-sign-type}
:   The signature engine of the --sign and --sign-from-file keys after it.

    The names are `ed25519`, `spki`, and `gpg`. The match is case sensitive, and the command refuses any other name. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type. --gpg-sign is not a key of this option.

[`--x509-chain FILE`]{#ostrya-commit-1-opt-x509-chain}
:   Attach the X.509 certificate chain of FILE to the spki signatures of the run.

    FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates. The key of the leaf certificate must be the key of an spki secret key of the run. Each signature of that key carries the chain in the detached-metadata key `ostrya.x509.chains`. The command does not append a chain that the array already holds. The option can occur more than once, and does not take the engine of a --sign-type. FILE is a regular file of at most 1 MiB, with at most 8 certificates of at most 64 KiB each, and the array holds at most 16 chains. The command validates no chain. It refuses a chain whose leaf key is not the key of an spki secret key of the run, and it then writes nothing. A build without the spki engine refuses the option. The command reads FILE after it stages the tree, and before it publishes the objects. This option is an extension of ostrya.

[`--x509-crl FILE`]{#ostrya-commit-1-opt-x509-crl}
:   Attach the X.509 CRLs of FILE to the spki signatures of the run.

    FILE holds PEM `X509 CRL` blocks. Each spki signature of the run carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The command does not append a CRL that the array already holds. The option can occur more than once. FILE is a regular file of at most 1.5 MiB, with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs. The command checks no signature of a CRL. It refuses the option in a run with no spki secret key. A build without the spki engine refuses the option. The command reads FILE after it stages the tree, and before it publishes the objects. This option is an extension of ostrya.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-commit-1-see-also}

[ostrya(1)](ostrya.1.md)
