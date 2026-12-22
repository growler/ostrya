# Related commits {#format-extensions-related-commits}

A commit names its related commits in two fields. Each field is an `a(say)`
array. Each entry is a name and the 32 raw bytes of the checksum of a commit.

- Field 2 of the commit object holds the attachments ([Commit --
  `(a{sv}aya(say)sstayay)`](../metadata-objects.md "Commit -- `(a{sv}aya(say)sstayay)`")).
  The commit checksum and each signature of the commit cover the field.
- The key `ostrya.related` of the detached metadata (`.commitmeta`) holds the
  supplements. The value is a variant of type `a(say)`. The commit checksum does
  not cover the key, so a supplement can be added after the commit.

The name of an entry has the form `<class>/<name>` by convention, for example
`container/fe`, `boot/uki`, or `layer/base`. Each write of Ostrya refuses an
empty name and checks nothing else in the name.

A defective related value is one of these:

- an `ostrya.related` value that is not a variant of type `a(say)`
- an entry of either field with an empty name
- an entry of either field with a checksum that is not 32 bytes.

## Attachments

Field 2 cannot make a cycle, because the commit checksum covers field 2. Two
commits can name one attachment. The commit write of Ostrya sorts the entries by
name in byte order. It accepts an attachment that has attachments of its own. It
refuses two entries with one name, an attachment that the repository or the
writing transaction does not hold, and an attachment that is partial. The check
is shallow: it reads no attachment of an attachment. An attachment can have a
parent and supplements.

## Supplements

The add of a supplement (`Repo::add_supplement` and
`Transaction::add_supplement`) edits the first `ostrya.related` entry of the
dict:

- It removes each element with the name of the new element, also when two or
  more elements have that name. Then it adds the new element.
- It sorts the elements by name in byte order.
- If the dict has no such entry, it appends one after the other entries. If the
  commit has no detached metadata, it writes a dict with the one entry.
- Each other entry of the dict stays as it is.

The add checks the format of the new element alone: a name that is not empty and
a checksum of 32 bytes. It does not check that the repository holds the named
commit. If the stored value of the first entry is defective, the add refuses it,
and the `.commitmeta` file stays as it was. A supplement can name supplements of
its own, so the add can make a cycle.

Two writes check each `ostrya.related` entry of the dict, also a second entry
with the key:

- `Repo::write_commit_detached_metadata`
- the commit of a transaction, for a dict that
  `Transaction::set_commit_detached_metadata` queued.

A defective value fails the write with `Error::InvalidRelations`, and the write
changes no file. The check accepts elements that are not sorted, two elements
with one name, and a checksum of a commit that the repository does not hold. A
signature, a pull, and a receive store a dict with no check of the key.

A reader of the supplements reads the first `ostrya.related` entry of the dict.

## The switch of the destination

`[ex-ostrya] keep-detached-related` is a boolean with the default `true`. If it
is `false`, each transfer that writes into the repository drops `ostrya.related`
from each detached metadata dict that it stores:

- a pull from a remote, also through a static delta
- a local pull
- a receive: the push session and the one-way stream
- a push to a bucket repository.

The repository that stores the dict reads its own switch. A push to a bucket
reads the key from the `config` of the bucket. The sender has no option for the
key. A distribution repository sets `false`.

Under `false`, the transfer parses each `.commitmeta` that it stores, so a
`.commitmeta` that is not an `a{sv}` dict fails the transfer.

A pull and a push to a bucket replace the whole stored `.commitmeta` with the
dict that the switch leaves. This is also true for a local pull and for a pull
through a static delta. So a stored `ostrya.related` value stays only if that
dict is empty. If `ostrya.related` is the only key of a dict, the transfer
writes nothing for the commit, and the destination keeps the `.commitmeta` that
it holds. A receive merges the incoming dict into the stored dict, so a stored
`ostrya.related` value stays.

A local write ignores the switch and stores `ostrya.related`: a commit write,
`Repo::write_commit_detached_metadata`, the commit of a transaction,
`Repo::add_supplement`, `Transaction::add_supplement`, and a signature. The host
entries of the receive hooks are local writes of the server, and the switch does
not apply to them. The offline apply of a static delta writes no detached
metadata, so the switch does not apply to it.

A value that is not a boolean fails each transfer that reads it before the
transfer writes an object or a ref. A pull fails before its first request, and a
receive fails at `Hello` with `internal`. A push to a bucket fails before it
uploads an object or a ref file. It changes nothing in the bucket but the probe
key of the writer lock ([The config of a bucket
repository](s3-bucket.md "The config of a bucket repository")).

## The local prune

`ostrya prune` and `Repo::prune` keep the related commits of each commit that
they reach:

- The prune reads both fields of each commit that the walk reaches. It walks
  each commit that they name as a root of its own, at the global bound of the
  run: `--depth`, or `--keep-younger-than`.
- The prune reads the two fields of each related commit too. So it keeps the
  attachments of an attachment and the supplements of a supplement. The walk
  reads the fields of each commit one time, so a cycle ends the walk.
- A related entry that names a commit that the repository does not hold gives no
  error, and the walk reads nothing below it. The prune keeps the name of that
  commit, as it keeps the name of an absent parent within the bound. So the
  prune keeps the `.commitmeta` of that commit if the store holds it.
- The prune accepts field 2 entries that are not sorted, two entries with one
  name, and an attachment whose own field 2 is not empty. It roots on each such
  entry.
- A defective related value gives one warning for each defective entry, or one
  warning for a defective `ostrya.related` value. The defective entry or value
  roots nothing, and the other entries of the field root as usual. The text of a
  warning is `related commits in <field> of commit <checksum>: <reason>`, where
  `<field>` is `field 2` or `ostrya.related`. `ostrya prune` writes each warning
  on standard error after `warning: `, and exits 0.
- The prune reads the two fields also if each commit in the store is a root. So
  a run without `--refs-only` gives the same warnings.
- The prune parses a `.commitmeta` only if its bytes hold the key
  `ostrya.related` and its terminating NUL, the 15 bytes `6f 73 74 72 79 61 2e
  72 65 6c 61 74 65 64 00`. In a serialized `a{sv}` dict, the key of each entry
  is a NUL-terminated string at contiguous bytes. So a file that does not hold
  these bytes has no `ostrya.related` entry. The prune parses no such file. So
  such a file that does not parse gives no error and no warning.
- A `.commitmeta` that holds these bytes and does not parse as an `a{sv}` dict
  fails the prune. These bytes can also be in a value of another entry, for
  example in a string. Then the prune parses the file, and a file that does not
  parse fails the prune.
- A `.commitmeta` that is larger than the size cap of a metadata object fails
  the prune, also if it does not hold these bytes.
- The open of a `.commitmeta` follows a symlink. An open file that is not a
  regular file, for example a directory, fails the prune.
- A prune that fails on a `.commitmeta` deletes nothing.

The prune of a bucket repository reads field 2 alone ([The prune of a bucket
repository](s3-bucket.md "The prune of a bucket repository")).

The `ostree` command keeps no commit for an entry of field 2.

## Attachments in a pull from a remote

A pull from a remote takes the full set of attachments of each commit that it
reads. These commits are each target and each parent that the depth of the pull
takes. This is also true for a target or a parent that the repository holds
complete. The full set is the attachments of the commit, the attachments of each
attachment, and so on. The pull fetches the attachments one level at a time,
until a level has no new attachment.

The rules below apply to a pull over HTTP, over ssh, and from an `s3://`
address. They also apply to a pull through a session of the caller and to a pull
of collection refs:

- The first level holds the attachments of the targets, of the parents, and of
  the intermediate commits of a chain of static deltas. Each later level holds
  the attachments that the attachments of the level above name. A level holds no
  commit that an earlier run of the pull reached.
- The pull fetches each attachment at depth 0, at each level, so an attachment
  entry adds no parent to the pull. The pull fetches an attachment one time,
  also if several commits name it. A prune of the destination accepts the
  parents that the pull did not fetch, as after a pull with a small depth.
- For an attachment that the repository holds complete, the pull reads field 2
  from the commit object of the repository. It takes each attachment that this
  field names, level by level. It reads no tree of that attachment, requests no
  `.commitmeta` of it, and sends no request for it. The pull reads each commit
  at most one time. An attachment below it that the repository does not hold is
  fetched, and one that the repository holds partial is completed. One that
  neither the repository, a localcache repository, nor the remote holds fails
  the pull.
- The pull writes no ref for an attachment.
- The pull checks no signature of an attachment commit. Field 2 holds the
  checksum of the attachment, and the checksum and the signatures of the commit
  that names it cover field 2. The pull hashes the attachment commit that it
  stores and compares the result with that checksum. The pull makes no
  ref-binding check, no collection-binding check, and no timestamp check on an
  attachment.
- A field 2 can name a target, a parent that the depth of the pull takes, or a
  commit of a chain of static deltas. Such a commit keeps the checks of that
  role.
- The pull stores the `.commitmeta` of an attachment that it fetches, under the
  rule of `[ex-ostrya] keep-detached-related`. It parses that `.commitmeta` only
  if the rule drops `ostrya.related`. A `.commitmeta` that does not parse then
  fails the pull. Under the default rule, the pull stores the bytes as the
  remote serves them.
- For an attachment that the repository holds complete, the pull requests no
  `.commitmeta` and no object of the tree. So the attachment does not get the
  signatures that the remote added after the repository stored it. A pull that
  takes the attachment as a target requests its `.commitmeta`. An attachment
  that the repository holds partial gets its whole tree and its `.commitmeta`,
  and the pull removes its `.commitpartial` marker.
- A localcache repository can supply an attachment.
- The pull fetches the attachments after the commits that name them, in one more
  run for each level. It looks for a static delta of each attachment of a level
  after the run of the level above ([Static deltas of
  attachments](related-commits.md "Static deltas of attachments")). An
  attachment with no delta comes as loose objects.
- The pull does not follow a supplement.
- A commit-only pull and a pull with subpaths fetch no attachment.

The pull checks the format of field 2 of each commit that it reads, also of an
attachment that the repository holds complete. A commit-only pull and a pull
with subpaths check it too. A defective related value in field 2 fails the pull:
an entry with an empty name, and an entry with a checksum that is not 32 bytes.
At each level, an attachment that neither the repository, a localcache
repository, nor the remote holds fails the pull too. This is also true for a
parent that none of them holds, if a commit of the pull names it as an
attachment. The error names one commit that names the attachment:

```text
related commits in field 2 of commit <commit>: attachment <name> names commit <checksum>, which neither a source nor this repository holds
```

- Of the commits that name the attachment, the pull takes those of the lowest
  level, and of these the commit with the lowest checksum. The targets, the
  parents, and the commits of the chains of static deltas are level 0. The
  attachments of the first level are level 1.
- `<name>` is the name of the first entry of that commit that names the
  attachment.
- The pull gives the error when the run of the level ends. If several
  attachments fail in one run, the error names the attachment with the lowest
  checksum.

So the error does not change with the order in which the fetches end.

The pull reads no `.commitpartial` marker of the remote, also from an `s3://`
address. An attachment that the remote holds partial fails the pull with the
error of the first object that the remote does not hold. A failure of the pull
writes no object and no ref. The pull then removes the `.commitpartial` markers
that it wrote for absent commits, unless another transaction is open
([Commit-state markers](../object-store-layout.md "Commit-state markers")).

The pull of the `ostree` command fetches no attachment.

## Attachments in a local pull

A local pull takes the full set of attachments of each commit that it walks.
These commits are each target and each parent that the depth of the pull takes.
This is also true for a commit that the repository holds complete. The pull also
takes the full set of attachments of each intermediate commit of a chain of
static deltas. Discovery reads field 2 of such a commit from the superblock of
its step.

The full set is the attachments of the commit, the attachments of each
attachment, and so on. The pull reads field 2 of each attachment that it reads.
It takes the attachments that this field names, one level at a time, until a
level has no new attachment.

The rules below apply to a pull of refs and to a pull of commit operands. They
also apply to a pull of collection refs from a local candidate, and to the media
import and the media export. For a revision chain of a media import, they apply
to the final commit of the path, and the import takes no other attachment of the
commits before it:

- The pull imports each attachment at depth 0, at each level, so an attachment
  entry adds no parent to the pull. The pull imports an attachment one time,
  also if several commits name it, and the walk of the attachments reads its
  commit object one time.
- For an attachment that the repository holds complete, the pull reads field 2
  from the commit object of the repository. It takes each attachment that this
  field names, level by level. It decodes field 2 alone, and checks no other
  field of that commit. A repository that the `ostree` command wrote can hold a
  commit complete with its attachments absent. The pull reads each commit at
  most one time. An attachment below it that the repository does not hold is
  imported, and one that the repository holds partial is completed. The walk of
  the attachments reads commit objects alone, and no tree, before the
  transaction opens.
- The pull writes no ref for an attachment.
- The pull checks no signature of an attachment commit. Field 2 holds the
  checksum of the attachment, and the checksum and the signatures of the commit
  that names it cover field 2. An untrusted pull (`--untrusted`,
  `PullFlags::UNTRUSTED`) hashes the attachment commit that it reads and
  imports, and compares the result with that checksum. The pull from a local
  candidate of a collection pull whose keys check signatures does the same. A
  pull without the flag trusts the source for an attachment as for each other
  object. The pull makes no ref-binding check on an attachment.
- A field 2 can name a target, a parent that the depth of the pull takes, or a
  commit of a chain of static deltas. Such a commit keeps the checks of that
  role.
- The pull copies the `.commitmeta` of an attachment that it imports, under the
  rule of `[ex-ostrya] keep-detached-related`. It parses that `.commitmeta` only
  if the rule drops `ostrya.related`. A `.commitmeta` that does not parse then
  fails the pull. Under the default rule, the pull copies the bytes as it reads
  them.
- For an attachment that the repository does not hold complete, the pull reads
  the commit object from the source, then from each localcache repository, then
  from the repository. It reads no commit object of an attachment that a chain
  of static deltas makes.
- For an attachment that the repository holds complete, the pull walks no tree
  and copies no `.commitmeta`. So the attachment does not get the signatures
  that the source added after the repository stored it. A pull that takes the
  attachment as a target copies its `.commitmeta`. An attachment that the
  repository holds partial gets the walk of its whole tree and its
  `.commitmeta`, and the pull removes its `.commitpartial` marker.
- A pull that reads static deltas looks for a delta of each attachment that it
  appends, before its transaction opens ([Static deltas of
  attachments](related-commits.md "Static deltas of attachments")). The pull
  applies these deltas after the deltas of the targets. It imports an attachment
  with no delta loose, unless a chain of static deltas of the pull makes that
  commit.
- The pull does not follow a supplement.
- A commit-only pull imports no attachment.

The pull checks the format of field 2 of these commits:

- each commit that it walks
- each commit of a chain of static deltas
- each attachment that it reads, also an attachment that the repository holds
  complete.

A commit-only pull checks it too, for the commits that it walks. A defective
related value in field 2 fails the pull: an entry with an empty name, and an
entry with a checksum that is not 32 bytes. These failures also fail the pull,
at each level of the attachments:

- An attachment that neither a source nor the repository holds, also below an
  attachment that the repository holds complete. This is also true for a parent
  that the source does not hold, if a commit of the pull names it as an
  attachment.
- An attachment that the first source or localcache repository that holds it
  marks partial. A partial copy in the repository is the copy that the pull
  completes.

The error of these two failures names the commit that first names the
attachment. The pull finds each of these failures before its transaction opens,
so it writes no object, no ref, and no `.commitpartial` marker. The same is true
for an attachment with no delta under the requirement of static deltas.

After the transaction opens, and before the pull writes a marker, the pull
checks again each attachment that the walk found complete in the repository. If
the repository no longer holds one of them complete, the pull fails. The error
names the commit that first names the attachment. The pull writes no object, no
ref, and no marker. The walk gives the same error if the commit object of such
an attachment is absent when the walk reads its field 2.

The `pull-local` command of `ostree` imports no attachment.

## Static deltas of attachments

A static delta carries its target alone, so each attachment gets a delta of its
own. A pull looks for the delta of each attachment that it fetches and that the
repository does not hold complete. A pull from a remote looks for the deltas of
one level of attachments after the run of the level above. It fetches the
attachments of the level in one more run. A local pull looks after the walk of
the commit chains, before its transaction opens. It looks only if it reads
static deltas: under the option that requires them, or with a list.

The pull can reach an attachment as a target, as a parent, or as an intermediate
commit of a chain of static deltas. Such an attachment gets no search of its
own.

The search for the delta of an attachment is the search for the delta of a
target (the rustdoc of `Repo::pull`, "Static deltas"), with this `from`:

paired entry
: For an attachment with the name N, the entry with the name N in field 2 of the
  commit that the local ref of a target names before the pull. The target is a
  target whose chain names the attachment. The chain of a target is the target
  and the parents that the depth of the pull takes.

- Each target gives at most one paired entry. If its chain names the attachment
  under two names, the name nearest to the tip applies. If field 2 holds two
  entries with that name, the first entry applies.
- If the repository has no local ref for a target, or does not hold the commit
  of the ref, the target gives no paired entry. The target also gives no paired
  entry if field 2 of that commit does not decode or has a defective entry.
- A target whose name is the full hex form of its commit gives no paired entry,
  as the target of a `CHECKSUM` operand of a pull.
- An intermediate commit of a chain of static deltas that the depth does not
  take is not in the chain of a target. So it gives no paired entry.
- In a pull from a remote, an attachment X can have no chain that names it, and
  an attachment D of the level above can name it. Then X takes its paired
  entries from the `from` of the delta of D.
- D gives at most one paired entry: the entry with the name N in field 2 of the
  `from` of D. N is the name of the first entry that names X in field 2 of D.
- A D with no `from` gives X no paired entry. Then X takes the from-scratch
  delta if no other D gives it a paired entry that the repository holds
  complete. The paired entries follow the order of the attachments of the level
  above.
- If D is the final commit of a revision chain operand of a pull, the old final
  commit of D takes the place of the `from` of D, also if the repository holds
  it partial. The old final commit is the final commit of the same entries below
  the commit that the local ref of the head names before the pull (the rustdoc
  of `Repo::pull`, "Static deltas"). A local pull applies this rule to each
  attachment that D names. A deeper attachment of D gets no paired entry from
  the level above.
- The `from` is the first paired entry that the repository holds complete. The
  order is the order of the targets of the pull, or of the attachments of the
  level above.

The pull takes the first delta that it finds, in this order:

1. `<from>-<to>`
2. `<c>-<to>`, for each commit `c` that the repository holds complete, other
   paired entries included
3. the from-scratch `<to>`, only if the repository holds no paired entry
   complete

With a summary, the pull reads the delta index of the attachment ([Static delta
index files](../object-store-layout.md "Static delta index files")), and else
the `ostree.static-deltas` map of the summary, as for a target. With no summary,
a pull from a remote requests `<from>-<to>` by name, or the from-scratch `<to>`
if it has no `from`. With a list of static deltas, the pull takes one entry of
the list whose target is the attachment, in the order above. It plans no chain
of deltas to the attachment. Step 2 then goes in list order.

The final commit of a revision chain operand of a pull gets the same search,
with its old final commit as the `from` if the repository holds it complete, and
with no step 3. With no `from`, the pull looks for the delta only if a summary,
a delta index, or a list advertises deltas.

The option that disables static deltas applies to each attachment. Under the
option that requires static deltas, an attachment with no delta fails the pull
with this message, and the pull moves no ref:

```text
Static deltas required, but none found for <name> of <ref> to <checksum>
```

`<ref>` is the first target whose chain names the attachment, as the pull names
it. `<name>` is the name of the entry nearest to the tip of that chain. If no
chain of a target names the attachment, `<ref>` is the first target of the pull.
An attachment that only attachments name is such a case. `<name>` then comes
from the commit of the pull with the lowest checksum that names the attachment.
If that commit has two entries for the attachment, `<name>` is the lowest name.
`<checksum>` is the attachment. A from-scratch delta that step 3 leaves alone
counts as found, and the pull fetches the attachment loose. A delta that the
advertisement or the list names and the source does not hold counts as none.

A pull from a remote looks for the delta of an attachment before it fetches the
attachment. Under the option that requires static deltas, an attachment with no
delta fails the pull with the message above, also if no source holds it. A local
pull reads the commit of each attachment before the search. So an attachment
that no source holds fails the pull before the search for its delta.

The pull checks no signature of the superblock of the delta of an attachment. It
checks the digest that the advertisement or the list states, the `from` and the
`to` of the superblock, and each inline part. The parse of the superblock
compares the checksum of the commit that the superblock carries with the `to`.
The `to` is the checksum in field 2. A failed check fails the pull.

A pull from a remote requests the superblock of the delta of each attachment one
time. After the digest check, it writes each superblock of a level to one temp
file in `tmp/` of the repository. After the parse of the superblock, it writes
the commit that the superblock carries to the same file. For the delta of the
final commit of a revision chain operand, it writes no commit, because the walk
of the path fetched the commit object. Each level has a file of its own. The
file opens at the first write, and the pull keeps it until the run of the level
ends. The pull removes it before the search of the next level, so `tmp/` holds
at most one such file at a time.

The step of an attachment parses field 2 when it reads the commit bytes. The
bytes come from the remote or from a localcache repository. For a commit that a
delta carries, they come from the file of its level. The pull keeps these
entries in memory, and the next level reads them. It reads no record of the
removed file. A failed check fails the pull, so the file holds checked bytes.

The step of the commit reads the commit from the file. Just before the parts of
a delta, the pull parses its superblock again from the file, and it drops the
parse after the last part. This is also true for a remote with no summary, which
states no digest of a superblock.

The file holds at most 1 GiB, four superblocks of 128 MiB with their commits. If
the superblocks and the commits of the attachments of one level pass this limit,
the pull fails with an error that names the limit. It does not fetch the
attachments loose. The limit applies to each level, and the error has the same
text at each level.

## Attachments in a push

A push follows the full set of attachments of each commit that it offers: each
source commit and each history commit of the offer. The full set is the
attachments of the commit, the attachments of each attachment, and so on. The
push reads field 2 of each attachment that it reads from the local repository.
It takes the attachments that this field names, one level at a time, until a
level has no new attachment.

The rules below apply to a push over ssh and over HTTP, and to a push over the
streams of the caller. They also apply to a push to a bucket repository:

- The push reads the commit objects of the full set alone, and no tree. It reads
  each commit one time, also if several commits name it. It reads the full set
  before the negotiation of the commits, also below an attachment that the
  server holds.
- The push sends each attachment at depth 0, at each level, so an attachment
  entry adds no parent to the push. The push offers an attachment one time, also
  if several commits name it. The first `Have` offers the full set. A prune of
  the server accepts the parents that the push did not send, as after a push
  with a small depth.
- The push writes no ref for an attachment.
- The push makes no ref-binding check and no collection-binding check on an
  attachment.
- An attachment is an offered commit for each other rule. For an attachment that
  the server lacks, the push sends the commit object, the objects of its tree,
  and its `.commitmeta`. The push walks no tree of an attachment that the server
  holds. An attachment that a bucket repository holds with a partial-commit
  marker gets the walk of its whole tree, and the push deletes the marker.
- The push does not follow a supplement. `ostrya.related` goes with the
  `.commitmeta` of its commit.

The push checks the format of field 2 of each commit of its walk. The walk holds
each source commit, and each parent that the depth takes. With no depth, the
walk holds each parent of the local chain. This is also true for a history
commit that the push does not offer. It also checks the format of field 2 of
each attachment of the full set. A defective related value in field 2 refuses
the push: an entry with an empty name, and an entry with a checksum that is not
32 bytes. For a defective entry of an attachment, the error names the
attachment.

An attachment of the full set refuses the push too if the local repository does
not hold it or marks it partial. This is also true below an attachment that the
server holds. This is also true for a parent that ends a chain, if a commit of
the push names it as an attachment. The error names the commit that first names
the attachment. Each write of a commit checks that its attachments are complete.
So this refusal occurs in a damaged repository, or in a repository that the
`ostree` command wrote. `Repo::push`, `Repo::push_over_stream`, and
`Repo::push_to_bucket` give `Error::InvalidRelations` for each of these
failures. So do `Repo::push_onto` and `Repo::push_onto_over_stream`.

With a depth, the push finds each of these failures before it writes a byte or
sends a request. With no depth, the push finds the failures of the full set of
attachments of the history commits after the cut at the tip of the destination
ref. It finds them after `HelloReply` in a session, and under the writer lock of
a bucket repository. The push then sends no object. A session ends with `Abort`,
and a push to a bucket repository uploads nothing and releases the lock. The
push reads no attachment of a history commit that it does not offer, unless that
commit is in the full set of attachments of an offered commit.

`ostrya push --onto` sends the full set of attachments of its local commit by
these rules, at depth 0, with no ref, and with no history commit ([Server
commit](push-session.md "Server commit")). `ostrya push-tree` sends no
attachment.

The server checks the attachments of the commits that it stages and of the new
commits. It also checks the attachments below each attachment that it holds
complete. Check 6 of [Commit and
CommitReply](push-session.md "Commit and CommitReply") states the two checks. It
checks no signature of an attachment and adds no server signature to it, unless
the attachment is also a new commit (checks 8 and 9). For a server commit, the
server checks the full set of attachments that field 2 of the server commit
names, by the same rules ([Server commit](push-session.md "Server commit"),
checks 3, 5, and 6).

## Attachments in a one-way stream

An ostrya sender of a one-way stream follows the full set of attachments of each
new commit of the stream. A new commit is a commit that an update of `Commit`
sets. The sender reads the full set as a push does ([Attachments in a
push](related-commits.md "Attachments in a push")): one level at a time, from
the commit objects alone, and each commit one time.

- The sender sends each attachment at depth 0, at each level, so an attachment
  entry adds no parent to the stream. The stream carries an attachment one time,
  also if several new commits name it, or if it is also a new commit.
- `Commit` holds no update for an attachment.
- The sender makes no ref-binding check on an attachment.
- For each attachment, the stream carries the commit object, the objects of its
  tree, and its `.commitmeta`. An object that a new commit and an attachment
  share goes in the stream one time.
- The sender does no negotiation, so it sends an attachment that the server
  holds. The server accepts that attachment and drops its `.commitmeta` ([Commit
  and CommitReply](push-session.md "Commit and CommitReply"), check 5).
- The sender does not follow a supplement. `ostrya.related` goes with the
  `.commitmeta` of its commit.

The sender checks the format of field 2 of each new commit and of each
attachment of the full set. A defective related value in field 2 refuses the
export: an entry with an empty name, and an entry with a checksum that is not 32
bytes. For a defective entry of an attachment, the error names the attachment.
An attachment of the full set that the repository of the sender does not hold,
or marks partial, refuses the export too. The error names the commit that first
names the attachment. The sender finds each of these failures before it writes
the first byte of the stream. `Repo::export_stream` then gives
`Error::InvalidRelations` for each of these failures.

The server checks the attachments of the commits that it stages, as in a push
session ([The one-way stream](one-way-stream.md)). A server that holds an
attachment with a partial-commit marker refuses the stream with
`missing-objects` and no `missing` detail. The server refuses the stream
although the stream carries the whole tree of the attachment ([Commit and
CommitReply](push-session.md "Commit and CommitReply"), check 6). To complete
the attachment at the server, a sender sends it as the new commit of an update,
in that stream or in an earlier one. The server then checks the tree of the
attachment and removes its marker.

## Attachments in the fsck

`Repo::fsck` and `ostrya fsck` check field 2 of each commit that they verify.
They verify each commit that has no partial-commit marker at the start of the
run and that the run does not delete. The run reads field 2 from the read of its
object walk, so it reads no object again. It gives one finding for each entry,
in the stored order, and the first rule that applies gives the kind:

- `Defective`: the entry has an empty name, or a checksum that is not 32 bytes.
- `Absent`: the repository does not hold the commit object at the start of the
  run, or the run deletes it.
- `Partial`: the commit has a partial-commit marker at the start of the run, or
  its tree reaches an object that is absent or that the run deletes. The marker
  of a pull gives this finding too, because a complete commit has its full set
  of attachments. The run does not read field 2 of a commit with a marker.
- `Partial`: the commit has an `Absent` or a `Partial` finding on an entry of
  its own field 2. The run applies this rule again until no finding changes, so
  it reaches each commit above a broken attachment, at each depth. In R -> C ->
  D with D absent, one run gives `Absent` on the entry D of C and `Partial` on
  the entry C of R. The rule reads only the data and the findings that the run
  already holds.

A `Defective` finding does not make the commit above it partial. The checksum of
the attachment covers its field 2, so a pull gives the same entry again. An
entry that no rule applies to gives no finding. A checksum that field 2 names
under two names gives two findings. Two entries with one name, and names that
are not sorted, give no finding. The text of a finding is the text of
`Error::InvalidRelations` for field 2: `related commits in field 2 of commit C:
attachment N names commit D, which the repository does not hold`, `..., which is
partial`, or the defect of the entry. Each `Partial` finding names the
attachment one level below, and the finding on that attachment names the next
level.

With the default `mark_partial` and `mark_attachments`, the run writes the
marker `state/<commit>.commitpartial` of each commit with an `Absent` or a
`Partial` finding. The markers reach each commit above a broken attachment, so a
later pull of the top commit fetches the full set of its attachments again. A
`Defective` finding gets no marker, because a pull cannot repair it.

With `mark_attachments` false, or with `ostrya fsck --no-mark-attachments`, the
run reports each finding and writes no marker for it. The markers for absent and
deleted objects do not change. With `mark_partial` false, the run writes neither
kind of marker. A marker of this check does not change the other findings of the
run.

`ostrya fsck` writes each finding on standard error and exits 1. A run that ends
early does not reach this check. The check runs before the tombstone step of
`--add-tombstones`.

The fsck of a bucket repository makes the same findings as `attachment` findings
([The fsck of a bucket
repository](s3-bucket.md "The fsck of a bucket repository")).
