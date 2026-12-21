# The pull of collection refs {#format-extensions-collection-pull}

`ostrya pull --collection ID [REF]...` pulls refs of the collection `ID` from
the remotes that serve it. The candidates are the `[remote "NAME"]` groups with
`collection-id=ID`, and the groups whose `mirrored-collection-ids` holds `ID`,
in the order of the config. The command reads both keys of each remote. A
`collection-id` value with a malformed escape sequence in any remote fails the
command. A `collection-id` value that breaks the collection-id rule does not
fail the command. A `mirrored-collection-ids` value that breaks a rule of that
key in any remote fails the command. The `ostree` command does this work with
`find-remotes --pull`.

## Operands

Each `REF` is `NAME` or `@ID:NAME`, and both forms name the ref `NAME` of `ID`.
A name that occurs again in either form adds nothing. Before its first request,
the pull refuses these operands:

- an operand `@C:NAME` of another collection `C`, with `Error::InvalidInput`;
- an operand that starts with `@` and is not an `@ID:NAME` ref, with
  `Error::InvalidRefspec`.

The library call `Repo::pull_collection` reads `PullOptions::refs` with the same
rules.

An operand of `Repo::pull_collection` can also be a commit operand. A commit
operand names its commit by the checksum: `CHECKSUM`, `NAME@CHECKSUM`, or
`@ID:NAME@CHECKSUM`. The checksum is 64 lowercase hex characters. In the second
and the third form, the checksum starts after the last `@` that is not the first
character. `CHECKSUM` fetches the commit and writes no ref. The other two forms
fetch the commit and write the ref `NAME` of `ID` to it. `NAME` does not have to
be a ref that a candidate lists.

A plain operand of 64 lowercase hex characters is a `CHECKSUM` operand, and
names no ref. Before its first request, the pull refuses these operands:

- an operand whose checksum part is not 64 lowercase hex characters, and a
  commit operand whose `NAME` fails the ref-name rule, with
  `Error::InvalidRefspec`;
- a commit operand `@C:NAME@CHECKSUM` of another collection `C`, with
  `Error::InvalidInput`;
- two operands that give one `NAME` with two commits, and `NAME` beside
  `NAME@CHECKSUM`, with `Error::Pull("the refs A and B write one ref PATH")`,
  unless the pull writes no ref (`PullOptions::no_ref_writes`);
- a `CHECKSUM` operand under `TimestampCheck::CurrentRef`, with
  `Error::InvalidInput`;
- a `CHECKSUM` operand whose commit this repository does not hold complete,
  under `require_static_deltas`, with `Error::Pull`.

A commit operand that occurs again with the same commit adds nothing, also in
the other form. The limits of a ref listing request below do not apply to the
`NAME` of a commit operand.

A name of 64 lowercase hex characters is a valid ref name. The operand
`CHECKSUM@CHECKSUM` writes the ref of that name. A `CHECKSUM` operand of the
same checksum beside it fetches no other object and changes no ref. The operand
`@ID:CHECKSUM` names the listed ref of that name. The pull writes that ref at
the commit that the selected candidate lists, also beside a `CHECKSUM` operand
of that commit. In both cases, the last two refusals of the list above still
apply to the `CHECKSUM` operand.

Before its first request, the pull refuses a `REF` in these cases:

- its entry `ID/REF` is longer than 4,096 bytes;
- its entry `ID/REF` has more than 256 parts;
- its request target alone over HTTP (item 2 below) is longer than 16 KiB.

An operand can also be a revision chain: one of the operands above, the head,
then one or more entries, each after a `#` ([Revision
syntax](../object-store-layout.md "Revision syntax")). The rules above apply to
the head. The probe and the selection read the head alone, as an operand with no
entry.

## Candidate config

The pull resolves the address and the trust of each candidate. It builds the
HTTP client of each HTTP candidate and of each candidate at an `s3://` address.
It checks the ssh command and the send command of each ssh candidate. An error
in the config of any candidate stops the pull.

For a local candidate (below), the config errors are a `file:` address with one
of these defects:

- a host part, `localhost` too;
- no path;
- no `//`;
- `%`, `?`, or `#`.

With a local candidate, the pull also refuses an option of another transport:

- a TLS path;
- a header;
- a retry count of more than 0;
- a low-speed limit;
- an S3 setting;
- an ssh command.

## The probe

The pull asks each candidate in turn for the commit of each ref. This step is
the probe. The pull opens one session to each candidate: an ssh client over ssh,
or the HTTP client over HTTP and to an `s3://` address. The pull from a selected
candidate uses the same session.

1. If the remote config asks for a signature on the summary
   (`gpg-verify-summary`, `sign-verify-summary`), the remote has a summary
   policy. The pull then reads `summary.sig` and `summary`. It verifies the
   summary and reads the refs from it. No signature covers a ref listing, so the
   pull reads no listing from such a candidate.
2. Otherwise, the pull reads a ref listing ([The ref listing](ref-listing.md)).
   The entries of the local refs are the names `REF`. The entries of the
   collection refs are the names `ID/REF`. A request holds at most 128 names, so
   it holds at most 256 entries ([Ref
   selectors](ref-patterns.md "Ref selectors")). Over HTTP, the request target
   of a request is also at most 16 KiB, from `_ostrya/refs/v1` to the end of the
   query. A longer list of names takes more requests.
3. A pull with no `REF` first sends one entry of each kind. The one entry of the
   local refs is `!**`, which selects no ref. The one entry of the collection
   refs is `ID/**`. If the listing states `ID` in
   `ostree.summary.collection-id`, the pull sends a second request. This request
   holds no entry of the local refs, which selects each local ref. It holds no
   selector of the collection refs.
4. If the server answers a listing request with a status from 400 to 499, the
   pull reads `summary`. An example is 404 from a static server. A 403, a 404,
   and a 410 for `summary` mark it absent. A remote with no listing and no
   summary lists no ref. Over a stream session, the server always serves the
   listing.

For each commit operand, the pull requests the commit object
`objects/XX/REST.commit` from each candidate in turn, until one candidate serves
it. The request to a candidate comes after the refs of that candidate. The
candidate that serves the object is the candidate of the operand. If a candidate
does not serve the object, with the status 403, 404, or 410, the pull asks the
next candidate. The pull gives no warning for that candidate.

The pull hashes the object against its name, reads the timestamp of the commit,
and drops the bytes. It asks no later candidate for a commit that an earlier
candidate serves. A local candidate serves a commit that its repository holds,
and the pull hashes no commit in this step.

If each operand is a commit operand, the pull reads no ref listing, no
`summary`, and no `summary.sig` of a candidate. A summary policy does not apply
in this case. The pull opens no session to the candidates after the candidate
that serves the last commit. If one operand is not a commit operand, items 1 to
4 apply to each candidate.

A candidate at an `s3://` address is a bucket repository ([The S3 bucket
repository](s3-bucket.md)), which serves no ref listing. The pull sends it no
listing request, and reads the refs from its summary alone. It reads `summary`
through the bucket client, as a pull from that remote does. Under a summary
policy, it also reads `summary.sig`. It asks for `summary.sig` first. If the
fetcher admits two requests at once, the two requests are in flight together. A
bucket repository with no `summary` is skipped. The pull takes the commit that
the summary lists for a ref, also when the ref file of the bucket names another
commit.

## Local candidates

A candidate is a local candidate when its `pull-url`, or else its `url`, has the
scheme `file`, in ASCII letters of either case. Its address is `file://`
followed by an absolute path. The pull takes the path as written, and decodes no
`%` escape. A `pull-url` with another address takes priority over a `file://`
value of `url`. The pull ignores the TLS keys, the key `proxy`, and the ssh keys
of a local candidate.

The probe opens the repository at the path in the strict open mode
(`Repo::open_at_strict`). The repository stays open until the pull from it ends.
The open reads `config` and opens `objects`, and reads no remotes directory of
the source. A path with no repository skips the candidate.

Under a summary policy, the probe reads `summary` and `summary.sig` of the
repository under the size cap of a summary. It verifies the summary and reads
the refs from it, as item 1 states. Otherwise, the probe reads the ref files of
`ID` by the rule of `Repo::list_collection_refs_in`. In a source whose `[core]
collection-id` is `ID`, the refs of `ID` are the refs of `refs/heads/`. The
probe then does not read `refs/mirrors/ID/`. The probe reads only the
directories that the requested names can reach. The timestamp of each ref is the
timestamp of its commit in the source.

A local candidate reads the source through the file system. The client groups of
the source do not apply, because they govern `ostrya serve` and `ostrya send`
alone. The file permissions control the access. If the probe cannot read a
directory outside the selection, nothing fails. If the probe cannot read a
directory or a ref file inside the selection, the pull skips the candidate.

For `remote refs` and `remote summary`, the fetch of the summary of a remote at
a `file://` address reads the local repository at the path. It opens the
repository in the strict open mode. It reads `summary` and `summary.sig` under
the size cap of a summary.

`Repo::pull` of a remote at a `file://` address reads the repository at the path
through the same strict open. It reads `summary` first. Without a summary
policy, it then reads the ref file of each ref that the summary does not list:
`refs/heads/NAME`, or `refs/mirrors/ID/NAME` for a ref of another collection.
Under a summary policy, the pull reads no ref file, and a ref that the summary
does not list fails the pull. The collection id of the source is its `[core]
collection-id`, else the `ostree.summary.collection-id` of the summary. The pull
then imports the objects as a local pull does.

In the listing or the summary, the refs of `ID` are in field 0 when
`ostree.summary.collection-id` is `ID`. Otherwise they are in
`ostree.summary.collection-map` under `ID`, and the pull ignores field 0. The
timestamp of each ref is its `ostree.commit.timestamp`, a big-endian `t`.

## Client identification and claims

A candidate that `ostrya serve` serves identifies the client of each request
([Authentication of the receive
endpoint](serve-endpoints.md "Authentication of the receive endpoint")) in one
of these ways:

- by the client certificate of `tls-client-cert-path` and `tls-client-key-path`
  of the remote, which gives a `tls:*`, `tls:NAME`, or `tls-sha256:HEX` item;
- by the client address, which gives a `net:` item;
- by an `Authorization` header in the `http_headers` of the endpoint overrides
  of the caller: a bearer token gives a `token-sha256:HEX` item, and a Basic
  credential gives a `basic-sha256:HEX` item;
- with no credential, which gives the `anonymous` item.

Over ssh, `ostrya send` identifies the client by its `ssh:NAME` item. Claims
never apply to `net:`, `anonymous`, or `ssh:NAME`.

The listing holds the refs that the client reads ([Read
access](serve-endpoints.md "Read access")). With `tls-accept-claim=true`, the
claims of the namespace of a ref replace the items of the group for that
namespace ([Claims of a client
certificate](serve-endpoints.md "Claims of a client certificate")). The
namespace of the own collection id of the remote is its local namespace. The
probe then reads field 0, so the items of the local refs of the remote apply.
The claims with no `@ID:` and the claims with `@ID:` of that id also apply. When
one candidate hides a ref, the pull takes the ref from another candidate that
lists it. If no other candidate lists the ref, the pull fails.

A server that refuses the client answers the listing request with 401 or 403. As
a result, the pull reads `summary`, by item 4. `ostrya serve` refuses that
request with the same status. `ostrya serve` refuses the client in these cases:

- no credential, where a group needs one (401);
- a certificate that matches no item (403);
- a certificate whose claims do not parse, in a group with
  `tls-accept-claim=true` (403).

A 401 is an error. The pull skips the candidate with a warning. A 403, a 404, or
a 410 on the listing and on the summary gives a candidate with no ref, and no
warning.

A summary policy hides the rights of claims. Under `gpg-verify-summary` or
`sign-verify-summary`, the probe reads the summary of the item alone ([How the
server sends a summary](auth-summaries.md "How the server sends a summary")).
That summary holds no ref of a namespace whose group has `summary=false`. Claims
never apply to a summary ([Summaries of auth items](auth-summaries.md)). A group
with `tls-accept-claim=true` cannot set `summary=true`. So from such a
candidate, a client whose right comes from claims, or from a group with
`summary=false`, gets no ref of that namespace.

A pull of such a ref fails, because no candidate lists it. The policy refuses
ref data that no signature covers. So the probe does not read the listing in
place of the summary. Under the policy, a candidate with no summary fails the
signature check.

## Skips and failures

The pull skips a candidate, with a warning, in these cases:

- a request fails;
- a listing request gets a status from 500 to 599;
- the listing or the summary does not parse;
- the summary fails its signature check;
- a listed ref has no `ostree.commit.timestamp` of type `t`;
- a bucket repository has no `summary`.

The pull also skips a local candidate in these cases:

- its path holds no repository;
- the probe cannot read a directory or a ref file that the names reach.

Without a summary policy, the pull also skips a local candidate when the source
does not hold the commit of a ref. The warning of each skip of a local candidate
names the path of the candidate. Under a summary policy, the probe reads no
commit of a listed ref. A listed commit that the source does not hold then fails
the pull from the candidate, as for a remote.

The pull also skips a candidate and its listed refs, with a warning, in these
cases:

- the request for the commit of a commit operand fails with a cause other than
  an absent object;
- the commit object does not hash to its name, or its timestamp does not parse.

The pull fails in these cases:

- each candidate is skipped;
- no candidate lists a requested `REF`;
- no candidate serves the commit of a commit operand;
- with no `REF`, no candidate lists a ref of `ID`.

These failures come before the first object request of a pull.

The pull skips a listed ref whose name fails the ref-name rule, for example
`origin:main`. It gives a warning that names the candidate and the ref. The
other refs of the candidate stay in the selection. The skip applies to each
source of the refs: a ref listing, a summary, and the ref files of a local
candidate. The probe reads no timestamp and no commit of a skipped ref. Each
requested `REF` passes the ref-name rule before the first request. So the pull
skips a ref only in a pull with no `REF`. The warning of the `ostrya` command is
`warning: remote REMOTE skipped the ref NAME: the name fails the ref-name rule`.

## Selection and the pull

For each ref, the pull selects the candidate with the newest listed timestamp. A
tie goes to the first candidate in the config. After the selection, the pull
ends the session of each candidate with no selected ref and no commit of a
commit operand.

The pull then takes the objects of the refs of each selected candidate, in the
order of the config. It takes them as a pull from that remote does at the listed
commit. In the same pull, it takes the commits of the commit operands of that
candidate. It requests each such commit object again, unless this repository
holds the commit. It uses one transaction for each such candidate.

If the probe read the refs from the summary, the pull uses those bytes.
Otherwise it reads the `summary.sig` and the `summary` of the candidate, unless
each operand is a commit operand. It reads the `config` of the candidate, and no
ref file. It reads the `config` of a bucket repository through the bucket
client. The keys of that candidate verify its commits. If a selected candidate
fails, the pull stops, and the refs of the earlier candidates stay written.

The pull of a candidate also takes the path of each revision chain operand whose
head is a ref or a commit of that candidate. It requests each commit of the path
from that candidate, and completes the final commit from it, as a pull of a
revision chain from that remote does. A commit or an object that a localcache
repository holds comes from that repository, with no request. If that candidate
does not serve a commit of the path, the pull fails. It asks no other candidate
for that commit.

The pull from a selected local candidate is a local pull of the commits that the
probe read, as `Repo::pull_local` below states. It uses the keys of the
candidate and the checks below. It also makes the timestamp check of the pull.
It reads no ref file of the source again. It reads each tip commit from the
source, and checks its timestamp against the listed timestamp of the probe, as
for a remote.

Under a summary policy, the listed timestamps come from the verified summary,
and the pull takes that summary from the probe. It reads the `summary` and the
`summary.sig` of the source one time. Without a summary policy, the probe reads
each tip commit for its timestamp, and keeps no bytes for the pull. If each
operand is a commit operand, the pull reads no `summary` and no `summary.sig` of
the source.

Under `require_static_deltas`, the pull reads the static deltas of the commits
as a local pull of commit operands alone reads them (`Repo::pull_local` below).
With `--subpath`, these rules apply to the pull:

- It imports the objects that a fetch of the subpaths takes.
- It reads a static delta only under `require_static_deltas`.
- It follows no attachment.
- It keeps the `.commitpartial` marker of each commit that it marks, as a pull
  from a remote does ([Commit-state
  markers](../object-store-layout.md "Commit-state markers")).

With `--untrusted`, the pull hashes each commit that it reads for the checks and
for the walk of the chain. It also hashes each dirtree that the walk of the tree
reads. It compares each result with the name of the object before it uses the
bytes. It also hashes each object that it imports. The keys of the candidate can
check the signatures of the commits or of the summary (`gpg-verify`,
`sign-verify`, `gpg-verify-summary`, `sign-verify-summary`, or a trust group).
In this case, the pull makes the same hashes as under `--untrusted`.

A signature covers the commit, or the summary covers the checksum of the commit.
The commit names its root dirtree, and each dirtree names the objects below it.
So each object that the pull imports is an object of the tree of the verified
commit. Otherwise, without `--untrusted`, the pull links, clones, or copies an
object with no hash. An object that the pull writes again in another form always
gets a hash.

A pull from a local candidate counts no fetch, unless it reads static deltas.
When the pull fetched nothing and imported objects, `ostrya pull --collection`
prints the statistics line of `pull-local`. The command reads the counts of all
its pulls. So a remote candidate that fetched nothing and imported objects from
a localcache repository also gives this line. `CollectionPullStats::local` holds
the counts of the pulls from local candidates.

When the pull fetched objects, and the local candidates imported objects and
fetched nothing, `ostrya pull --collection` prints two lines. The first line is
the statistics line of a fetch. The second line is the statistics line of
`pull-local` with the counts of the local candidates. The content written of the
first line is the total minus the part of the local candidates. So the two
figures add up to the total. Each other pull prints one statistics line of a
fetch with the totals.

## Binding checks

The pull refuses a commit:

- whose `ostree.collection-binding` is not `ID`, or whose
  `ostree.collection-binding` value is not a string;
- that has no `ostree.collection-binding` key, unless the library caller sets
  `CollectionPullOptions::allow_unbound`;
- whose `ostree.ref-binding` is present and does not hold `REF`;
- whose timestamp is not the listed timestamp of `REF`.

The commit of each commit operand has the collection-binding checks, also in a
pull that writes no ref. The commit of `NAME@CHECKSUM` has the ref-binding check
against `NAME`, and the commit of `CHECKSUM` has none. No candidate lists a
timestamp for a commit operand, so its commit has no check of a listed
timestamp. In a pull that writes no ref, `NAME` beside `NAME@CHECKSUM` gives two
commits for `NAME`. The check of the listed timestamp then applies to the listed
commit alone.

The `ostrya` command does not set `allow_unbound`. `allow_unbound` does not
change the ref-binding check, the check of the listed timestamp, or the
timestamp check. The pull refuses `PullFlags::DISABLE_VERIFY_BINDINGS` with
either value of `allow_unbound`. Apart from the ref binding, the pull does not
check a commit against the name of its ref. So a remote can serve, for `REF`,
any commit with no binding of either kind. The protection is the trust of the
remote and a check of the content by the caller after the pull.

## Ref placement

The pull writes `refs/mirrors/ID/REF`. It writes no ref under `refs/remotes/`,
and no ref for a `CHECKSUM` operand.

In a repository with `[core] collection-id=ID`, the pull writes
`refs/heads/REF`, and it does not touch `refs/mirrors/ID/`. Delta discovery and
the timestamp check read the current commit of `refs/heads/REF`. A write of a
collection ref through `Transaction::set_ref`, `Transaction::set_ref_expecting`,
`Repo::set_ref_immediate`, `UpdateGuard::set_ref`, or `ostrya refs -c --create`
follows the same rule. `ostree refs --collections --create=ID:REF` writes
`refs/heads/REF` for the own collection id too (observed).

A ref under `refs/mirrors/ID/` of the own collection id comes from outside
Ostrya, for example from a hand edit or from the tool. Each reader of Ostrya
ignores such a ref. The readers are the resolve, the collection ref listing, the
summary, the ref listing, and the archive view. The archive view serves no file
under that directory. `ostrya fsck` writes one line on standard output for each
such ref, `Ref under the own collection id, not read: refs/mirrors/ID/NAME`.
This line is not an error. Phase 2 of the fsck checks the commit of such a ref.

`ostrya prune` holds such a ref as a strong ref with no name. The ref roots the
walk. No `--only-branch` or `--retain-branch-depth` value selects it, and the
run never deletes it. `--only-branch=@ID:REF` of the own collection id selects
`refs/heads/REF` alone. Ostrya has no repair for such a ref. Remove it by hand.

## Collection refs from a local repository

The library call `Repo::pull_local` and the command `ostrya pull-local` pull
collection refs from a local repository with operands `@ID:REF`. One call can
take plain operands and `@ID:REF` operands of more than one collection. Each
operand that is not a commit operand is a ref name `NAME` or `@ID:REF`. The pull
refuses each other operand, `REMOTE:NAME` and a `^` suffix included, with
`Error::InvalidRefspec`. It does this before it reads the source, also under
`no_ref_writes`.

The pull first reads the commit of `@ID:REF` from the summary of the source. It
reads field 0 when the `ostree.summary.collection-id` of the summary is `ID`.
Otherwise it reads the entry of `ID` in `ostree.summary.collection-map`. Without
a summary policy, the pull reads the ref file of a ref that the summary does not
list. It also reads the ref file of each ref of a source with no summary. It
uses the rule of `Repo::resolve_ref_tip`: `refs/mirrors/ID/REF`, or
`refs/heads/REF` when `ID` is the collection id of the source. The collection id
of the source is its `[core] collection-id`, else the
`ostree.summary.collection-id` of the summary.

Under a summary policy, the pull reads no ref file. The probe of a local
candidate reads the ref files with the rule of `Repo::resolve_ref_tip`. A ref
that the pull does not find fails the pull with `Error::RefNotFound`, which
holds `@ID:REF`.

The pull also takes commit operands, which name the commit that it takes:
`CHECKSUM`, `NAME@CHECKSUM`, `REMOTE:NAME@CHECKSUM`, and `@ID:NAME@CHECKSUM`.
The pull splits an operand at its last `@` after position 0. `CHECKSUM` is 64
lowercase hex characters. The part before the `@` must be a ref `NAME`,
`REMOTE:NAME`, or `@ID:NAME`. Each other form gives `Error::InvalidRefspec` with
the operand as given. The pull gives this error before it reads the source, also
under `no_ref_writes`.

The pull reads no ref of the source for a commit operand. A commit that the
source does not hold fails the pull with `Error::ObjectNotFound`. A pull that
reads static deltas checks that the source holds the commit of each target
before it looks for a delta. So the same error applies under
`require_static_deltas` and with a `static_deltas` list. An abbreviated checksum
is a ref name.

`CHECKSUM` writes no ref. It gets no ref-binding check and no collection-binding
check, with or without a remote name. `REF@CHECKSUM` writes the ref of `REF` at
the commit, with the ref-binding check of `REF`. Unless the caller sets
`no_ref_writes`, the `ostree.collection-binding` of the commit of
`NAME@CHECKSUM` and of `REMOTE:NAME@CHECKSUM` must be the `[core] collection-id`
of the destination. A destination with no collection id refuses a commit that
has this key. The commit of `@ID:NAME@CHECKSUM` gets the check of `@ID:REF`
below. `PullFlags::DISABLE_VERIFY_BINDINGS` does not skip a collection-binding
check.

If each operand is a commit operand, the pull reads no `summary` and no
`summary.sig` of the source. Under `require_static_deltas`, such a pull reads
the delta index of each target when the `config` of the source states `[core]
indexed-deltas=true`. Otherwise it reads one superblock by name. `CHECKSUM`
takes no delta. Under `require_static_deltas`, the pull refuses `CHECKSUM`
before it reads the source, unless the destination holds the commit complete.

Each written ref names the commit that the pull read from the source. Unless the
caller sets `no_ref_writes`, the pull writes `@ID:REF` to `refs/mirrors/ID/REF`,
or to `refs/heads/REF` when `ID` is the `[core] collection-id` of the
destination. The remote name of the call does not change this place. The remote
name selects the `[remote "NAME"]` section whose verification keys apply. It
also selects the place of each plain operand. Delta discovery reads the `from`
commit of a delta at the place of the operand in the destination, with and
without `no_ref_writes`. Under `no_ref_writes`, an operand that gives no valid
ref, for example `REMOTE:NAME@CHECKSUM` with a remote name, takes no `from`
commit from a ref.

Unless the caller sets `no_ref_writes`, the pull refuses two different operands
that write one ref, with `Error::Pull`. It does this before it reads the source.
An example is `main` and `@ID:main` with no remote name, into a destination
whose `[core] collection-id` is `ID`: both write `refs/heads/main`. Other
examples are `main` and `main@<C>`, and `main@<C1>` and `main@<C2>`. The text of
the error is `the refs A and B write one ref PATH`, with the operands as given.
An operand given two times counts one time. `CHECKSUM` writes no ref, so it
stops no operand. At the same step, the pull refuses an operand that gives no
valid ref to write, with `Error::InvalidRefspec`. An example is
`REMOTE:NAME@CHECKSUM` with a remote name.

Unless the caller sets `no_ref_writes`, the pull checks the
`ostree.collection-binding` of the tip commit of an `@ID:REF` operand. The pull
refuses the commit when this value is absent, is not a string, or is not `ID`.
This is also true when `ID` is the `[core] collection-id` of the destination.
The pull checks the `ostree.ref-binding` as each pull does, against the part of
the operand after `@ID:`. `PullFlags::DISABLE_VERIFY_BINDINGS` skips that check
alone. With `no_ref_writes`, the pull reads no `ostree.collection-binding`.
`Repo::pull_local` makes no timestamp check. The pull makes each check before it
writes an object, a `.commitpartial` marker, or a ref.

## Collection refs of one remote

The library call `Repo::remote_list_collection_refs` lists the refs of `ID` on
one remote, and pulls nothing. `Repo::remote_list_collection_refs_with` takes
the endpoint overrides of the caller, and refuses a `url` override. The call
checks `ID` and the names as the pull does. Then it resolves the remote as the
pull resolves a candidate, before its first request. The trust of the remote is
its summary policy alone: `gpg-verify-summary`, `sign-verify-summary`, and the
key sources that they read. The call does not read `gpg-verify`, `sign-verify`,
`trust`, or a trust group.

The call makes the probe of the candidate above, in one session. It ends the
session before it returns. It reads the refs in this way:

- Under a summary policy, it reads the refs from the verified summary.
- Otherwise it reads the ref listing, in the requests of items 2 and 3. From a
  remote that serves no listing, it reads the summary (item 4).
- From a bucket repository, it reads the refs from the summary alone.
- From a local candidate, it reads the ref files, or the verified summary under
  a summary policy.

The result holds the name and the commit of each listed ref, sorted byte-wise by
name. A name that the remote does not hold, or that the client cannot read, is
not in the result. The call writes nothing to the repository, and checks no
commit signature. The call skips a listed ref whose name fails the ref-name
rule, as the probe does. It gives the event callback of the caller one event for
each skipped ref. For an ssh remote, the call can fail after it gave the events,
when the end of the session fails. `Repo::remote_list_collection_refs` gives no
callback.

Each failure that skips a candidate of the pull is the error of the call. So a
status from 500 to 599 fails the call, and a refusal of the client with the
status 401 gives that status. A refusal with the status 403 gives an empty
result. Under a summary policy, a remote with no summary fails the signature
check. When no summary policy applies, a bucket repository with no summary fails
the call. The summary is the one source of the refs of a bucket repository. The
call returns the errors of a local candidate unchanged. A remote with no listing
and no summary gives an empty result.

## Collection refs from a named remote

`ostrya pull REMOTE` and the library calls `Repo::pull` and
`Repo::pull_with_session` take each ref operand as `NAME` or `@ID:NAME`. One
pull takes both forms, and the refs of more than one collection. Before its
first request, the pull refuses these operands with `Error::InvalidRefspec`:

- `REMOTE:NAME`;
- an operand with a `^` suffix;
- an `@ID:NAME` whose `ID` fails the collection-id rule;
- an `@ID:NAME` whose `NAME` fails the ref-name rule.

The `branches` key of a remote holds plain names alone. The pull of a plain
`NAME` reads the summary. Else, without a summary policy, it reads
`refs/heads/NAME` of the remote. Under a summary policy (`gpg-verify-summary` or
`sign-verify-summary`), the pull reads no ref file. A ref that the summary does
not list then fails the pull. This is also true for `@ID:NAME`.

The pull resolves `@ID:NAME` in this order:

1. If the remote serves a summary, the pull reads field 0 when the
   `ostree.summary.collection-id` of the summary is `ID`. Otherwise it reads the
   entry of `ID` in `ostree.summary.collection-map`.
2. If the summary does not list the ref, or the remote serves no summary, the
   pull reads one ref file, if no summary policy applies. The file is
   `refs/heads/NAME` when the collection id of the remote is `ID`, and else
   `refs/mirrors/ID/NAME`. The collection id of the remote is the `[core]
   collection-id` of the `config` of the remote. When the remote serves no
   config, or the config has no `collection-id`, the collection id of the remote
   is the `ostree.summary.collection-id` of the summary. The HTTP source
   percent-encodes `NAME` in the request path, as for `refs/heads/NAME`.

The pull sends no ref listing request. A ref that neither source names fails the
pull with `Error::RefNotFound`, which holds `@ID:NAME`. `ostrya serve` and
`ostrya send` serve `refs/mirrors/ID/NAME` to a client that reads the ref ([Read
access](serve-endpoints.md "Read access")). The pull reads the summary and the
ref files of a bucket repository through the clients of the bucket, as for a
plain ref.

Unless the caller sets `no_ref_writes`, the pull writes `@ID:NAME` to
`refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when `ID` is the `[core]
collection-id` of the client. The remote name does not change this place. A
plain `NAME` goes to `refs/remotes/REMOTE/NAME`. Delta discovery and the
timestamp check read the current commit at the place of the ref.

Unless the caller sets `no_ref_writes`, the pull checks the
`ostree.collection-binding` of the tip commit of `@ID:NAME`. The pull refuses
the commit when this value is absent, is not a string, or is not `ID`. This is
also true when `ID` is the `[core] collection-id` of the client.
`PullFlags::DISABLE_VERIFY_BINDINGS` (`--disable-verify-bindings`) does not skip
this check. The ref-binding check reads `NAME`, and the flag skips it. The pull
makes these checks before the transaction writes a ref.

A mirror pull (`PullFlags::MIRROR`, `pull --mirror`) writes the refs in the
collections of the remote:

- A plain `NAME` is the ref `@ID:NAME` when the summary of the remote states the
  `ostree.summary.collection-id` `ID`. The pull reads it as a plain `NAME`: from
  field 0 of the summary, and else from `refs/heads/NAME` of the remote. It
  writes it and checks the bindings of its tip as an `@ID:NAME` ref. The `[core]
  collection-id` of the `config` of the remote and the `collection-id` key of
  the remote section do not change the collection.
- A plain `NAME` of a remote with no summary, or with a summary that states no
  collection id, is the local ref `refs/heads/NAME`.
- An `@ID:NAME` ref keeps its collection.
- With no ref, the pull takes each ref of field 0 of the summary by the rule
  above. It takes each ref `NAME` of the entry of `ID` of
  `ostree.summary.collection-map` as the ref `@ID:NAME`. A summary that lists
  one of these refs two times gives the first entry.

A name that occurs two times counts one time. The pull refuses two different
names that write one ref file, with `Error::Pull`. This also applies to two refs
of the summary in a mirror pull with no ref. A pull of named refs with
`no_ref_writes` does not make this check. The pull makes this check after it
reads the summary and the `config` of the remote. It makes the check before it
reads a ref file or an object.
