# The pull of collection refs {#format-port-collection-pull}

`ostrya pull --collection ID [REF]...` pulls refs of the collection `ID` from
the remotes that serve it. The candidates are the `[remote "NAME"]` groups with
`collection-id=ID`, and the groups whose `mirrored-collection-ids` holds `ID`,
in the order of the config. The command reads both keys of each remote. A
`collection-id` value with a malformed escape sequence in any remote fails the
command, and a value that breaks the collection-id rule does not. A
`mirrored-collection-ids` value that breaks a rule of that key in any remote
fails the command. The `ostree` command does this work with `find-remotes
--pull`.

Each `REF` is `NAME` or `@ID:NAME`, and both forms name the ref `NAME` of `ID`.
A name that occurs again in either form adds nothing. Before its first request,
the pull refuses an operand `@C:NAME` of another collection `C` with
`Error::InvalidInput`, and an operand that starts with `@` and is not an
`@ID:NAME` ref with `Error::InvalidRefspec`. The library call
`Repo::pull_collection` reads `PullOptions::refs` with the same rules.

An operand of `Repo::pull_collection` can also be a commit operand, which names
its commit by the checksum: `CHECKSUM`, `NAME@CHECKSUM`, or `@ID:NAME@CHECKSUM`.
The checksum is 64 lowercase hex characters, and in the second and the third
form it starts after the last `@` that is not the first character. `CHECKSUM`
fetches the commit and writes no ref. The other two forms fetch the commit and
write the ref `NAME` of `ID` to it, and `NAME` need not be a ref that a
candidate lists. A plain operand of 64 lowercase hex characters is a `CHECKSUM`
operand, and names no ref. Before its first request, the pull refuses these
operands:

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
`CHECKSUM@CHECKSUM` writes the ref of that name, and a `CHECKSUM` operand of the
same checksum beside it fetches no other object and changes no ref. The operand
`@ID:CHECKSUM` names the listed ref of that name. The pull writes that ref at
the commit that the selected candidate lists, also beside a `CHECKSUM` operand
of that commit. In both cases, the last two refusals of the list above still
apply to the `CHECKSUM` operand.

Before its first request, the pull refuses a `REF` whose entry `ID/REF` is
longer than 4,096 bytes or has more than 256 parts, or whose request target
alone over HTTP (item 2 below) is longer than 16 KiB. It resolves the address
and the trust of each candidate. It also builds the HTTP client of each HTTP
candidate and of each candidate at an `s3://` address, and checks the ssh
command and the send command of each ssh candidate. An error in the config of
any candidate stops the pull. For a local candidate (below), these errors are a
`file:` address with a host part (`localhost` too), with no path, with no `//`,
or with `%`, `?`, or `#`. With a local candidate, the pull also refuses an
option of another transport: a TLS path, a header, a retry count above 0, a
low-speed limit, an S3 setting, and an ssh command.

The pull asks each candidate in turn for the commit of each ref. It opens one
session to each candidate: an ssh client over ssh, or the HTTP client over HTTP
and to an `s3://` address. The pull from a selected candidate uses the same
session.

1. If the remote config asks for a signature on the summary
   (`gpg-verify-summary`, `sign-verify-summary`), the pull reads `summary.sig`
   and `summary`, verifies the summary, and reads the refs from it. No signature
   covers a ref listing, so the pull reads no listing from such a candidate.
2. Otherwise, the pull reads a ref listing ("The ref listing"). The entries of
   the local refs are the names `REF`. The entries of the collection refs are
   the names `ID/REF`. A request holds at most 128 names, so it holds at most
   256 entries ("Ref selectors"). Over HTTP, the request target of a request is
   also at most 16 KiB, from `_ostrya/refs/v1` to the end of the query. A longer
   list of names takes more requests.
3. A pull with no `REF` first sends the one entry `!**` of the local refs, which
   selects no ref, and the one entry `ID/**` of the collection refs. If the
   listing states `ID` in `ostree.summary.collection-id`, a second request sends
   no entry of the local refs, which selects each local ref, and no selector of
   the collection refs.
4. If the server answers a listing request with a status from 400 to 499, for
   example 404 from a static server, the pull reads `summary`. A 403, a 404, and
   a 410 for `summary` mark it absent. A remote with no listing and no summary
   lists no ref. Over a stream session, the server always serves the listing.

For each commit operand, the pull requests the commit object
`objects/XX/REST.commit` from each candidate in turn, after the refs of that
candidate, until one candidate serves it. That candidate is the candidate of the
operand. A candidate that does not serve the object, with the status 403, 404,
or 410, gets no warning, and the pull asks the next candidate. The pull hashes
the object against its name, reads the timestamp of the commit, and drops the
bytes. It asks no later candidate for a commit that an earlier candidate serves.
A local candidate serves a commit that its repository holds, and the pull hashes
no commit in this step.

If each operand is a commit operand, the pull reads no ref listing, no
`summary`, and no `summary.sig` of a candidate, and a summary policy does not
apply. The pull opens no session to the candidates after the candidate that
serves the last commit. If one operand is not a commit operand, items 1 to 4
apply to each candidate.

A candidate at an `s3://` address is a bucket repository ("The S3 bucket
repository"), which serves no ref listing. The pull sends it no listing request,
and reads the refs from its summary alone. It reads `summary` through the bucket
client, as a pull from that remote does. Under a summary policy it also reads
`summary.sig`: it asks for `summary.sig` first, and if the fetcher admits two
requests at once, the two requests are in flight together. A bucket repository
with no `summary` is skipped. The pull takes the commit that the summary lists
for a ref, also when the ref file of the bucket names another commit.

A candidate whose `pull-url`, or else `url`, has the scheme `file`, in ASCII
letters of either case, is a local candidate. Its address is `file://` followed
by an absolute path. The pull takes the path as written, and decodes no `%`
escape. A `pull-url` with another address wins over a `file://` value of `url`.
The pull ignores the TLS keys, the key `proxy`, and the ssh keys of a local
candidate. The fetch of the summary of a remote at a `file://` address, for
`remote refs` and `remote summary`, reads `summary` and `summary.sig` of the
local repository at the path under the size cap of a summary. `Repo::pull` of a
remote at a `file://` address reads the repository at the path through the same
strict open. It reads `summary` first, and then, with no summary verification,
`refs/heads/NAME`, or `refs/mirrors/ID/NAME` for a ref of another collection, of
a ref that the summary does not list. Under the summary verification, the pull
reads no ref file, and a ref that the summary does not list fails the pull. The
collection id of the source is its `[core] collection-id`, else the
`ostree.summary.collection-id` of the summary. The pull then imports the objects
as a local pull does.

The probe opens the repository at the path in the strict open mode
(`Repo::open_at_strict`), and the repository stays open until the pull from it
ends. The fetch of the summary opens it in the same mode. The open reads
`config` and opens `objects`, and reads no remotes directory of the source. A
path with no repository skips the candidate. Under a summary policy, the probe
reads `summary` and `summary.sig` of the repository under the size cap of a
summary, verifies the summary, and reads the refs from it, as item 1 states.
Otherwise the probe reads the ref files of `ID` by the rule of
`Repo::list_collection_refs_in`: in a source whose `[core] collection-id` is
`ID`, the refs of `ID` are the refs of `refs/heads/`, and the probe does not
read `refs/mirrors/ID/`. The probe reads only the directories that the requested
names can reach. The timestamp of each ref is the timestamp of its commit in the
source.

A local candidate reads the source through the file system. The client groups of
the source do not apply, because they govern `ostrya serve` and `ostrya send`
alone. The file permissions are the access. A directory outside the selection
that the probe cannot read fails nothing. A directory or a ref file inside the
selection that the probe cannot read skips the candidate.

In the listing or the summary, the refs of `ID` are in field 0 when
`ostree.summary.collection-id` is `ID`. Otherwise they are in
`ostree.summary.collection-map` under `ID`, and the pull ignores field 0. The
timestamp of each ref is its `ostree.commit.timestamp`, a big-endian `t`.

A candidate that `ostrya serve` serves identifies the client of each request
("Authentication of the receive endpoint") in one of these ways:

- by the client certificate of `tls-client-cert-path` and `tls-client-key-path`
  of the remote, which gives a `tls:*`, `tls:NAME`, or `tls-sha256:HEX` item;
- by the client address, which gives a `net:` item;
- by the bearer token or the Basic credential of an `Authorization` header in
  the `http_headers` of the endpoint overrides of the caller, which gives a
  `token-sha256:HEX` or a `basic-sha256:HEX` item;
- with no credential, which gives the `anonymous` item.

Over ssh, `ostrya send` identifies the client by its `ssh:NAME` item. Claims
never apply to `net:`, `anonymous`, or `ssh:NAME`.

The listing holds the refs that the client reads ("Read access"). With
`tls-accept-claim=true`, the claims of the namespace of a ref replace the items
of the group for that namespace ("Claims of a client certificate"). The
namespace of the own collection id of the remote is its local namespace. The
probe then reads field 0, so the items of the local refs of the remote apply,
with the claims with no `@ID:` and the claims with `@ID:` of that id. When one
candidate hides a ref, the pull takes the ref from another candidate that lists
it. Else the pull fails, because no candidate lists the ref.

A server that refuses the client answers the listing request with 401 or 403. So
the pull reads `summary`, by item 4, and `ostrya serve` refuses that request
with the same status. These are the cases:

- no credential, where a group needs one (401);
- a certificate that matches no item (403);
- a certificate whose claims do not parse, in a group with
  `tls-accept-claim=true` (403).

A 401 is an error, and the pull skips the candidate with a warning. A 403, a
404, or a 410 on the listing and on the summary gives a candidate with no ref,
and no warning.

A summary policy hides the rights of claims. Under `gpg-verify-summary` or
`sign-verify-summary`, the probe reads the summary of the item alone ("The serve
of a summary"). That summary holds no ref of a namespace whose group has
`summary=false`, and claims never apply to a summary ("Summaries of auth
items"). A group with `tls-accept-claim=true` cannot set `summary=true`. So from
such a candidate, a client whose right comes from claims, or from a group with
`summary=false`, gets no ref of that namespace. A pull of such a ref fails,
because no candidate lists it. The policy refuses ref data that no signature
covers, so the probe does not read the listing in place of the summary. Under
the policy, a candidate with no summary fails the signature check.

A candidate is skipped, with a warning, when a request fails, when a listing
request gets a status from 500 to 599, when the listing or the summary does not
parse, when the summary fails its signature check, when a listed ref has no
`ostree.commit.timestamp` of type `t`, or when a bucket repository has no
`summary`. A local candidate is also skipped when its path holds no repository,
or when the probe cannot read a directory or a ref file that the names reach.
Without a summary policy, it is also skipped when the source does not hold the
commit of a ref. The warning names the path. Under a summary policy, the probe
reads no commit of a listed ref. A listed commit that the source does not hold
then fails the pull from the candidate, as for a remote. A candidate is also
skipped, with its listed refs, when the request for the commit of a commit
operand fails with another cause than an absent object, or when the commit
object does not hash to its name. The pull fails when each candidate is skipped,
when no candidate lists a requested `REF`, when no candidate serves the commit
of a commit operand, and, with no `REF`, when no candidate lists a ref of `ID`.
These failures come before the first object request of a pull.

A listed ref whose name fails the ref-name rule, for example `origin:main`, is
skipped, with a warning that names the candidate and the ref. The other refs of
the candidate stay in the selection. The skip applies to each source of the
refs: a ref listing, a summary, and the ref files of a local candidate. The
probe reads no timestamp and no commit of a skipped ref. Each requested `REF`
passes the ref-name rule before the first request, so a ref is skipped only in a
pull with no `REF`. The warning of the `ostrya` command is `warning: remote
REMOTE skipped the ref NAME: the name fails the ref-name rule`.

For each ref, the pull selects the candidate with the newest listed timestamp. A
tie goes to the first candidate in the config. After the selection, the pull
ends the session of each candidate with no selected ref and no commit of a
commit operand. The pull then takes the objects of the refs of each selected
candidate, in the order of the config, as a pull from that remote does at the
listed commit (`conformance/cli-behavior.md`, "HTTP pull surface"). It takes the
commits of the commit operands of a candidate in the same pull, and requests
each such commit object again unless this repository holds the commit. It uses
one transaction for each such candidate. If the probe read the refs from the
summary, the pull uses those bytes. Otherwise it reads the `summary.sig` and the
`summary` of the candidate, unless each operand is a commit operand. It reads
the `config` of the candidate, and no ref file. It reads the `config` of a
bucket repository through the bucket client. The keys of that candidate verify
its commits. A failure of a selected candidate stops the pull, and the refs of
the earlier candidates stay written.

The pull from a selected local candidate is a local pull of the commits that the
probe read, as `Repo::pull_local` below states, with the keys of the candidate
and the checks below. It also makes the timestamp check of the pull. It reads no
ref file of the source again. It reads each tip commit from the source, and
checks its timestamp against the listed timestamp of the probe, as for a remote.
Under a summary policy, the listed timestamps come from the verified summary,
and the pull takes that summary from the probe. It reads the `summary` and the
`summary.sig` of the source one time. Without a summary policy, the probe reads
each tip commit for its timestamp, and keeps no bytes for the pull. If each
operand is a commit operand, the pull reads no `summary` and no `summary.sig` of
the source. Under `require_static_deltas`, it reads the static deltas of the
commits as a local pull of commit operands alone reads them (`Repo::pull_local`
below). With `--subpath`, the pull imports the objects that a fetch of the
subpaths takes, and reads a static delta only under `require_static_deltas`. It
follows no attachment, and keeps the `.commitpartial` marker of each commit that
it marks, as a pull from a remote does ("Commit-state markers"). With
`--untrusted`, the pull hashes each commit that it reads for the checks and for
the walk of the chain, and each dirtree that the walk of the tree reads. It
compares each result with the name of the object before it uses the bytes. It
also hashes each object that it imports. If the keys of the candidate check the
signatures of the commits or of the summary (`gpg-verify`, `sign-verify`,
`gpg-verify-summary`, `sign-verify-summary`, or a trust group), the pull makes
the same hashes, as under `--untrusted`. A signature covers the commit, or the
summary the checksum of the commit. The commit names its root dirtree, and each
dirtree names the objects below it. So each object that the pull imports is an
object of the tree of the verified commit. Otherwise, without `--untrusted`, the
pull links, clones, or copies an object with no hash, and an object that it
writes again in another form always gets a hash. A pull from a local candidate
counts no fetch, unless it reads static deltas. When the pull fetched nothing
and imported objects, `ostrya pull --collection` prints the statistics line of
`pull-local`. The command reads the counts of all its pulls, so a remote
candidate that fetched nothing and imported objects from a localcache repository
also gives this line. `CollectionPullStats::local` holds the counts of the pulls
from local candidates. When the pull fetched objects, and the local candidates
imported objects and fetched nothing, `ostrya pull --collection` prints two
lines. The first line is the statistics line of a fetch. The second line is the
statistics line of `pull-local` with the counts of the local candidates. The
content written of the first line is the total minus the part of the local
candidates, so the two figures add up to the total. Each other pull prints one
statistics line of a fetch with the totals.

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
commits for `NAME`, and the check of the listed timestamp applies to the listed
commit alone.

The `ostrya` command does not set `allow_unbound`. The switch does not change
the ref binding check, the check of the listed timestamp, or the timestamp
check. The pull refuses `PullFlags::DISABLE_VERIFY_BINDINGS` with either value
of the switch. Apart from the ref binding, the pull does not check a commit
against the name of its ref. So a remote can serve, for `REF`, any commit with
no binding of either kind. The trust of the remote and a check of the content by
the caller after the pull are the protection.

The pull writes `refs/mirrors/ID/REF`. It writes no ref under `refs/remotes/`,
and no ref for a `CHECKSUM` operand.

In a repository with `[core] collection-id=ID`, the pull writes
`refs/heads/REF`, and it does not touch `refs/mirrors/ID/`. Delta discovery and
the timestamp check read the current commit of `refs/heads/REF`. A write of a
collection ref through `Transaction::set_ref`, `Transaction::set_ref_expecting`,
`Repo::set_ref_immediate`, `UpdateGuard::set_ref`, or `ostrya refs -c --create`
follows the same rule. `ostree refs --collections --create=ID:REF` writes
`refs/heads/REF` for the own collection id too (observed).

A ref under `refs/mirrors/ID/` of the own collection id comes from outside the
port, for example from a hand edit or from the tool. Each reader of the port
ignores it: the resolve, the collection ref listing, the summary, the ref
listing, and the archive view, which serves no file under that directory.
`ostrya fsck` writes one line on standard output for each such ref, `Ref under
the own collection id, not read: refs/mirrors/ID/NAME`, and the line is not an
error. Phase 2 of the fsck checks the commit of such a ref. `ostrya prune` holds
such a ref as a strong ref with no name: the ref roots the walk, no
`--only-branch` or `--retain-branch-depth` value selects it, and the run never
deletes it. `--only-branch=@ID:REF` of the own collection id selects
`refs/heads/REF` alone. The port has no repair for such a ref. Remove it by
hand.

The library call `Repo::pull_local` and the command `ostrya pull-local` pull
collection refs from a local repository with operands `@ID:REF`. One call can
take plain operands and `@ID:REF` operands of more than one collection. Each
operand that is not a commit operand is a ref name `NAME` or `@ID:REF`. The pull
reads the commit of `@ID:REF` from the summary of the source first: from field 0
when the `ostree.summary.collection-id` of the summary is `ID`, and else from
the entry of `ID` in `ostree.summary.collection-map`. With no summary
verification, a ref that the summary does not list, and each ref of a source
with no summary, comes from the ref file, with the rule of
`Repo::resolve_ref_tip`: `refs/mirrors/ID/REF`, or `refs/heads/REF` when `ID` is
the collection id of the source. The collection id of the source is its `[core]
collection-id`, else the `ostree.summary.collection-id` of the summary. Under
the summary verification, the pull reads no ref file. The probe of a local
candidate reads the ref files with the rule of `Repo::resolve_ref_tip`. A ref
that the pull does not find fails the pull with `Error::RefNotFound`, which
holds `@ID:REF`. The pull refuses each other operand, `REMOTE:NAME` and a `^`
suffix included, with `Error::InvalidRefspec`, before it reads the source, also
under `no_ref_writes`.

The pull also takes commit operands, which name the commit that it takes:
`CHECKSUM`, `NAME@CHECKSUM`, `REMOTE:NAME@CHECKSUM`, and `@ID:NAME@CHECKSUM`.
The pull splits an operand at its last `@` after position 0. `CHECKSUM` is 64
lowercase hex characters, and the part before the `@` must be a ref `NAME`,
`REMOTE:NAME`, or `@ID:NAME`. Each other form gives `Error::InvalidRefspec` with
the operand as given, before the pull reads the source, also under
`no_ref_writes`. The pull reads no ref of the source for a commit operand, and a
commit that the source does not hold fails the pull with
`Error::ObjectNotFound`. A pull that reads static deltas checks that the source
holds the commit of each target before it looks for a delta, so the same error
applies under `require_static_deltas` and with a `static_deltas` list. An
abbreviated checksum is a ref name. `CHECKSUM` writes no ref, and gets no
ref-binding check and no collection-binding check, with or without a remote
name. `REF@CHECKSUM` writes the ref of `REF` at the commit, with the ref-binding
check of `REF`. Unless the caller sets `no_ref_writes`, the
`ostree.collection-binding` of the commit of `NAME@CHECKSUM` and of
`REMOTE:NAME@CHECKSUM` must be the `[core] collection-id` of the destination,
and a destination with no collection id refuses a commit with the key. The
commit of `@ID:NAME@CHECKSUM` gets the check of `@ID:REF` below.
`PullFlags::DISABLE_VERIFY_BINDINGS` does not skip a collection-binding check.
If each operand is a commit operand, the pull reads no `summary` and no
`summary.sig` of the source. Under `require_static_deltas`, it then reads the
delta index of each target if the `config` of the source states `[core]
indexed-deltas=true`, and else one superblock by name. `CHECKSUM` takes no
delta, and under `require_static_deltas` the pull refuses it before it reads the
source, unless the destination holds the commit complete.

Each written ref names the commit that the pull read from the source. Unless the
caller sets `no_ref_writes`, the pull writes `@ID:REF` to `refs/mirrors/ID/REF`,
or to `refs/heads/REF` when `ID` is the `[core] collection-id` of the
destination. The remote name of the call does not change this place: it selects
the `[remote "NAME"]` section whose verification keys apply, and the place of
each plain operand. Delta discovery reads the `from` commit of a delta at the
place of the operand in the destination, with and without `no_ref_writes`. Under
`no_ref_writes`, an operand that gives no valid ref, for example
`REMOTE:NAME@CHECKSUM` with a remote name, takes no `from` commit from a ref.

Unless the caller sets `no_ref_writes`, the pull refuses two different operands
that write one ref, with `Error::Pull`, before it reads the source. An example
is `main` and `@ID:main` with no remote name, into a destination whose `[core]
collection-id` is `ID`: both write `refs/heads/main`. Other examples are `main`
and `main@<C>`, and `main@<C1>` and `main@<C2>`. The text of the error is `the
refs A and B write one ref PATH`, with the operands as given. An operand given
two times counts one time. `CHECKSUM` writes no ref, so it stops no operand. The
pull refuses an operand that gives no valid ref to write, for example
`REMOTE:NAME@CHECKSUM` with a remote name, with `Error::InvalidRefspec`, at the
same step.

Unless the caller sets `no_ref_writes`, the pull refuses the tip commit of an
`@ID:REF` operand whose `ostree.collection-binding` is absent, is not a string,
or is not `ID`. This is also true when `ID` is the `[core] collection-id` of the
destination. The pull checks the `ostree.ref-binding` as each pull does, against
the part of the operand after `@ID:`, and `PullFlags::DISABLE_VERIFY_BINDINGS`
skips that check alone. With `no_ref_writes`, the pull reads no
`ostree.collection-binding`. `Repo::pull_local` makes no timestamp check. The
pull makes each check before it writes an object, a `.commitpartial` marker, or
a ref.

The library call `Repo::remote_list_collection_refs` lists the refs of `ID` on
one remote, and pulls nothing. `Repo::remote_list_collection_refs_with` takes
the endpoint overrides of the caller, and refuses a `url` override. The call
checks `ID` and the names as the pull does. Then it resolves the remote as the
pull resolves a candidate, before its first request. The trust of the remote is
its summary policy alone: `gpg-verify-summary`, `sign-verify-summary`, and the
key sources that they read. The call does not read `gpg-verify`, `sign-verify`,
`trust`, or a trust group. It makes the probe of the candidate above, in one
session, and ends the session before it returns:

- Under a summary policy, it reads the refs from the verified summary.
- Otherwise it reads the ref listing, in the requests of items 2 and 3, and the
  summary of a remote that serves no listing (item 4).
- From a bucket repository, it reads the refs from the summary alone.
- From a local candidate, it reads the ref files, or the verified summary under
  a summary policy.

The result holds the name and the commit of each listed ref, sorted byte-wise by
name. A name that the remote does not hold, or that the client cannot read, is
not in the result. The call writes nothing to the repository, and checks no
commit signature. The call skips a listed ref whose name fails the ref-name
rule, as the probe does, and gives the event callback of the caller one event
for each skipped ref. For an ssh remote, the call can fail after it gave the
events, when the end of the session fails. `Repo::remote_list_collection_refs`
gives no callback.

Each failure that skips a candidate of the pull is the error of the call. So a
status from 500 to 599 fails the call, and a refusal of the client with the
status 401 gives that status. A refusal with the status 403 gives an empty
result. Under a summary policy, a remote with no summary fails the signature
check. A bucket repository with no summary fails the call when no summary policy
applies, because the summary is the one source of its refs. The call returns the
errors of a local candidate unchanged. A remote with no listing and no summary
gives an empty result.

## Collection refs from a named remote

`ostrya pull REMOTE` and the library calls `Repo::pull` and
`Repo::pull_with_session` take each ref operand as `NAME` or `@ID:NAME`. One
pull takes both forms, and the refs of more than one collection. Before its
first request, the pull refuses `REMOTE:NAME`, a `^` suffix, and an `@ID:NAME`
whose `ID` fails the collection-id rule or whose `NAME` fails the ref-name rule,
with `Error::InvalidRefspec`. The `branches` key of a remote holds plain names
alone. The pull of a plain `NAME` reads the summary, and else, with no summary
verification, `refs/heads/NAME` of the remote. Under the summary verification
(`gpg-verify-summary` or `sign-verify-summary`), the pull reads no ref file, and
a ref that the summary does not list fails the pull. This is also true for
`@ID:NAME`.

The pull resolves `@ID:NAME` in this order:

1. If the remote serves a summary, the pull reads field 0 when the
   `ostree.summary.collection-id` of the summary is `ID`. Otherwise it reads the
   entry of `ID` in `ostree.summary.collection-map`.
2. If the summary does not list the ref, or the remote serves no summary, the
   pull reads one ref file, with no summary verification: `refs/heads/NAME` when
   the collection id of the remote is `ID`, and else `refs/mirrors/ID/NAME`. The
   collection id of the remote is the `[core] collection-id` of the `config` of
   the remote. When the remote serves no config, or the config has no
   `collection-id`, it is the `ostree.summary.collection-id` of the summary. The
   HTTP source percent-encodes `NAME` in the request path, as for
   `refs/heads/NAME`.

The pull sends no ref listing request. A ref that neither source names fails the
pull with `Error::RefNotFound`, which holds `@ID:NAME`. `ostrya serve` and
`ostrya send` serve `refs/mirrors/ID/NAME` to a client that reads the ref ("Read
access"). The pull reads the summary and the ref files of a bucket repository
through the clients of the bucket, as for a plain ref.

Unless the caller sets `no_ref_writes`, the pull writes `@ID:NAME` to
`refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when `ID` is the `[core]
collection-id` of the client. The remote name does not change this place. A
plain `NAME` goes to `refs/remotes/REMOTE/NAME`. Delta discovery and the
timestamp check read the current commit at the place of the ref.

Unless the caller sets `no_ref_writes`, the pull refuses the tip commit of
`@ID:NAME` whose `ostree.collection-binding` is absent, is not a string, or is
not `ID`. This is also true when `ID` is the `[core] collection-id` of the
client. `PullFlags::DISABLE_VERIFY_BINDINGS` (`--disable-verify-bindings`) does
not skip this check. The ref-binding check reads `NAME`, and the flag skips it.
The pull makes these checks before the transaction writes a ref.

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
  above, and each ref `NAME` of the entry of `ID` of
  `ostree.summary.collection-map` as the ref `@ID:NAME`. A summary that lists
  one of these refs two times gives the first entry.

A name that occurs two times counts one time. The pull refuses two other names
that write one ref file with `Error::Pull`, also two refs of the summary in a
mirror pull with no ref. A pull of named refs with `no_ref_writes` does not make
this check. It makes this check after it reads the summary and the `config` of
the remote, and before it reads a ref file or an object.
