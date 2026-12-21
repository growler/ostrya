# Pull, push, and serve {#library-transfer}

This page is for the developer who moves commits between repositories from Rust
code. Its programs pull from a remote and from a local repository, discover and
complete the path of a revision chain, push to a server, and receive a push.
Other programs serve a repository over HTTP with the crate `ostrya-server`, and
copy commits to removable media.

## Conditions {#library-transfer-conditions}

- The package depends on `ostrya` and on `smol`. See [Library guide](index.md).
  The push needs the feature `push` of `ostrya`, and the receive side needs the
  feature `receive`:

  ```sh
  cargo add ostrya --features push,receive
  ```

- The serve example also needs the crate `ostrya-server`.

- The working directory holds the repository `repo` of [Write a
  repository](write.md). The repository has a collection id. The commit at its
  ref `exampleos/stable` has the binding keys of [Commit a
  directory](write.md#library-write-commit).

- The working directory holds the repositories `client`, `copy`, and `host`,
  with no ref. [Create a repository](write.md#library-write-create) makes a
  repository.

- For the pull from a remote: a server serves the repository `repo` at
  `http://127.0.0.1:8000/`. The program of [Serve a repository over
  HTTP](#library-transfer-serve) is such a server.

- For the push: the ssh client logs in to `builder@repo.example.com` with a key
  and with no prompt. On that host, the ssh session runs `ostrya receive` on the
  repository `/srv/repo`. The page [Push](../transfer/push.md) makes such a
  server repository.

- For the receive: the repository `/srv/repo` has the client group `builder`, as
  [Make the repositories](../transfer/push.md#transfer-push-repositories) writes
  it.

- For the revision chains: the repository `selective` has the remote `origin`,
  and the remote holds the ref `exampleos/release` of [Pull the commits of a
  revision chain](../transfer/pull.md#transfer-pull-chain). The commit at
  `exampleos/release` has no collection binding.

- For the media: a volume is mounted at `/run/media/usb`. The repository `host`
  has the remote `origin`, whose key
  [`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-collection-id)
  is the collection id of `repo`. The commit at `exampleos/stable` has a
  signature that the keys of `origin` trust. [Copy commits to removable
  media](../transfer/offline.md#transfer-offline-media) makes such a remote and
  signs the commit with the `ostrya` command.

Each example is a complete program. It runs its future with `smol::block_on`.
The page [Push and pull](../transfer/index.md) describes the transports and what
a transfer moves.

## Pull from a remote {#library-transfer-pull}

A remote is a group `[remote "NAME"]` of the config file. `UpdateGuard` adds a
remote. `Repo::pull` pulls refs from the remote, and writes each ref under the
name of the remote: `origin:exampleos/stable` is the file
[`refs/remotes/origin/exampleos/stable`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-refs-remotes-remote-ref).

```rust no_run
use std::path::Path;

use ostrya::{PullOptions, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("client")).await?;

        let guard = repo.begin_update().await?;
        guard
            .add_remote(
                "origin",
                &[("url", "http://127.0.0.1:8000/"), ("gpg-verify", "false")],
            )
            .await?;
        guard.finish().await?;

        // The handle keeps the config of its open, so open the repository
        // again to read the new remote.
        let repo = Repo::open(Path::new("client")).await?;
        let opts = PullOptions {
            refs: vec!["exampleos/stable".to_owned()],
            ..PullOptions::default()
        };
        let stats = repo.pull("origin", opts).await?;
        println!("{} content objects fetched", stats.content_fetched);
        Ok(())
    })
}
```

The URL of a remote selects the transport: `http://` and `https://`, `ssh://`,
`file://`, or `s3://` with the feature `s3` of `ostrya`. With
[`gpg-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-gpg-verify)
set to `false` and no
[`sign-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify)
key, the pull checks no signature. The page [Sign and verify](signing.md) adds
the trusted keys.

## Discover a revision chain {#library-transfer-chain}

A revision chain operand is a ref, then one or more entries, each after a `#`.
Each entry is the name of an attachment of the commit before it. With
`PullFlags::COMMIT_ONLY`, `Repo::pull` fetches the commit objects of the path of
the revision chain alone, and writes the ref at the base commit. This is a
discovery. Without the flag, the pull also completes the final commit of the
path. See [Complete a revision chain](#library-transfer-chain-complete).

The pull checks the signatures and the bindings of the base commit alone. The
callback `PullOptions::on_step` gets each step after the base: the entry, the
commit, the bytes of the commit object, and the detached metadata. The callback
can check the signatures of a step with `ostrya::sign::verify_all`, and an
`Err` refuses the step. The pull then fails with `Error::RevChainStepRefused`,
and publishes no object and no ref. `Repo::pull_with_report` gives the path of
each revision chain operand in `PullReport::chains`.

```rust no_run
use std::path::Path;

use ostrya::sign::verify_all;
use ostrya::{Ed25519Verifier, PullFlags, PullOptions, PullStep, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("selective")).await?;
        let public = smol::fs::read_to_string("ed25519.pub").await?;
        let public = ostrya::base64::decode(public.trim())?;
        let no_revoked: [&[u8]; 0] = [];
        let verifier = Ed25519Verifier::new([public], no_revoked)?;

        let opts = PullOptions {
            refs: vec!["exampleos/release#docs/manual".to_owned()],
            flags: PullFlags::COMMIT_ONLY,
            on_step: Some(Box::new(move |step: &PullStep<'_>| {
                let outcome = verify_all(&[&verifier], step.commit_bytes, step.detached, &[])?;
                if !outcome.valid {
                    return Err(format!("{}: no valid signature", step.entry).into());
                }
                Ok(())
            })),
            ..PullOptions::default()
        };
        let report = repo.pull_with_report("origin", opts).await?;
        for (operand, path) in &report.chains {
            println!("{operand}: {} -> {}", path.base_commit, path.commit);
        }
        Ok(())
    })
}
```

The pull marks each commit of the path partial, unless the repository holds it
complete. After the pull, `Repo::resolve_rev_chain` reads the path again from
the written ref, for example `origin:exampleos/release#docs/manual`. A pull of
the ref with no entry completes the commits. See [Pull the commits of a
revision chain](../transfer/pull.md#transfer-pull-chain).

## Complete a revision chain {#library-transfer-chain-complete}

A pull of a revision chain operand without `PullFlags::COMMIT_ONLY` is a
completion. The pull fetches the commit objects of the path, and then the tree
of the final commit and its attachments, level by level. The final commit and
its attachments come as loose objects or as the static delta of an attachment.
The pull checks no signature of the final commit and of its attachments, so the
callback `PullOptions::on_step` checks the final step too. A commit of the path
that another operand of the pull also names gets the rules of that operand. For
example, the target of an operand with no entry gets the signature checks of a
tip, and its tree can come as the static delta of a target.

The base commit and each commit between the base and the final commit stay
commit objects alone. They keep their `.commitpartial` markers, unless another
operand of the pull takes them complete. A commit that the repository holds
complete before the pull stays complete. The final commit and its
attachments are complete after the pull. `PullReport::chains` gives the state
of each commit of the path after the pull.

The operand `REF@CHECKSUM#ENTRY...` completes an earlier discovery at the same
base. The pull reads no summary and no ref of the remote for it, so a ref that
moved on the remote does not change the path. If the remote does not hold an
object of the path, the pull fails and moves no ref. The program discovers the
path, and then completes the discovered path:

```rust no_run
use std::path::Path;

use ostrya::{PullFlags, PullOptions, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("selective")).await?;

        let discovery = PullOptions {
            refs: vec!["exampleos/release#docs/manual".to_owned()],
            flags: PullFlags::COMMIT_ONLY,
            ..PullOptions::default()
        };
        let report = repo.pull_with_report("origin", discovery).await?;
        let Some((_, path)) = report.chains.first() else {
            return Ok(());
        };

        // The pinned operand selects the base commit of the discovery.
        let operand = format!("exampleos/release@{}#docs/manual", path.base_commit);
        let completion = PullOptions {
            refs: vec![operand],
            ..PullOptions::default()
        };
        let report = repo.pull_with_report("origin", completion).await?;
        for (operand, path) in &report.chains {
            println!("{operand}: {} is complete", path.commit);
        }
        Ok(())
    })
}
```

A repository after a completion holds the base commit and the commits between
the base and the final commit partial, unless it held them complete before the
pull, or another operand took them complete. A push, a media export, and a full
pull from this repository fail for such a partial commit. `PullOptions::require_static_deltas`
refuses a completion: the final commit comes as loose objects.

## Pull from a local repository {#library-transfer-pull-local}

`Repo::pull_local` copies refs from a repository that the process can open. With
no remote name in the options, it writes each ref under
[`refs/heads/`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-refs-heads-ref).

```rust no_run
use std::path::Path;

use ostrya::{PullOptions, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let source = Repo::open(Path::new("repo")).await?;
        let target = Repo::open(Path::new("copy")).await?;
        let opts = PullOptions {
            refs: vec!["exampleos/stable".to_owned()],
            ..PullOptions::default()
        };
        let stats = target.pull_local(&source, opts).await?;
        println!("{} content objects imported", stats.content_imported);
        Ok(())
    })
}
```

## Push to a server {#library-transfer-push}

A push sends commits to a server that runs `ostrya receive` over ssh, or the
receive endpoint of `ostrya serve` over HTTP. `endpoint::resolve_push` gives the
endpoint of a remote or of an address. `Repo::push` sends the commits of each
refspec `SRC[:DST]`. The server writes the refs in one transaction.

```rust no_run
use std::path::Path;

use ostrya::endpoint::{EndpointOverrides, resolve_push};
use ostrya::{Repo, RepoPushOptions};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let endpoint = resolve_push(
            Some(&repo),
            "ssh://builder@repo.example.com/srv/repo",
            EndpointOverrides::default(),
        )
        .await?;
        let opts = RepoPushOptions {
            refspecs: vec!["exampleos/stable".to_owned()],
            ..RepoPushOptions::default()
        };
        let outcome = repo.push(endpoint, opts).await?;
        for update in outcome.refs {
            match update.new {
                Some(commit) => println!("{} is at {commit}", update.name),
                None => println!("{} is deleted", update.name),
            }
        }
        Ok(())
    })
}
```

When the server refuses a push, it sends a wire error. `Repo::push` gives this
error as `Error::Remote`. The page [Push](../transfer/push.md) describes the
refspecs and the refusals.

## Receive a push {#library-transfer-receive}

The server side of a push runs one session over a pair of streams.
`ReceivePolicies::from_config` reads the client groups of the config file and
gives the policy of each group. The policy states the refs that the client can
read and change, and the keys that verify and sign its commits.

This program takes one push session on its standard input and output, as an ssh
command does. It applies the policy of the client group `builder`.

```rust no_run
use std::path::Path;

use ostrya::{Error, ReceivePolicies, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("/srv/repo")).await?;
        let policies = ReceivePolicies::from_config(&repo).await?;
        let policy = policies
            .get("builder")
            .ok_or_else(|| Error::InvalidInput("no client group builder".into()))?;

        let input = smol::Unblock::new(std::io::stdin());
        let output = smol::Unblock::new(std::io::stdout());
        let report = repo.receive(input, output, policy).await?;
        // Standard output carries the session, so the report goes to
        // standard error.
        for update in &report.refs {
            match update.new {
                Some(commit) => eprintln!("{} is at {commit}", update.name),
                None => eprintln!("{} is deleted", update.name),
            }
        }
        Ok(())
    })
}
```

The page [Serve a repository](../transfer/serve.md#transfer-serve-groups)
describes the client groups and their keys.

## Serve a repository over HTTP {#library-transfer-serve}

The crate `ostrya-server` serves one repository over HTTP. A client pulls from
it as from an archive repository. With the policies of the client groups, the
server also identifies each client and runs the receive endpoint of a push.

The server serves the summaries that the repository holds. Write them with
`Repo::regenerate_summary` before you start the server, and again after a change
of a ref.

The server keeps the policies of `ServeOptions::receive`, which
`ReceivePolicies::from_config` reads from the config of the handle. The server
does not read the client groups again while it runs.

After a change of the client groups, do these steps:

1. Open the repository again, so that the handle reads the new config.
2. Write the summaries again. Each summary must agree with the client groups.
   The server answers a request for a stale summary as for a missing file.
3. Read the policies again with `ReceivePolicies::from_config`.
4. Start the server again with the new policies.

```rust no_run
use std::path::Path;
use std::sync::Arc;

use ostrya::summary::SummaryOptions;
use ostrya::{ReceivePolicies, Repo};
use ostrya_server::{ServeOptions, bind};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        repo.regenerate_summary(&SummaryOptions::default()).await?;

        let mut opts = ServeOptions::default();
        opts.listen = vec!["127.0.0.1:8000".parse()?];
        opts.receive = Some(Arc::new(ReceivePolicies::from_config(&repo).await?));
        let server = bind(repo, opts).await?;
        println!("listening on {:?}", server.local_addrs());
        server.run().await?;
        Ok(())
    })
}
```

`Server::run` serves until its future drops. With `receive` set to `None`, the
server serves pulls alone.

## Copy commits to removable media {#library-transfer-media}

`Repo::export_media` copies the commits of collection refs into the repository
[`.ostree/repo`](../man/ostrya-repo.5.md#ostrya-repo-5-removable-media) of a
mounted volume. `Repo::import_media` finds that repository on the mounted
volumes of the client. It pulls from that repository. It checks the commits of
each collection with the signature checks and the trusted keys of the remote of
that collection.

This program exports the local ref `exampleos/stable`. A local ref goes onto the
media as a ref of the collection id of the source repository.

```rust no_run
use std::path::Path;

use ostrya::media::MediaExportOptions;
use ostrya::{Ref, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let refs = [Ref::local("exampleos/stable")];
        let report = repo
            .export_media(
                Path::new("/run/media/usb"),
                &refs,
                MediaExportOptions::default(),
            )
            .await?;
        println!("wrote {}", report.repo.display());
        for (name, commit) in &report.refs {
            println!("{name} {commit}");
        }
        Ok(())
    })
}
```

A local ref needs a collection id in the source repository. The commit of each
ref needs the key [`ostree.collection-binding`](../format/metadata-objects.md),
as [Commit a directory](write.md#library-write-commit) states.

This program imports the refs of the volume into the repository `host`. With no
ref and no collection in `MediaImportOptions`, the import takes each ref of a
collection that a remote of `host` names. The field `mount` gives the directory
of the volume. Without it, the import reads the mount table of the process. On
macOS the import reads no mount table, so give `mount`. Without `mount`, the
import on macOS gives `Error::MediaNotFound`.

```rust no_run
use std::path::Path;

use ostrya::Repo;
use ostrya::media::MediaImportOptions;

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let host = Repo::open(Path::new("host")).await?;
        let opts = MediaImportOptions {
            mount: Some("/run/media/usb".into()),
            ..MediaImportOptions::default()
        };
        let report = host.import_media(opts).await?;
        println!("read {}", report.repo.display());
        for (name, commit) in &report.written {
            println!("{name} {commit}");
        }
        for (name, error) in &report.refused {
            eprintln!("{name} refused: {error}");
        }
        Ok(())
    })
}
```

The import checks the commits of a collection with the keys of the remote of the
collection. The page [Transfer with no network](../transfer/offline.md)
describes the config of the client.

## Result {#library-transfer-result}

The programs copy commits and refs between repositories, serve a repository,
write a repository on removable media, and import the refs of the media.

## Reference {#library-transfer-reference}

- The modules [`pull`](https://docs.rs/ostrya/latest/ostrya/pull/index.html),
  [`endpoint`](https://docs.rs/ostrya/latest/ostrya/endpoint/index.html),
  [`receive`](https://docs.rs/ostrya/latest/ostrya/receive/index.html),
  [`media`](https://docs.rs/ostrya/latest/ostrya/media/index.html), and
  [`summary`](https://docs.rs/ostrya/latest/ostrya/summary/index.html) of
  `ostrya` on docs.rs.
- The crates [`ostrya-remote`](https://docs.rs/ostrya-remote), the wire codec
  and the client sessions, and [`ostrya-server`](https://docs.rs/ostrya-server),
  the HTTP server.
- [Pull](../transfer/pull.md), [Push](../transfer/push.md), and [Serve a
  repository](../transfer/serve.md): the same tasks with the `ostrya` command.
- [Remote keys](../man/ostrya-config.1.md#ostrya-config-1-remote-keys) and
  [Client and server
  groups](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups):
  the keys of a remote and the client groups.
- [ostrya-repo(5)](../man/ostrya-repo.5.md): the refs and the repository of
  removable media.
- [The push session](../format/extensions/push-session.md) and [The endpoints of
  `ostrya serve`](../format/extensions/serve-endpoints.md): the protocols.
