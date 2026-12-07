# Runtime, cancellation, and errors {#library-runtime}

This page is for the developer who puts the library into an async program. The
page shows how to select the runtime backend, share a repository between tasks,
and cancel an operation. It then shows how to match the errors of the library,
and gives the memory bound of a stream.

## Conditions {#library-runtime-conditions}

- The package depends on `ostrya` with the default features, and on `smol`. See
  [Library guide](index.md).
- The working directory holds the repository `repo`, with a commit at the ref
  `exampleos/stable`. The page [Write a repository](write.md) makes it.
- The repository `repo` has a remote `origin` that serves the ref
  `exampleos/stable`. The program of [Pull from a
  remote](transfer.md#library-transfer-pull) adds such a remote to a repository.

## Select the backend {#library-runtime-backend}

The library runs its tasks, its blocking work, its file I/O, and its network I/O
through one of two backends. A feature of `ostrya` selects the backend:

- `smol`, the default. The library needs no runtime context. Each executor can
  run the futures of the library. An example is `smol::block_on`.
- `tokio`. Each call of the library must run in a tokio runtime context. The
  runtime needs the IO driver and the time driver. To enable them, build the
  runtime with `enable_all`, or with `enable_io` and `enable_time`.
  `#[tokio::main]` enables both.

To select `tokio`, turn off the default features:

```sh
cargo add ostrya --no-default-features --features tokio
```

The code of a caller is the same for the two backends. The streams of the
library, such as the content reader of a file, implement the `AsyncRead` and
`AsyncWrite` traits of `futures-io`. With the `tokio` feature, they also
implement the traits of tokio. A function that takes a stream, such as
`Repo::import_tar`, takes the trait of `futures-io`. A tokio program adapts its
stream with `tokio_util::compat`.

## Share a repository between tasks {#library-runtime-share}

`Repo` is a handle. A clone of it is cheap, because each clone shares the state
of one open: the descriptors and the config. `Repo`, `Transaction`, and the
readers and writers of file content are `Send + Sync`. So a task can take a
clone of the handle.

The function `resolve_task` gives a future that owns a clone. The compiler
checks that the future is `Send` and `'static`, so each executor can spawn it.

```rust no_run
use std::future::Future;
use std::path::Path;

use ostrya::{Checksum, Repo};

fn resolve_task(
    repo: &Repo,
    rev: String,
) -> impl Future<Output = ostrya::Result<Option<Checksum>>> + Send + 'static {
    let repo = repo.clone();
    async move { repo.resolve_rev(&rev, true).await }
}

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let stable = smol::spawn(resolve_task(&repo, "exampleos/stable".into()));
        let testing = smol::spawn(resolve_task(&repo, "exampleos/testing".into()));
        for (name, task) in [("stable", stable), ("testing", testing)] {
            match task.await? {
                Some(commit) => println!("{name} is at {commit}"),
                None => println!("{name} does not exist"),
            }
        }
        Ok(())
    })
}
```

The handle keeps the config that the open read. To read a change of the config
file, open the repository again.

## Cancel an operation {#library-runtime-cancel}

To cancel an operation, drop its future. The library has no cancel token. To
cancel on a signal, race the future against a future of the signal. If the
signal comes first, the race drops the operation.

The function `pull_or_stop` races a pull against a stop future that the caller
gives. The program stops the pull after ten minutes. After a stop, it reads the
ref again, because the pull can write the ref after the stop.

```rust no_run
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use ostrya::{PullOptions, PullStats, Repo};

async fn pull_or_stop(
    repo: &Repo,
    stop: impl Future<Output = ()>,
) -> ostrya::Result<Option<PullStats>> {
    let opts = PullOptions {
        refs: vec!["exampleos/stable".to_owned()],
        ..PullOptions::default()
    };
    let pull = async { repo.pull("origin", opts).await.map(Some) };
    let stop = async {
        stop.await;
        Ok(None)
    };
    smol::future::or(pull, stop).await
}

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let ten_minutes = async {
            smol::Timer::after(Duration::from_secs(600)).await;
        };
        match pull_or_stop(&repo, ten_minutes).await? {
            Some(stats) => println!("{} content objects fetched", stats.content_fetched),
            None => match repo.resolve_rev("origin:exampleos/stable", true).await? {
                Some(commit) => println!("the pull stopped, the ref is at {commit}"),
                None => println!("the pull stopped, the ref does not exist"),
            },
        }
        Ok(())
    })
}
```

In most steps, a drop stops the operation at the `await` where it waits. A step
on the blocking pool can still run for a short time after the drop. A
transaction that drops before its commit removes its staged objects, releases
its lock, and writes no ref.

A drop during the commit of a transaction does not always stop the commit. When
the commit writes its refs, the writes complete after the drop, and the refs
move. A pull writes its refs in the commit of its transaction, so a pull that
stops can still move its refs. After a stop, read the refs again to know the
result.

## Match an error {#library-runtime-errors}

Each fallible operation of `Repo`, `Transaction`, and the other handles gives
`ostrya::Error`. The signing engines, the HTTP client, and the typed reads of
the config file have their own error types. `?` changes each of them into
`ostrya::Error`. The enum `ostrya::Error` is `#[non_exhaustive]`, so a release
can add a variant. As a result, a `match` on it needs a wildcard arm or a
binding arm, such as `Err(error)`.

The function `promote` moves the ref `exampleos/testing` to the commit of
`exampleos/stable` under the update guard that `Repo::begin_update` gives. The
calls in `promote` can give the errors in this list. The program gives a message
for each of them:

- `Repo::open` gives `Error::Io` of the kind `NotFound` if the repository does
  not exist.
- `Repo::resolve_rev` gives `Error::RefNotFound` if the ref does not exist,
  because its second argument is `false`. The result type is still an `Option`,
  so `promote` takes the commit out of it with `ok_or_else`.
- `Repo::begin_update` gives `Error::LockTimeout` if the wait for the guard is
  longer than the time of the key
  [`lock-timeout-secs`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-lock-timeout-secs).

```rust no_run
use std::path::Path;

use ostrya::{Checksum, Error, Ref, Repo};

async fn promote(path: &Path) -> ostrya::Result<Checksum> {
    let repo = Repo::open(path).await?;
    let commit = repo
        .resolve_rev("exampleos/stable", false)
        .await?
        .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;
    let guard = repo.begin_update().await?;
    guard
        .set_ref(&Ref::local("exampleos/testing"), Some(&commit))
        .await?;
    guard.finish().await?;
    Ok(commit)
}

fn main() {
    match smol::block_on(promote(Path::new("repo"))) {
        Ok(commit) => println!("exampleos/testing is at {commit}"),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("no repository: {error}")
        }
        Err(Error::RefNotFound(name)) => eprintln!("no ref {name}"),
        Err(Error::LockTimeout { secs }) => eprintln!("the guard did not come in {secs} s"),
        Err(error) => eprintln!("error: {error}"),
    }
}
```

The text of an error is its `Display` form. The documentation of each function
lists the variants that it can give.

## The memory bound of a stream {#library-runtime-memory}

The library never holds the full content of a file in memory. Each hash,
compression, object write, checkout, and transfer reads and writes the content
in chunks of a bounded size. So the memory of an operation does not grow with
the size of a file. The library holds a full object in memory only for a
metadata object: a commit, a dirtree, a dirmeta, or detached metadata. The
format sets a maximum size for these objects, and `ostrya::MAX_METADATA_SIZE`
gives it.

## Result {#library-runtime-result}

The programs run the library on the smol backend and share one handle between
tasks. They stop an operation with a drop, and give a message for each error.

## Reference {#library-runtime-reference}

- [Design](../../../crates/ostrya/README.md "Design"): the design principles of
  the API and its relation to the C API.
- [`ostrya-rt`](../../../crates/ostrya-rt/README.md): the runtime layer and its
  two backends.
- The enum [`Error`](https://docs.rs/ostrya/latest/ostrya/error/enum.Error.html)
  on docs.rs.
