#![forbid(unsafe_code)]

//! The HTTP server of ostrya, for the pull and the push of one repository.
//!
//! A [`Server`] serves one repository to the pull of the `ostree` command and
//! of ostrya. The pull reads it as an `archive` repository, whatever its mode
//! (see [`ostrya::ArchiveView`]). With the client groups of the repository
//! ([`ostrya::ReceivePolicies`]), the server identifies the client of each
//! request by the auth items of the groups. It serves each read with the
//! read rights of the item ([`ostrya::access::ReadAccess`]), and runs the
//! receive endpoint of a push, which gives each session the policy of one
//! group. With no client groups, each read gets the rights of the
//! `anonymous` item under the implicit group. Behind a
//! proxy, it reads the PROXY protocol header of a connection, and the client
//! address, the scheme, and the client certificate that a trusted proxy
//! forwards in the request headers. A host with
//! its own HTTP router mounts that endpoint as a [`ReceiveEndpoint`] and
//! authenticates the requests itself. The server also answers `GET /_ostrya/refs/v1` with the bytes of
//! [`ostrya::Repo::build_ref_listing`] for the ref patterns of its query, of
//! the local refs and of the collection refs, and the read rights of its
//! client. The crate builds on Linux and on macOS 15.4 or later. On macOS,
//! the tests run on Apple silicon.
//!
//! # Entry points
//!
//! - [`serve`] binds the listeners of a [`ServeOptions`] and runs the server.
//! - [`bind`] binds the listeners and returns a [`Server`] to run with [`Server::run`].
//! - [`ServeOptions`] holds the addresses, the TLS files, the client CA, the proxy settings, and the options of a push.
//! - [`ReceiveEndpoint::new`] creates the receive endpoint for the router of a host.
//! - [`ReceiveEndpoint::handle`] answers one request of the endpoint.
//! - [`ReceiveAuth`] is the authentication of the endpoint by its host.
//! - [`ServerEvent`] is an event that the server reports to its host.
//! - [`Error`] is the error of each fallible operation of the crate.
//!
//! # Features
//!
//! - `smol` (default): the `smol` backend of `ostrya-rt`.
//! - `tokio`: the `tokio` backend of `ostrya-rt`, for a host on tokio.
//!
//! # Examples
//!
//! ```no_run
//! use ostrya::Repo;
//! use ostrya_server::{ServeOptions, bind};
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let repo = Repo::open("/srv/repo".as_ref()).await?;
//! let mut opts = ServeOptions::default();
//! opts.listen = vec!["0.0.0.0:8080".parse()?];
//! let server = bind(repo, opts).await?;
//! println!("listening on {:?}", server.local_addrs());
//! server.run().await?;
//! # Ok(())
//! # }
//! ```

mod auth;
mod body;
mod cert;
mod endpoint;
mod error;
mod event;
mod forwarded;
mod options;
mod proxy_protocol;
mod receive;
mod receive_auth;
mod refs;
mod request;
mod router;
mod server;
mod session;
mod shutdown;
mod stall;
#[cfg(test)]
mod test_pki;

pub use body::ReceiveBody;
pub use endpoint::{EndpointOptions, ReceiveEndpoint};
pub use error::{Error, Result};
pub use event::ServerEvent;
pub use options::{ServeOptions, ServerTls};
pub use receive_auth::{ReceiveAuth, Refusal, RequestKind, SessionSetup};
pub use server::{Server, bind, serve};
