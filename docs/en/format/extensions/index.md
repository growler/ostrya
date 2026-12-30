# Ostrya extensions {#format-extensions}

This part specifies the formats and the protocols that Ostrya alone writes or
speaks. The `ostree` tool has none of them. You can verify each fact when you
run Ostrya and examine the bytes on the wire or on disk.

The part holds these items:

- the config keys of Ostrya;
- the X.509 chains and CRLs that an spki signature carries;
- the related commits of a commit and the rules of the local prune;
- the ref patterns of the client groups, the ref selectors of the ref listing,
  and the rule patterns of a one-way stream;
- the wire conventions, the frames, the messages, and the error codes of the
  push protocol and the pull protocol;
- the push session, over HTTP and over a byte stream;
- the one-way stream;
- the pull session over a byte stream;
- the ref listing;
- the pull of collection refs;
- the removable media;
- the summaries of the auth items and the access digest;
- the endpoints of `ostrya serve`;
- the credential file of a push over HTTP;
- the ssh transport;
- the commit of `push-tree`;
- the composefs image commit;
- the OCI config commit;
- the protocol of the composefs mount daemon;
- the modes `bare-user-shared` and `bare-user-private`;
- the S3 bucket repository.

The push protocol, the pull protocol, and the protocol of the mount daemon each
have a version number. All three versions are 1. Each number changes on its own,
separately from the other two. Over HTTP, the paths `/_ostrya/receive/v1/` and
`/_ostrya/refs/v1` hold the version. The pull over HTTP sends no version
message.

:::include
## [Configuration keys of Ostrya](config-keys.md)
## [X.509 chains](x509-chains.md)
## [Related commits](related-commits.md)
## [Ref patterns](ref-patterns.md)
## [Wire conventions](wire-conventions.md)
## [Frames and the object stream](frames.md)
## [Messages](messages.md)
## [Error codes](error-codes.md)
## [The push session](push-session.md)
## [The one-way stream](one-way-stream.md)
## [The pull session over a stream](pull-session.md)
## [The ref listing](ref-listing.md)
## [The pull of collection refs](collection-pull.md)
## [Removable media](removable-media.md)
## [Summaries of auth items](auth-summaries.md)
## [The endpoints of `ostrya serve`](serve-endpoints.md)
## [Credential files](credential-files.md)
## [Stream transports](stream-transports.md)
## [The commit of `push-tree`](push-tree-commit.md)
## [The composefs image commit](composefs-image-commit.md)
## [The OCI config commit](oci-config-commit.md)
## [The mount daemon protocol](mountd-protocol.md)
## [bare-user-shared mode](bare-user-shared.md)
## [bare-user-private mode](bare-user-private.md)
## [The S3 bucket repository](s3-bucket.md)
:::
