# Sign and verify {#library-signing}

This page is for the developer who signs commits and verifies their signatures
from Rust code. It gives the engines and their features. Its examples sign a
commit and verify the commit with a set of trusted keys. The last example
verifies a commit with the keys of a remote.

## Conditions {#library-signing-conditions}

- The package depends on `ostrya` and on `smol`. See [Library guide](index.md).
  The spki example needs the feature `sign-spki`:

  ```sh
  cargo add ostrya --features sign-spki
  ```

- The working directory holds the repository `repo` and the key files of [Make a
  repository and the keys](../guide/signing.md#guide-signing-keys). The
  repository has a commit at the ref `exampleos/stable`. The key files are
  `ed25519.secret`, `ed25519.pub`, `spki.pem`, and `spki.pub`.

- For the example with the keys of a remote, the working directory holds the
  repository `client` of [Trust public keys for a
  remote](../guide/signing.md#guide-signing-remote). Its remote `origin` turns
  on the check of the `ed25519` engine with the key
  [`sign-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify).
  A pull of `origin` wrote its ref `origin:exampleos/stable`.

Each example is a complete program. It runs its future with `smol::block_on`.

## The engines {#library-signing-engines}

A signature is in the detached metadata of its commit, so a signature does not
change the checksum of the commit. The trait `Signer` makes a signature, and the
trait `Verifier` verifies the signatures of one engine. Each engine has a signer
and a verifier:

- `ed25519`: `Ed25519Signer` and `Ed25519Verifier`. Each build has the engine.
- `spki`: `SpkiSigner` and `SpkiVerifier`, with the key types P-256, P-384,
  Ed25519, RSA, ML-DSA, and SLH-DSA. The feature `sign-spki` adds the engine.
  The feature `sign-x509` adds the X.509 certificate chains and CRLs.
- `gpg`: `GpgVerifier`, which verifies a signature with no GnuPG program, and
  `GpgSigner`, which runs the `gpg` command. The feature `verify-gpg` adds the
  verifier, and `sign-gpg` adds the signer.

The page [Sign and verify](../guide/signing.md) of the user guide makes the key
files of the examples below with `openssl`. The chapter [Signing
details](../format/signing.md) gives the signed data of each engine.

## Sign a commit {#library-signing-sign}

`Repo::sign_commit` signs a commit and adds the signature to its detached
metadata. `Ed25519Signer::from_base64` reads the secret key of the `ed25519`
engine. `spki_secret_keys` reads each key of a PEM file for the `spki` engine.

```rust no_run
use std::path::Path;

use ostrya::spki::spki_secret_keys;
use ostrya::{Ed25519Signer, Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let secret = smol::fs::read_to_string("ed25519.secret").await?;
        let ed25519 = Ed25519Signer::from_base64(&secret)?;
        repo.sign_commit(&commit, &ed25519).await?;

        let pem = smol::fs::read("spki.pem").await?;
        for spki in spki_secret_keys(pem, "spki.pem")? {
            repo.sign_commit(&commit, &spki).await?;
        }
        Ok(())
    })
}
```

Each call adds one signature. With `Transaction::sign_commit`, a transaction can
also sign a commit that it writes. The commit of the transaction then writes the
signatures with the commit. With the feature `sign-gpg`, `GpgSigner::new` takes
a key of the GnuPG keyring.

## Verify a commit {#library-signing-verify}

A verifier holds the trusted keys of one engine. `Repo::verify_commit` reads the
signatures of a commit and gives them to each verifier. The outcome is valid if
one verifier finds a valid signature. The outcome also gives the result of each
signature.

```rust no_run
use std::path::Path;
use std::sync::Arc;

use ostrya::spki::spki_public_keys;
use ostrya::{Ed25519Verifier, Error, Repo, SpkiVerifier, Verifier};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let public = smol::fs::read_to_string("ed25519.pub").await?;
        let public = ostrya::base64::decode(public.trim())?;
        let no_revoked: [&[u8]; 0] = [];
        let ed25519 = Ed25519Verifier::new([public], no_revoked)?;
        let spki_keys = spki_public_keys(&smol::fs::read("spki.pub").await?, "spki.pub")?;
        let spki = SpkiVerifier::new(spki_keys, no_revoked)?;

        let verifiers: Vec<Arc<dyn Verifier>> = vec![Arc::new(ed25519), Arc::new(spki)];
        let outcome = repo.verify_commit(&commit, &verifiers).await?;
        for signature in &outcome.signatures {
            println!(
                "valid: {}, key: {:?}",
                signature.valid, signature.fingerprint
            );
        }
        if !outcome.valid {
            return Err(Error::Signature("no valid signature".into()));
        }
        Ok(())
    })
}
```

`TrustedKeys` holds a set of verifiers and the signature checks that the set
requires: a GPG signature, a signature of the other engines, or both.
`Repo::pull_with_session` pulls through a session that the caller opens, and it
takes the set in a `PullTrust`. A receive policy takes the set for the commits
of a push. `TrustedKeys::from_trust_group` reads the set of a [trust
group](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ex-ostrya-trust-name)
of the config file.

## Verify with the keys of a remote {#library-signing-remote}

The keys of a remote in the config file select the signatures that a pull of the
remote verifies. `RemoteKeys::commits` builds the verifiers of these keys: one
for each engine that the keys turn on. As a result, a program can verify a
commit with the keys that a pull of the remote uses. If the keys turn on no
check, the call fails with `Error::Signature`.

```rust no_run
use std::path::Path;
use std::sync::Arc;

use ostrya::verify::RemoteKeys;
use ostrya::{Error, Repo, Verifier};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let client = Repo::open(Path::new("client")).await?;
        let commit = client
            .resolve_rev("origin:exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("origin:exampleos/stable".into()))?;

        let keys = RemoteKeys::commits(&client, "origin", None).await?;
        let mut verifiers: Vec<Arc<dyn Verifier>> = keys.sign().to_vec();
        verifiers.extend(keys.gpg().cloned());
        let outcome = client.verify_commit(&commit, &verifiers).await?;
        println!("valid: {}", outcome.valid);
        Ok(())
    })
}
```

A pull asks for a valid signature of each check that the keys turn on. The two
checks are a GPG signature and a signature of one of the other engines.
`Repo::verify_commit` asks for one valid signature of any verifier. To ask for a
valid signature of each check, verify the commit in two calls: one call with
`keys.gpg()` and one call with `keys.sign()`.

## Result {#library-signing-result}

The commit at `exampleos/stable` of `repo` holds an `ed25519` signature and an
`spki` signature, and the programs verify them.

## Reference {#library-signing-reference}

- The modules [`sign`](https://docs.rs/ostrya/latest/ostrya/sign/index.html),
  [`verify`](https://docs.rs/ostrya/latest/ostrya/verify/index.html),
  [`spki`](https://docs.rs/ostrya/latest/ostrya/spki/index.html), and
  [`gpg`](https://docs.rs/ostrya/latest/ostrya/gpg/index.html) of `ostrya` on
  docs.rs.
- The crate [`ostrya-sign`](https://docs.rs/ostrya-sign): the engines.
- [Sign and verify](../guide/signing.md): the same tasks with the `ostrya`
  command, the trust groups, and the X.509 chains.
- [Verification](../man/ostrya-config.1.md#ostrya-config-1-verification) and
  [Trust keys](../man/ostrya-config.1.md#ostrya-config-1-trust-keys): the keys
  of a remote that select the checks, and the keys of a trust group.
- [Signing details](../format/signing.md) and [X.509
  chains](../format/extensions/x509-chains.md): the formats of the signatures.
