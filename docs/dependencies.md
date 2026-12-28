# Ostrya -- Dependency records

This document holds the record of each external crate that has a written
authorization: its use, its feature set, its graph, its licenses, and its size.
`CLAUDE.md`, "Requirement: confirm every dependency before adding", holds the
rule and the binding terms of each authorization. A section that a record names
in quotes is a section of `CLAUDE.md`.

A change to the version, the features, or the graph of a crate changes its
record here in the same commit. A change to a binding term also changes the list
in `CLAUDE.md`.

## Authorized: the `pgp` crate

`pgp` 0.20.0 (rPGP) is authorized for `crates/ostrya-sign` alone, as an optional
dependency behind the feature `gpg`. It supplies in-process GPG signature
verification and key management: `GpgVerifier`, the parse of a keyring, the key
listing, and the keyring merge of an import. `ostrya` reaches it through its
feature `verify-gpg`, which turns on `gpg` of `ostrya-sign`, and names no item
of the crate. Each term below is measured on the resolved dependency graph.

- License `MIT OR Apache-2.0`.
- Minimum supported Rust version 1.88. The workspace pins 1.97.1, so the
  requirement holds.
- `default-features = false` is mandatory, and no feature is turned on.
- The `default` feature stays off. It pulls `bzip2` 0.6, whose own default
  feature pulls `libbz2-rs-sys` 0.2.5 under license `bzip2-1.0.6`, which the
  list in "Requirement: permissive licenses only" does not carry, and whose
  `bzip2-sys` feature reaches the C library. A detached signature carries no
  compressed packet, so the verification path has no use for the feature.
- The `asm` feature stays off. It pulls `sha1-asm` and turns on the assembly
  paths in `sha2`.
- With `default-features = false` the graph holds 154 packages under 152
  distinct names, measured with `cargo tree -p pgp -e normal,build`, which reads
  the features the workspace resolves. 91 of these packages were new to
  `Cargo.lock` when the crate was authorized. Two names appear at two versions,
  `serdect` 0.2.0 and 0.3.0, and `syn` 2.0.119 and 3.0.10. `zerocopy-derive`
  0.8.66 is in the graph because `slh-dsa` turns on the feature `derive` of
  `zerocopy`. `serde_derive` 1.0.230 is in the graph because `ostrya-guide`,
  `ostrya-container`, and the default feature `oci` of `ostrya-cli` turn on the
  feature `oci` of `ostrya`. With `--target all` it holds 156 packages under 154
  distinct names, adding `fiat-crypto` 0.2.9 and `wasi`
  0.11.1+wasi-snapshot-preview1.
  `cargo metadata --format-version 1 --all-features` counts the same 156
  packages under 154 distinct names for the closure.
- `pgp` takes the RustCrypto generation of `rsa` 0.9.10, `p256` and `p384` 0.13,
  `ed25519-dalek` 2.2.0, `der` 0.7.10, `pkcs8` 0.10.2, `sha2` 0.10.9, and
  `signature` 2.2.0. The spki engine takes the next generation, so each of these
  names is in `Cargo.lock` at two versions.
- A build of `ostrya-sign` with `gpg` alone holds 164 packages under 153
  distinct names on the host target, measured with
  `cargo tree -p ostrya-sign --no-default-features --features gpg
  -e normal,build`. The count includes `ostrya-sign`, `ostrya-core`, and
  `ostrya-gvariant`. Eleven names are at two versions in it: `serdect` under
  `pgp`, `syn`, and `block-buffer`, `cpufeatures`, `crypto-common`,
  `curve25519-dalek`, `digest`, `ed25519`, `ed25519-dalek`, `sha2`, and
  `signature`, because `ostrya-sign` takes `ed25519-dalek` 3.0.0 in each build.
  With `--target all` it holds 169 packages under 157 distinct names. Against a
  build of `ostrya-sign` with no feature, which holds 31 packages, the build
  adds 133 packages. The graph holds no `ostrya-rt`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". Eight packages state a permissive choice in the
  legacy slash form, `A/B` or `A / B`. The CI license guard must normalize both
  forms to `A OR B` before it matches, so these eight pass and a copyleft
  license still fails.
- The entry `pgp` is in the dependency list of `ostrya-sign`, and in no other
  dependency list of `Cargo.lock`.

## Authorized: the `url` crate

`url` 2.5.9 is authorized for `crates/ostrya-fetch` alone. It supplies the one
`Url::parse().join()` call in `crates/ostrya-fetch/src/lib.rs`, which resolves
the `Location` of a redirect against the URL of the response that carried it.
That is the only call the fetcher makes into the crate: a mirror URL, a request
URL, and a proxy URL are read by the `hyper::Uri` parse. Each term below is
measured on the resolved dependency graph.

- License `MIT OR Apache-2.0`.
- The default feature set is taken. `idna` is a mandatory dependency, so
  `default-features = false` drops neither `idna` nor the Unicode tables it
  carries.
- The graph holds 33 packages under 33 distinct names, measured with
  `cargo tree -p url -e normal,build`, which reads the features the workspace
  resolves. `syn` appears at one version, 3.0.10. No package in the graph
  declares a `links` key, and no package name in it ends in `-sys`.
  `cargo metadata --format-version 1 --all-features`, which the license rule
  below prescribes, counts 36 packages under 36 distinct names for the same
  closure. Its resolve graph carries the optional `serde` dependency of `url`
  and the two packages behind it, which no feature set in this workspace turns
  on.
- Four packages carry a build script: `icu_normalizer_data`,
  `icu_properties_data`, `proc-macro2`, and `quote`. The first two compile
  Unicode data tables in Rust, and the last two were already in the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": 18 packages state `Unicode-3.0`, which is the ICU4X
  set, 10 state `MIT OR Apache-2.0`, 3 state `Apache-2.0 OR MIT`, `synstructure`
  states `MIT`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`.
- The highest minimum supported Rust version in the graph is 1.88, stated by the
  ICU4X packages. The workspace pins 1.97.1, so the requirement holds.
- The call costs about 235 KiB of the stripped `target/release/ostrya`, the
  binary `cargo build --release -p ostrya-cli` writes with its default feature
  set. Two builds of one tree under one toolchain are compared. The second build
  stubs the call to give the `Location` value back unresolved and drops `url`
  from the manifest, because the stub alone leaves the crate in the link.
  `cargo tree -p ostrya-cli -i url` confirms that the second build reaches no
  `url` package. The first binary measures 13,491,736 bytes and the second
  13,251,224, a difference of 240,512 bytes. Rebuilds of one tree are a few
  hundred bytes apart.

## Authorized: the `pkcs8` crate

`pkcs8` 0.11.0 is authorized for `crates/ostrya-fetch`. It decrypts an encrypted
PKCS#8 client key in `crates/ostrya-fetch/src/tls.rs` alone. Each term below is
measured on the resolved dependency graph.

- License `Apache-2.0 OR MIT`.
- `default-features = false` is mandatory, with the features `encryption` and
  `pem`. `pem` reads the PEM armor, and `encryption` supplies the PBES2
  decryption path. The crate implements the standard error trait with no
  feature, so the feature `std` stays off.
- The features `3des`, `des-insecure`, `sha1-insecure`, and `getrandom` stay
  off. `pkcs5` 0.8.1 resolves with `alloc`, `pbes2`, and `rand_core`, so no DES
  or 3DES cipher and no PBKDF2 with HMAC-SHA-1 is compiled. `des` 0.8.1 and
  `sha1` 0.10.7 are in `Cargo.lock` through `pgp`, and no path from `pkcs8`
  reaches them.
- In a build of `ostrya-fetch`, the resolved features of `pkcs8` 0.11.0 are
  `alloc`, `encryption`, `pem`, and `pkcs5`, and `der` 0.8.3, `spki` 0.8.1, and
  `pkcs5` 0.8.1 resolve no feature `std`. In the workspace, the feature `std` of
  `elliptic-curve`, under `p256` and `p384` of `ostrya-sign`, also turns on the
  features `default` and `std` of `pkcs8`, `der`, and `spki`. `pkcs5` resolves
  no feature `std` in the workspace either.
- The feature `pbes2` of `pkcs5` 0.8.1 takes AES-CBC and AES-GCM. The fetcher
  decrypts a key under AES-128-GCM and AES-256-GCM, with the nonce as a bare
  OCTET STRING.
- 15 packages are in the graph through `pkcs5` alone: `pkcs5` 0.8.1, `aead`
  0.6.1, `aes` 0.9.4, `aes-gcm` 0.11.1, `block-padding` 0.4.2, `cbc` 0.2.1,
  `cipher` 0.5.2, `ctr` 0.10.1, `ghash` 0.6.0, `inout` 0.2.6, `pbkdf2` 0.13.0,
  `polyval` 0.7.3, `salsa20` 0.11.0, `scrypt` 0.12.0, and `universal-hash`
  0.6.1. No other crate in the workspace reaches any of the 15. `cpubits` 0.1.1
  is in the graph through `aes` and `polyval`, and `crypto-bigint` under
  `ostrya-sign` also takes it. `sign-spki` reaches `pkcs8` 0.11.0, `der` 0.8.3,
  `spki` 0.8.1, `const-oid` 0.10.3, `pem-rfc7468` 1.0.0, and `rand_core` 0.10.1
  through `ostrya-sign`, `p256`, `p384`, `rsa`, `ed25519`, `ml-dsa`, and
  `slh-dsa`. `verify-gpg` reaches `pkcs8` 0.10.2 through `pgp` alone.
- The graph holds 45 packages under 45 distinct names on the host target,
  measured with `cargo tree -p pkcs8@0.11.0 -e normal,build`, which reads the
  features the workspace resolves. With `--target all` it holds 46, adding
  `r-efi` 6.0.0, which `getrandom` reaches on a UEFI target.
  `cargo metadata --format-version 1 --all-features` counts the same 46 for the
  closure. The move of `ostrya-sign` to `pkcs8` 0.11.0 added 5 packages to the
  graph through features that other crates turn on: `der_derive` 0.8.0 and
  `flagset` 0.4.7, through the features `derive` and `flagset` of `der` that
  `x509-cert` turns on, `getrandom` 0.4.3 and `libc` 0.2.191, through the
  feature `getrandom` of `crypto-common`, and `subtle` 2.6.1, through the
  feature `subtle` of `hybrid-array`. No package in the graph declares a `links`
  key, and no package name in it ends in `-sys`.
- Four packages carry a build script: `getrandom`, `libc`, `proc-macro2`, and
  `quote`. All four were in `Cargo.lock` before the move to 0.11.0.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": in the closure of 46, 27 packages state
  `MIT OR Apache-2.0`, 15 state `Apache-2.0 OR MIT`, `flagset` states
  `Apache-2.0`, `subtle` states `BSD-3-Clause`, `r-efi` states
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`.
- The highest minimum supported Rust version in the graph is 1.89, stated by
  `aes` 0.9.4. `sha2` 0.11.3 states 1.88, and `pkcs8` states 1.85. The workspace
  pins 1.97.1, so the requirement holds.
- `pkcs8` and `pkcs5` set `#![forbid(unsafe_code)]`.
- With the move to 0.11.0, `pkcs8` 0.11.0 and the 21 packages above enter
  `Cargo.lock`. `pkcs5`, `cbc`, `pbkdf2`, `salsa20`, and `scrypt` change to the
  versions above, and their old versions leave the lock file. `pkcs8` 0.10.2
  stays. `aead`, `aes`, `aes-gcm`, `block-padding`, `cipher`, `ctr`, `ghash`,
  `inout`, `polyval`, `universal-hash`, `der`, `spki`, `const-oid`,
  `pem-rfc7468`, and `rand_core` stay at their old versions too, so each is in
  the lock file at two versions. The entry of `ostrya-fetch` names
  `pkcs8 0.11.0`. The same change moves `sha2` to 0.11 in `ostrya-core`,
  `ostrya-composefs`, `ostrya`, and `ostrya-remote`, so `sha2` 0.11.3, `digest`
  0.11.3, `block-buffer` 0.12.1, `crypto-common` 0.2.2, `hybrid-array` 0.4.15,
  `ctutils` 0.4.8, `cmov` 0.5.4, and `cpufeatures` 0.3.1 enter `Cargo.lock` with
  it. The graph of `pkcs8` 0.11.0 holds these eight packages too: `pkcs5` and
  `scrypt` take `sha2` 0.11.3, `pbkdf2` takes `digest` 0.11.3, and `aes` and
  `polyval` take `cpufeatures` 0.3.1.

`pkcs8` 0.11.0 is also authorized for `crates/ostrya-sign`, behind the feature
`spki`, which turns on the spki engine with each key type. It reads the
`PrivateKeyInfo` of a PKCS#8 secret key, so the spki engine selects the key type
from the algorithm OID before it decodes the key.

- `default-features = false` is mandatory, and no feature is turned on.
- `der` 0.8.3 and `spki` 0.8.1 enter the same manifest behind the same feature,
  with `default-features = false`. `der` takes the features `alloc`, `oid`, and
  `zeroize`, and `spki` takes no feature. No record is kept for these two
  crates. In the workspace, `der` 0.8.3 resolves with `alloc`, `default`,
  `derive`, `flagset`, `oid`, `pem`, `std`, and `zeroize`, and `spki` 0.8.1 with
  `alloc`, `default`, `pem`, and `std`.
- The engine reads a key with `PrivateKeyInfoRef`. `pkcs8` 0.11.0 decodes a
  `publicKey` BIT STRING with unused bits, and the engine refuses such a key
  itself.
- `p256`, `p384`, `rsa`, `ed25519`, `ml-dsa`, and `slh-dsa` also reach `pkcs8`
  0.11.0, `der` 0.8.3, and `spki` 0.8.1 in `ostrya-sign`. `der` 0.7.10, `spki`
  0.7.3, and `pkcs8` 0.10.2 stay in `Cargo.lock` through `pgp`, so the entries
  of `ostrya-sign` name `der 0.8.3`, `pkcs8 0.11.0`, and `spki 0.8.1`.
- No package entered `Cargo.lock` with the move to 0.11.0: the three versions
  were in the lock file through `ostrya-fetch`.

## Authorized: the `rsa` crate

`rsa` 0.10.0 is authorized for `crates/ostrya-sign` alone, as an optional
dependency behind the feature `spki`. It supplies RSA PKCS#1 v1.5 signatures
with SHA-256 to the spki engine in `crates/ostrya-sign/src/spki/rsa.rs`: the
private key from its components, the signer, and the verifier. Each term below
is measured on the resolved dependency graph.

- License `MIT OR Apache-2.0`.
- `default-features = false` is mandatory, with the features `encoding`,
  `pkcs1v15`, and `getrandom`:
  - `pkcs1v15` supplies the module `pkcs1v15`: the signer and the verifier.
  - `encoding` supplies the re-export of `pkcs1` 0.8.0, which the engine reads
    the key structures with. It takes `pkcs1` with `alloc` and `pem`, and
    `pkcs8` with `alloc` and `pem`.
  - `getrandom` turns on the feature `getrandom` of `crypto-bigint` and of
    `crypto-common`. The `Signer` and the `PrehashSigner` of
    `pkcs1v15::SigningKey` then blind each private-key operation with
    `crypto_common::getrandom::SysRng`, the random source of the operating
    system.
- The crate has no features `sha2`, `u64_digit`, and `pem`. `sha2` 0.11.3 is a
  mandatory dependency, and the crate re-exports it as `rsa::sha2` with the
  features `oid` and `zeroize`. `crypto-bigint` selects the limb width by the
  target. The default feature `std` stays off. The features `hazmat`, `pkcs5`,
  and `serde` stay off. `pgp` takes `rsa` 0.9.10, so no build turns on another
  feature of `rsa` 0.10.0. The resolved features are `encoding`, `getrandom`,
  and `pkcs1v15`.
- The engine does not use the key decoders of the crate. `PublicKey::new`
  accepts a modulus of `PublicKey::MIN_SIZE` to `PublicKey::MAX_SIZE` bits, 1024
  to 8192. The private-key decoders call `PrivateKey::from_components`, which
  accepts more than two primes, and refuses a key of two primes when a prime
  does not fit in half the bits of the modulus, rounded up. The decoders give
  general errors, such as `KeyMalformed`, that do not state the reason of a
  refusal. The engine reads the key structures with `pkcs1` 0.8.0, checks the
  size and the number of primes itself, so that it gives a message for each
  refusal, and calls `PublicKey::new_with_size_limits` with the range of 2048 to
  16384 bits and `PrivateKey::from_components_with_wide_primes`. The wide form
  also takes a key with a prime that does not fit in half the bits of the
  modulus, as the `ostree` command does. `new_with_max_size` and the names
  `RsaPublicKey` and `RsaPrivateKey` are deprecated, and the engine does not use
  them.
- `TryFrom<&[u8]>` of `pkcs1v15::Signature` accepts at most 1024 bytes. A
  signature of a key of 16384 bits has 2048 bytes, so the engine and the X.509
  path check decode a signature with `from_bytes_with_max_len` and 2048 bytes.
- The wide form keeps each prime and each CRT exponent at the width of the
  modulus, so a signature takes longer. In a release build on the development
  host, a signature of a 2048-bit key takes about 7.8 ms, of an 8192-bit key
  about 418 ms, and of a 16384-bit key about 3.4 s. With `from_components`, the
  same signatures take about 1.7 ms, 61 ms, and 0.43 s, and with `rsa` 0.9.10
  they took about 1.4 ms, 61 ms, and 0.45 s. The receive endpoint signs each
  push with the key of its group, so a 16384-bit RSA key adds about 3.4 s to
  each push.
- The crate refuses a secret key whose private exponent is not below the
  modulus, and a key whose two primes are equal.
- The graph holds 53 packages under 53 distinct names on the host target,
  measured with `cargo tree -p rsa@0.10.0 -e normal,build`, which reads the
  features the workspace resolves. With `--target all` it holds 54, adding
  `r-efi` 6.0.0. `cargo metadata --format-version 1 --all-features` counts 60
  packages under 59 distinct names for the closure, with `syn` at 2.0.119 and
  3.0.10. The optional `serde` path of the crate adds `serde`, `serde_core`,
  `serde_derive`, `serdect` 0.4.3, `base16ct` 1.0.0, and `syn` 3.0.10, and no
  feature set in this workspace turns it on. The graph holds the PBES2 path of
  `pkcs5` 0.8.1, because `ostrya-fetch` turns on the feature `encryption` of
  `pkcs8` 0.11.0.
- A build of `ostrya-sign` with `spki` alone holds 69 packages under 68 distinct
  names on the host target, measured with
  `cargo tree -p ostrya-sign --no-default-features --features spki
  -e normal,build`. The count includes `ostrya-sign` and its other dependencies.
  With `--target all` it holds 71. The feature `spki` turns on each key type of
  the spki engine, so the graph also holds `p256`, `p384`, `ml-dsa`, `slh-dsa`,
  and the feature `pkcs8` of `ed25519-dalek`. Against a build with the other key
  types, `rsa` adds 3 packages: `rsa` 0.10.0, `pkcs1` 0.8.0, and `crypto-primes`
  0.7.2.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Six packages carry a build script: `getrandom`, `libc`, `libm`, `num-traits`,
  `proc-macro2`, and `quote`. All six were in `Cargo.lock` before the move to
  0.10.0.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". On the host target, 29 packages state
  `MIT OR Apache-2.0`, 20 state `Apache-2.0 OR MIT`, `flagset` states
  `Apache-2.0`, `libm` states `MIT`, `subtle` states `BSD-3-Clause`, and
  `unicode-ident` states `(MIT OR Apache-2.0) AND Unicode-3.0`. With
  `--target all`, `r-efi` states `MIT OR Apache-2.0 OR LGPL-2.1-or-later`.
- The highest minimum supported Rust version in the graph is 1.89, stated by
  `aes` 0.9.4 on the PBES2 path. `rsa` and `crypto-bigint` state 1.87. In the
  build of `ostrya-sign` with `spki` alone, the highest apart from the workspace
  crates is 1.88, stated by `sha2` 0.11.3. The workspace pins 1.97.1, so the
  requirement holds.
- `rsa` holds no `unsafe` code. `crypto-bigint` sets `unsafe_code = "deny"` in
  its manifest and holds 14 `unsafe` blocks, each with `#[allow(unsafe_code)]`.
  `crypto-primes` sets `unsafe_code` to `deny` and holds none. `num-bigint-dig`
  is not in the graph of the crate.
- With the move to 0.10.0, `rsa` 0.10.0, `pkcs1` 0.8.0, `crypto-primes` 0.7.2,
  and `crypto-bigint` 0.7.11 enter `Cargo.lock`. `rsa` 0.9.10, `pkcs1` 0.7.5,
  `crypto-bigint` 0.5.5, and `num-bigint-dig` 0.8.6 stay through `pgp`. The
  entry of `ostrya-sign` names `rsa 0.10.0`.
- The root `Cargo.toml` sets `opt-level = 3` in `profile.dev` for
  `crypto-bigint`. The unit test that signs and verifies with keys of 2048,
  8192, and 16384 bits takes about 4 seconds with it, and about 26 seconds
  without it. The spki engine does not reach `num-bigint-dig`, and no override
  names it.
- RUSTSEC-2023-0071 lists the versions from 0.10.0 as patched, so it does not
  apply to `rsa` 0.10.0. It applies to `rsa` 0.9.10, which stays in the graph
  through `pgp`. "Advisory exceptions" states the terms.

## Authorized: the `p384` crate

`p384` 0.14.0 is authorized for `crates/ostrya-sign` alone, as an optional
dependency behind the feature `spki`. It supplies ECDSA P-384 to the spki
engine: the secret key from a PKCS#8 or a SEC1 key, the signer, and the
verifier. The engine hashes the data with SHA-256 and calls `sign_prehash` and
`verify_prehash`. Each term below is measured on the resolved dependency graph.

- License `Apache-2.0 OR MIT`.
- `default-features = false` is mandatory, with the features `ecdsa`, `pkcs8`,
  `precomputed-tables`, and `std`, as `p256` takes. The features `pem` and
  `ecdh` stay off. The feature `std` turns on the feature `getrandom` of the
  crate and of `elliptic-curve`. The resolved features are `alloc`,
  `arithmetic`, `digest`, `ecdsa`, `ecdsa-core`, `getrandom`, `pkcs8`,
  `precomputed-tables`, `primeorder`, `sha2`, `sha384`, and `std`. `pgp` takes
  `p384` 0.13.1 with its default features, and these do not reach `p384` 0.14.0.
- The feature `precomputed-tables` turns on the feature `basepoint-table` of
  `primeorder` 0.14.0: a table of multiples of the base point, which makes a
  signature faster. It adds no package to the graph, and `primeorder` holds no
  `unsafe` code. In a release build on the development host, a P-256 signature
  of a prehash takes about 55 us with the tables, and about 215 us without them.
  A P-384 signature takes about 155 us with the tables, and about 518 us without
  them. With `p256` 0.13.2 and `p384` 0.13.1, they took about 142 us and 542 us.
  The tables of the two crates cost about 90 KiB of the stripped
  `target/release/ostrya`, the binary `cargo build --release -p
  ostrya-cli` writes with its default feature set. Two builds of one tree under
  one toolchain are compared, and the second build drops the feature from `p256`
  and `p384` in `crates/ostrya-sign/Cargo.toml`. The first binary measures
  27,925,152 bytes and the second 27,833,504, a difference of 91,648 bytes. A
  rebuild of the first tree gives the same byte count.
- The feature `ecdsa` turns on `sha384`, so the default `Signer` and `Verifier`
  of the crate hash with SHA-384. The engine does not call them. `sign_prehash`
  makes the RFC 6979 nonce with HMAC-SHA-384 for each prehash, so a signature of
  the engine is the same bytes on each run for the same key and data.
- The graph holds 61 packages under 61 distinct names on the host target,
  measured with `cargo tree -p p384@0.14.0 -e normal,build`, which reads the
  features the workspace resolves. With `--target all` it holds 63, adding
  `fiat-crypto` 0.3.0 and `r-efi` 6.0.0. `cargo metadata
  --format-version 1 --all-features` counts 69 packages under 68 distinct names
  for the closure, with `syn` at 2.0.119 and 3.0.10. The closure adds
  `once_cell`, `serde`, `serde_core`, `serde_derive`, `serdect` 0.4.3, and `syn`
  3.0.10. The graph holds the PBES2 path of `pkcs5` 0.8.1, because
  `ostrya-fetch` turns on the feature `encryption` of `pkcs8` 0.11.0.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Six packages carry a build script: `getrandom`, `libc`, `libm`, `num-traits`,
  `proc-macro2`, and `quote`. All six were in `Cargo.lock` before the move to
  0.14.0.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". On the host target, 28 packages state
  `MIT OR Apache-2.0`, 27 state `Apache-2.0 OR MIT`, `ff` and `group` state the
  legacy `MIT/Apache-2.0` form the CI license guard normalizes, `flagset` states
  `Apache-2.0`, `libm` states `MIT`, `subtle` states `BSD-3-Clause`, and
  `unicode-ident` states `(MIT OR Apache-2.0) AND Unicode-3.0`. With
  `--target all`, `fiat-crypto` states `MIT OR Apache-2.0 OR BSD-1-Clause`, and
  `r-efi` states `MIT OR Apache-2.0 OR LGPL-2.1-or-later`.
- The highest minimum supported Rust version in the graph is 1.89, stated by
  `aes` 0.9.4 on the PBES2 path. `p384` states 1.85, and `elliptic-curve` states
  1.87. The workspace pins 1.97.1, so the requirement holds.
- `p384`, `primefield`, and `wnaf` set `#![forbid(unsafe_code)]`. `ecdsa` and
  `rfc6979` set `unsafe_code = "forbid"` in their manifests. `primeorder` holds
  no `unsafe` code. `elliptic-curve` sets `#![deny(unsafe_code)]` and holds 4
  `unsafe` blocks, each with `#[allow(unsafe_code)]`, in `scalar/nonzero.rs` and
  `point/non_identity.rs`.
- With the move to 0.14.0, `p384` 0.14.0 enters `Cargo.lock`. `p256` 0.14.0 and
  `p384` 0.14.0 also take these new packages: `ecdsa` 0.17.1, `elliptic-curve`
  0.14.3, `primeorder` 0.14.0, `primefield` 0.14.0, `rfc6979` 0.6.0, `sec1`
  0.8.1, `ff` 0.14.0, `group` 0.14.0, `wnaf` 0.14.1, and `base16ct` 1.0.0.
  `p384` 0.14.0 and `curve25519-dalek` 5.1.0 take `fiat-crypto` 0.3.0. `p384`
  0.13.1, `ecdsa` 0.16.9, `elliptic-curve` 0.13.8, `primeorder` 0.13.6,
  `rfc6979` 0.4.0, `sec1` 0.7.3, `ff` 0.13.1, `group` 0.13.0, `base16ct` 0.2.0,
  and `fiat-crypto` 0.2.9 stay through `pgp`. The entry of `ostrya-sign` names
  `p384 0.14.0`.

## Authorized: the `pkcs8` feature of `ed25519-dalek`

The feature `pkcs8` of `ed25519-dalek` 3.0.0, a foundation crate, is authorized
for `crates/ostrya-sign` alone, behind the feature `spki`. It supplies the
decode of an Ed25519 SubjectPublicKeyInfo and the encode of the canonical
SubjectPublicKeyInfo to the spki engine in
`crates/ostrya-sign/src/spki/ed25519.rs`. The engine reads the seed of a PKCS#8
secret key itself, into a buffer that it wipes. Each term below is measured on
the resolved dependency graph.

- License: `ed25519-dalek` states `BSD-3-Clause`. The feature turns on
  `ed25519/pkcs8`, and `ed25519` 3.0.0 states `Apache-2.0 OR MIT`.
- The manifest keeps `default-features = false` with the features `alloc` and
  `zeroize`, and `spki` adds `pkcs8`. The crate has no feature `std`. `alloc`
  keeps the source of a signature error, which the messages of Ostrya write
  after the error. The feature `pem` stays off: it turns on `ed25519/pem` and
  `pkcs8`, and the engine reads PEM with `pem-rfc7468`. The feature
  `legacy_compatibility` stays off: it accepts an `S` that is not reduced, which
  the `ostree` command refuses. The features `batch`, `digest`, `fast`,
  `hazmat`, `rand_core`, and `serde` stay off. `pgp` takes `ed25519-dalek`
  2.2.0, so its features do not reach 3.0.0. `curve25519-dalek` 5.1.0 resolves
  with `alloc`, `digest`, and `zeroize`, so its precomputed tables are off. An
  Ed25519 signature of the ed25519 engine and of the spki engine takes about 31
  us in a release build on the development host, against about 18 us with the
  tables. A verify takes about 30 us with and without them. `curve25519-dalek`
  4.1.3 under `pgp` keeps the feature `precomputed-tables`.
- The resolved features of `ed25519-dalek` are `alloc`, `pkcs8`, `signature`,
  and `zeroize`. The resolved features of `ed25519` are `alloc` and `pkcs8`. The
  feature `zeroize` of `ed25519` is off, so `ed25519::KeypairBytes` does not
  wipe its seed, and the engine does not use it.
- A build of `ostrya-sign` with `spki` alone holds 69 packages under 68 distinct
  names on the host target, measured with
  `cargo tree -p ostrya-sign --no-default-features --features spki
  -e normal,build`. The count includes `ostrya-sign`, `ostrya-core`, and
  `ostrya-gvariant`. With `--target all` it holds 71, adding `fiat-crypto` 0.3.0
  and `r-efi` 6.0.0. Against a build of `ostrya-sign` with no feature, the build
  adds 38 packages. The feature `pkcs8` of `ed25519-dalek` adds no package to
  the build: `p256`, `p384`, `rsa`, `ml-dsa`, and `slh-dsa` already reach
  `pkcs8`, `der`, `spki`, and `pem-rfc7468`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Eight packages carry a build script: `curve25519-dalek`, `getrandom`, `libc`,
  `num-traits`, `proc-macro2`, `quote`, `thiserror`, and `zerocopy`.
  `curve25519-dalek` 5.1.0 entered with the move to 3.0.0, and
  `curve25519-dalek` 4.1.3 stays through `pgp`. The other seven were in
  `Cargo.lock` before the move.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". With `--target all`, 29 packages state
  `Apache-2.0 OR MIT`, 26 state `MIT OR Apache-2.0`, `zerocopy` and
  `zerocopy-derive` state `BSD-2-Clause OR Apache-2.0 OR MIT`,
  `curve25519-dalek`, `ed25519-dalek`, and `subtle` state `BSD-3-Clause`,
  `curve25519-dalek-derive`, `ff`, and `group` state the legacy `MIT/Apache-2.0`
  form the CI license guard normalizes, the three workspace crates state `MIT`,
  `adler2` states `0BSD OR MIT OR Apache-2.0`, `miniz_oxide` states
  `MIT OR Zlib OR Apache-2.0`, `fiat-crypto` states
  `MIT OR Apache-2.0 OR BSD-1-Clause`, `r-efi` states
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`.
- The highest minimum supported Rust version in the graph, apart from the
  workspace crates, is 1.88, stated by `sha2` 0.11.3. `ed25519-dalek`,
  `ed25519`, and `curve25519-dalek` state 1.85. The workspace pins 1.97.1, so
  the requirement holds.
- `ed25519-dalek` sets
  `#![cfg_attr(not(any(test, feature = "batch")), forbid(unsafe_code))]`, and
  `batch` is off. `ed25519` sets `#![forbid(unsafe_code)]`. `curve25519-dalek`
  holds `unsafe` code for its backends.
- With the move to 3.0.0, `ed25519-dalek` 3.0.0, `ed25519` 3.0.0,
  `curve25519-dalek` 5.1.0, and `signature` 3.0.0 entered `Cargo.lock`.
  `ed25519-dalek` 2.2.0, `ed25519` 2.2.3, `curve25519-dalek` 4.1.3, and
  `signature` 2.2.0 stay through `pgp`. The entry of `ostrya-sign` names
  `ed25519-dalek 3.0.0`. The entry `ed25519` 3.0.0 lists `pkcs8`.

## Authorized: the `ml-dsa` crate

`ml-dsa` 0.1.2 is authorized for `crates/ostrya-sign` alone, as an optional
dependency behind the feature `spki`. It supplies ML-DSA-44, ML-DSA-65, and
ML-DSA-87 (FIPS 204) to the spki engine in
`crates/ostrya-sign/src/spki/ml_dsa.rs`: the key from a seed
(`SigningKey::from_seed`), hedged signing with an empty context, the decode and
the encode of the SubjectPublicKeyInfo, the decode of a signature, and
verification with an empty context. The engine reads the PKCS#8 secret key
itself. With the feature `x509`, the path check and the CRL check verify the
ML-DSA signature of a certificate and of a CRL with `VerifyingKey::decode` and
verification with an empty context. Each term below is measured on the resolved
dependency graph.

- License `Apache-2.0 OR MIT`.
- `default-features = false` is mandatory, with the features `alloc`,
  `getrandom`, `pkcs8`, and `zeroize`:
  - `pkcs8` supplies the decode of a SubjectPublicKeyInfo, with the check of the
    OID, the absent parameters, the unused bits, and the length, and the OIDs of
    the three sets.
  - `alloc` supplies the encode of the SubjectPublicKeyInfo (`EncodePublicKey`),
    and keeps the matrices of a key on the heap.
  - `getrandom` turns on `rand_core`, which supplies
    `ExpandedSigningKey::sign_randomized`. It also turns on the feature
    `getrandom` of `crypto-common`, which supplies the random source of the
    operating system as `ml_dsa::common::getrandom::SysRng`.
  - `zeroize` wipes the seed of a `SigningKey` and the secret parts of its
    expanded key when they drop. The public matrix `A_hat` is not wiped.
- The default feature set is `alloc`, `getrandom`, and `pkcs8`. The set above
  adds `zeroize`. Without `rand_core`, the crate signs deterministic alone: the
  `Signer` of `SigningKey` and of `ExpandedSigningKey` signs with no randomness.
- The resolved features are `alloc`, `getrandom`, `pkcs8`, `rand_core`, and
  `zeroize`. In a build of `ostrya-sign` with `spki` alone, the crate also turns
  on the feature `db` of `const-oid` and the features `ctutils` and
  `extra-sizes` of `hybrid-array`.
- `SigningKey` has no randomized signer. The engine signs with the expanded key
  of the `SigningKey`, which the doc-hidden method `SigningKey::expanded_key`
  gives. One key generation then gives the seed, the expanded key, and the
  public key. A release of the crate can change or remove the method, and
  `Cargo.lock` holds the crate at 0.1.2.
- The check of the PKCS#8 form `both` compares the stored expanded key with the
  encoding of `ExpandedSigningKey::to_expanded`, which is deprecated. The engine
  calls it at one site. It never calls `ExpandedSigningKey::from_expanded`,
  which is deprecated too and can panic on a malformed key.
- The PKCS#8 decoder of the crate reads the form `seed [0]` alone, and copies
  the seed into a buffer that it does not wipe. The engine does not use it.
- The graph holds 54 packages under 54 distinct names on the host target,
  measured with `cargo tree -p ml-dsa -e normal,build`, which reads the features
  the workspace resolves. With `--target all` it holds 55, adding `r-efi` 6.0.0.
  `cargo metadata --format-version 1 --all-features` counts the same 55 for the
  closure. The graph holds the PBES2 path of `pkcs5` 0.8.1, because
  `ostrya-fetch` turns on the feature `encryption` of `pkcs8` 0.11.0.
- A build of `ostrya-sign` with `spki` alone holds 69 packages under 68 distinct
  names on the host target, measured with
  `cargo tree -p ostrya-sign --no-default-features --features spki
  -e normal,build`. With `--target all` it holds 71. Against the same build
  without the crate, `ml-dsa` adds 5 packages: `ml-dsa` 0.1.2, `module-lattice`
  0.2.4, `shake` 0.1.0, `keccak` 0.2.2, and `sponge-cursor` 0.1.0. A build with
  `x509` and `spki` gets the same 5 and holds 75 packages, 77 with
  `--target all`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Six packages carry a build script: `getrandom`, `libc`, `libm`, `num-traits`,
  `proc-macro2`, and `quote`. All six were in `Cargo.lock` before the crate.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". On the host target, 30 packages state
  `MIT OR Apache-2.0`, 20 state `Apache-2.0 OR MIT`, `flagset` states
  `Apache-2.0`, `libm` states `MIT`, `subtle` states `BSD-3-Clause`, and
  `unicode-ident` states `(MIT OR Apache-2.0) AND Unicode-3.0`. With
  `--target all`, `r-efi` states `MIT OR Apache-2.0 OR LGPL-2.1-or-later`.
  `ml-dsa`, `module-lattice`, and `keccak` state `Apache-2.0 OR MIT`, and
  `shake` and `sponge-cursor` state `MIT OR Apache-2.0`.
- The highest minimum supported Rust version in the graph is 1.89, stated by
  `aes` 0.9.4 on the PBES2 path. `ml-dsa`, `module-lattice`, and `ctutils` state
  1.87, and `shake`, `keccak`, and `sponge-cursor` state 1.85. In the build of
  `ostrya-sign` with `spki` alone, the highest apart from the workspace crates
  is 1.88, stated by `sha2` 0.11.3. The workspace pins 1.97.1, so the
  requirement holds.
- `ml-dsa` sets `unsafe_code = "forbid"` in its manifest. `module-lattice` sets
  `unsafe_code = "deny"` and holds no `unsafe` code. `shake` sets
  `#![forbid(unsafe_code)]`. `keccak` holds 10 `unsafe` sites for its backends,
  and `sponge-cursor` holds 5.
- RUSTSEC-2025-0144 (a timing side channel in the signing) applies to the
  versions before 0.1.0-rc.3, CVE-2026-24850 (repeated hint indices in the
  verification) to the versions before 0.1.0-rc.4, and GHSA-h37v-hp6w-2pp8
  (`use_hint` with a zero `r0`) to the versions before 0.1.0-rc.5. Version 0.1.2
  is not affected.
- Five packages enter `Cargo.lock` with it: `ml-dsa` 0.1.2, `module-lattice`
  0.2.4, `shake` 0.1.0, `keccak` 0.2.2, and `sponge-cursor` 0.1.0. `keccak`
  0.1.6 stays through `sha3` under `pgp`, so `keccak` is in the lock file at two
  versions, and the entry of `sha3` names `keccak 0.1.6`. The entry of
  `hybrid-array` gains `ctutils`. The lock file also gains the entry `ml-dsa` in
  the dependency list of `ostrya-sign`.
- The crate is in the binary of `ostrya-cli`, which turns on the feature `spki`
  in its default set. The ML-DSA support costs 286,976 bytes of the stripped
  `target/release/ostrya`, the binary `cargo build --release -p ostrya-cli`
  writes with its default feature set. Two trees under one toolchain are
  compared: the tree without the ML-DSA support measures 27,925,152 bytes, and
  the tree with it 28,212,128.

## Authorized: the `slh-dsa` crate

`slh-dsa` 0.2.0 is authorized for `crates/ostrya-sign` alone, as an optional
dependency behind the feature `spki`. It supplies the 12 parameter sets of
SLH-DSA (FIPS 205) to the spki engine in
`crates/ostrya-sign/src/spki/slh_dsa.rs`: the key from its three seeds, with
`PK.root` computed again, the key from its raw bytes, hedged signing with an
empty context, the decode of a signature, and verification with an empty
context. The engine reads the PKCS#8 key and the SubjectPublicKeyInfo itself.
With the feature `x509`, the path check and the CRL check verify the SLH-DSA
signature of a certificate and of a CRL with the same verification. Each term
below is measured on the resolved dependency graph.

- License `Apache-2.0 OR MIT`.
- `default-features = false` is mandatory, with the feature `zeroize` alone.
  `zeroize` wipes `SK.seed` and `SK.prf` of a `SigningKey` when it drops, and
  turns on the feature `zeroize` of `hybrid-array`.
- The default feature set is `alloc` and `pkcs8/alloc`. The feature `alloc`
  supplies `to_vec`, the PKCS#8 encoders, and `EncodePublicKey`. The engine uses
  none of them: it encodes the SubjectPublicKeyInfo with `spki` and `der`. The
  feature `alloc` alone does not compile, because it needs the feature `alloc`
  of `pkcs8`, which only the default set turns on.
- The crate has no feature for randomness. `RandomizedSigner::try_sign_with_rng`
  takes the random source from the caller. The engine gives it `SysRng` of
  `getrandom` 0.4.3, through `ml_dsa::common::getrandom`.
- The resolved feature is `zeroize`. The crate turns on the feature `derive` of
  `zerocopy` 0.8.66, `db` of `const-oid`, `extra-sizes` of `hybrid-array`,
  `const-generics` of `typenum`, and `rand_core` of `signature`.
- `SigningKey::slh_keygen_internal` makes a key from its three seeds and
  computes `PK.root`. The crate hides it from its docs, and gives it no semver
  promise. The engine calls it at one site. A release of the crate can change or
  remove the item. The lock file holds the crate at 0.2.0. `TryFrom<&[u8]>` of
  `SigningKey` takes the stored `PK.root` as it is.
- `SigningKey` derives `Debug`, which writes the secret parts. The engine does
  not format a key.
- The graph holds 52 packages under 52 distinct names on the host target,
  measured with `cargo tree -p slh-dsa -e normal,build`, which reads the
  features the workspace resolves. With `--target all` it holds 53, adding
  `r-efi` 6.0.0. `cargo metadata --format-version 1 --all-features` counts the
  same 53 for the closure. The graph holds the PBES2 path of `pkcs5` 0.8.1,
  because `ostrya-fetch` turns on the feature `encryption` of `pkcs8` 0.11.0.
- A build of `ostrya-sign` with `spki` alone holds 69 packages under 68 distinct
  names on the host target, measured with
  `cargo tree -p ostrya-sign --no-default-features --features spki
  -e normal,build`. With `--target all` it holds 71. Against the same build
  without the crate, `slh-dsa` adds 3 packages: `slh-dsa` 0.2.0, `zerocopy`
  0.8.66, and `zerocopy-derive` 0.8.66. A build with `x509` and `spki` gets the
  same 3 and holds 75 packages, 77 with `--target all`. In a build of the
  workspace with all features, the crate adds `slh-dsa` and `zerocopy-derive`:
  `zerocopy` is in that build through `ppv-lite86` under `pgp`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Five packages carry a build script: `getrandom`, `libc`, `proc-macro2`,
  `quote`, and `zerocopy`. All five were in `Cargo.lock` before the crate.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only". On the host target, 29 packages state
  `MIT OR Apache-2.0`, 18 state `Apache-2.0 OR MIT`, `zerocopy` and
  `zerocopy-derive` state `BSD-2-Clause OR Apache-2.0 OR MIT`, `flagset` states
  `Apache-2.0`, `subtle` states `BSD-3-Clause`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`. With `--target all`, `r-efi` states
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`.
- The highest minimum supported Rust version in the graph is 1.89, stated by
  `aes` 0.9.4 on the PBES2 path. `slh-dsa` states 1.87. In the build of
  `ostrya-sign` with `spki` alone, the highest apart from the workspace crates
  is 1.88, stated by `sha2` 0.11.3. The workspace pins 1.97.1, so the
  requirement holds.
- `slh-dsa` holds no `unsafe` code and sets no `unsafe_code` lint. Its derives
  of `IntoBytes` and `Immutable` of `zerocopy` expand to `unsafe` impls.
  `zerocopy` holds `unsafe` code for its conversions, and `zerocopy-derive`
  emits `unsafe` impls. `shake`, `keccak`, and `sponge-cursor` are as the record
  of `ml-dsa` states.
- osv.dev lists no advisory for `slh-dsa` and for `zerocopy` 0.8.66 (checked
  2026-12-04).
- One package enters `Cargo.lock` with it: `slh-dsa` 0.2.0. The lock file also
  gains the entry `slh-dsa` in the dependency list of `ostrya-sign`.
- The root `Cargo.toml` sets `opt-level = 3` in `profile.dev` for `ostrya-sign`
  and `keccak`, and `debug-assertions = false` for `ostrya-sign`. The generic
  code of `slh-dsa` is compiled in `ostrya-sign`, so an override of `slh-dsa`
  has no effect. The `debug_assert!` checks of `slh-dsa`, `sponge-cursor`, and
  `hybrid-array` are compiled in `ostrya-sign` too, and make each SLH-DSA
  signature and verify take up to about twice as long. `ostrya-sign` holds no
  `debug_assert!` of its own. Without the `opt-level` overrides, a test build
  signs with an SLH-DSA-SHAKE "s" set in 52 to 91 seconds. With the overrides, a
  signature takes at most about 1.4 seconds.
- The crate is in the binary of `ostrya-cli`, which turns on the feature `spki`
  in its default set. The SLH-DSA support costs 385,792 bytes of the stripped
  `target/release/ostrya`, the binary `cargo build --release -p ostrya-cli`
  writes with its default feature set. Two trees under one toolchain are
  compared: the tree without the SLH-DSA support measures 28,190,368 bytes, and
  the tree with it 28,576,160.

## Authorized: the `getrandom` crate

`getrandom` 0.4.3 is authorized for `crates/ostrya-server` alone. It supplies
the one `getrandom::fill` call in `crates/ostrya-server/src/session.rs`, which
fills the 32 random bytes of a session id of the receive endpoint from the
random source of the operating system. Each term below is measured on the
resolved dependency graph.

- License `MIT OR Apache-2.0`.
- No feature is turned on. The default feature set is empty, and the three
  features of the crate, `std`, `sys_rng`, and `wasm_js`, stay off in
  `ostrya-server`. `crypto-bigint` and `crypto-common` turn on `sys_rng`, which
  takes `rand_core` 0.10.1, so `cargo tree -i getrandom@0.4.3
  -e features --workspace` shows the features `default` and `sys_rng`.
- The crate is in the graph through `graviola` 0.4.6, under `rustls-graviola` of
  `crates/ostrya-fetch`, through `crypto-bigint` and `crypto-common` under
  `ostrya-sign`, and through `jobserver` under the build dependency `cc`, so no
  package entered `Cargo.lock` with it. `Cargo.lock` also holds `getrandom`
  0.2.17, through `rand_core` 0.6.4 under `pgp`, and through `ring`, which no
  build compiles. The authorization names 0.4.3 alone.
- The graph holds 4 packages under 4 distinct names on the host target, measured
  with `cargo tree -p getrandom@0.4.3 -e normal,build`: `getrandom`, `cfg-if`
  1.0.5, `libc` 0.2.191, and `rand_core` 0.10.1. With `--target all` it holds 5,
  adding `r-efi` 6.0.0. `cargo metadata
  --format-version 1 --all-features` counts the same 5 for the closure. No
  package in the graph declares a `links` key, and no package name in it ends in
  `-sys`.
- Two packages carry a build script: `getrandom` and `libc`. Both were already
  in the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": `getrandom`, `cfg-if`, `libc`, and `rand_core`
  state `MIT OR Apache-2.0`, and `r-efi` states
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, which qualifies through its
  permissive options.
- The highest minimum supported Rust version in the graph is 1.85, stated by
  `getrandom` and `rand_core`. `r-efi` states 1.68, and `libc` states 1.65. The
  workspace pins 1.97.1, so the requirement holds.
- With the move to 0.4.3, the entry `getrandom 0.4.3` replaces `getrandom 0.3.4`
  in the dependency list of `ostrya-server`, and `graviola` goes from 0.4.1 to
  0.4.5. `getrandom` 0.3.4, `r-efi` 5.3.0, `wasip2` 1.0.4+wasi-0.2.12, and
  `wit-bindgen` 0.57.1 leave `Cargo.lock`.
- `ostrya-server` builds on Linux and macOS. On macOS `getrandom` reads
  `getentropy` of `libSystem` and adds no system library. "Exception: system
  libraries of macOS and Windows" names the paths of `ostrya-fetch` and
  `ostrya-sign` to `getrandom` 0.4.3 on Windows.

## Authorized: the `indicatif` crate

`indicatif` 0.18.6 is authorized for `crates/ostrya-cli` alone. It draws the
progress bar of `ostrya push` and `ostrya push-tree` on standard error. Each
term below is measured on the resolved dependency graph.

- License `MIT`.
- `default-features = false` is mandatory, with the feature `unicode-width`
  alone. The default feature `wasmbind` reaches `web-time` on a `wasm32` target,
  and through it `wasm-bindgen-shared`, which declares the `links` key
  `wasm_bindgen`, so the CI links guard fails with the default features. The
  feature `rayon` stays off: it reaches `rayon-core`, which declares a `links`
  key too.
- The graph holds 6 packages under 6 distinct names on the host target, measured
  with `cargo tree -p indicatif -e normal,build`: `indicatif` 0.18.6, `console`
  0.16.7, `libc` 0.2.191, `portable-atomic` 1.15.0, `unicode-width` 0.2.3, and
  `unit-prefix` 0.5.2. With `--target all` it holds 8, adding `encode_unicode`
  1.0.0 and `windows-link` 0.2.1, which `console` reaches on Windows, where
  `ostrya-cli` is not built.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Two packages carry a build script: `libc`, which was already in the graph, and
  `portable-atomic`.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": `indicatif`, `console`, and `unit-prefix` state
  `MIT`, `libc`, `unicode-width`, and `windows-link` state `MIT OR Apache-2.0`,
  and `portable-atomic` and `encode_unicode` state `Apache-2.0 OR MIT`.
- The highest minimum supported Rust version in the graph is 1.85, stated by
  `indicatif`. The workspace pins 1.97.1, so the requirement holds.
- Six packages entered `Cargo.lock` with it: `indicatif`, `console`,
  `portable-atomic`, `unicode-width`, `unit-prefix`, and `encode_unicode`.

## Authorized: the `terminal_size` crate

`terminal_size` 0.4.4 is authorized for `crates/ostrya-cli` alone. It enters the
graph through the `wrap_help` feature of `clap`, which wraps the `--help` text
to the width of the terminal. No crate of the workspace names it directly. Each
term below is measured on the resolved dependency graph.

- License `MIT OR Apache-2.0`.
- The crate has no features. On Unix it takes `rustix` with the feature
  `termios`.
- The graph holds 4 packages under 4 distinct names on the host target, measured
  with `cargo tree -p terminal_size -e normal,build`: `terminal_size` 0.4.4,
  `rustix` 1.1.6, `bitflags` 2.13.2, and `linux-raw-sys` 0.12.1. With
  `--target all` it holds 8, adding `errno` 0.3.15, `libc` 0.2.191,
  `windows-sys` 0.61.2, and `windows-link` 0.2.1. `ostrya-cli` is not built on
  Windows.
- No package in the graph declares a `links` key. `linux-raw-sys` is the one
  package name on the host target that ends in `-sys`. It holds Rust
  declarations of the Linux syscall interface and links no C library.
  `windows-sys` is in the graph on Windows alone.
- Two packages carry a build script: `rustix` and `libc`. Both were already in
  the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": `terminal_size`, `bitflags`, `errno`, `libc`,
  `windows-sys`, and `windows-link` state `MIT OR Apache-2.0`, and `rustix` and
  `linux-raw-sys` state `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`.
- The highest minimum supported Rust version in the graph is 1.71, stated by
  `terminal_size`, `windows-sys`, and `windows-link`. On the host target
  `terminal_size` alone states it. The workspace pins 1.97.1, so the requirement
  holds.
- One package entered `Cargo.lock` with it: `terminal_size`.

## Authorized: the `x509-cert` crate

`x509-cert` 0.3.1 is authorized for `crates/ostrya-server`. It reads the subject
CN and the URI SANs of a client certificate from the DER bytes of the
certificate. The certificate comes from the TLS handshake or from the header of
a trusted proxy. Each term below is measured on the resolved dependency graph.

- License `Apache-2.0 OR MIT`.
- `default-features = false` is mandatory, and no feature is turned on. The
  default features `pem` and `std` stay off. The server decodes PEM with
  `rustls-pki-types`, through the re-export of `rustls`, so the crate decodes
  DER alone. With the default features, `Cargo.lock` gains `tls_codec` 0.4.2 and
  `tls_codec_derive` 0.4.2 through the weak feature `tls_codec?/std`, and no
  build compiles them. The features `arbitrary`, `base64`, `builder`, `digest`,
  `fingerprint`, `hazmat`, and `sct` stay off.
- The fields of `Certificate` and `TbsCertificate` are private. The server reads
  them with the accessors of the crate, and `Name::iter` gives each attribute of
  each RDN.
- The crate turns on the features `alloc`, `derive`, `flagset`, and `oid` of
  `der` 0.8.3, the feature `alloc` of `spki` 0.8.1, and the feature `db` of
  `const-oid` 0.10.3. `ml-dsa` and `slh-dsa` under `ostrya-sign` also turn on
  the feature `db` of `const-oid`.
- The crate takes `der` 0.8, `spki` 0.8, and `const-oid` 0.10, the versions of
  the signing stack of `ostrya-sign`. `der` 0.7.10, `spki` 0.7.3, and
  `const-oid` 0.9.6 stay in the graph through `pgp` alone.
- The graph holds 14 packages under 14 distinct names, measured with
  `cargo tree -p x509-cert -e normal,build`: `x509-cert` 0.3.1, `der` 0.8.3,
  `der_derive` 0.8.0, `spki` 0.8.1, `const-oid` 0.10.3, `flagset` 0.4.7,
  `pem-rfc7468` 1.0.0, `base64ct` 1.8.3, `zeroize` 1.9.2, `zeroize_derive`
  1.5.0, `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 2.0.119, and
  `unicode-ident` 1.0.27. `pem-rfc7468` and `base64ct` are in it because other
  crates of the workspace turn on the feature `pem` of `der`. `zeroize` is in it
  because `ostrya-sign`, `pkcs8`, `pkcs1`, and `sec1` turn on the feature
  `zeroize` of `der`. `zeroize_derive` is in it because `pgp` and `x25519-dalek`
  turn on the feature `zeroize_derive` of `zeroize`. With `--target all` it
  holds the same 14. `cargo metadata --format-version 1 --all-features` counts
  the same 14 for the closure.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Two packages carry a build script: `proc-macro2` and `quote`. Both were
  already in the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": 9 packages state `Apache-2.0 OR MIT`, 3 state
  `MIT OR Apache-2.0`, `flagset` states `Apache-2.0`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`.
- The highest minimum supported Rust version in the graph is 1.87, stated by
  `x509-cert`. `der_derive` states 1.85, and `flagset` states 1.65. The
  workspace pins 1.97.1, so the requirement holds.
- With the move to 0.3.1, `x509-cert` 0.3.1 and `der_derive` 0.8.0 enter
  `Cargo.lock`, and `x509-cert` 0.2.5 and `der_derive` 0.7.3 leave it. `flagset`
  0.4.7 stays, under `der` 0.8.3. The entry `x509-cert` in the dependency list
  of `ostrya-server` does not change.
- The read of the subject CN and of the URI SANs costs about 80 KiB of the
  stripped `target/release/ostrya`, the binary
  `cargo build --release -p ostrya-cli` writes with its default feature set. Two
  builds of one tree under one toolchain are compared. The second build stubs
  the read in `crates/ostrya-server/src/cert.rs` to give no CN, no end of the
  validity period, and no claims, and drops `x509-cert` from
  `crates/ostrya-server/Cargo.toml`, because the stub alone leaves the crate in
  the link. `cargo tree -p ostrya-cli -i x509-cert` confirms that the second
  build reaches `x509-cert` through `ostrya-sign` alone. The first binary
  measures 27,925,152 bytes and the second 27,842,976, a difference of 82,176
  bytes. A rebuild of the first tree gives the same byte count.

`x509-cert` 0.3.1 is also authorized for `crates/ostrya-sign`, as an optional
dependency behind the feature `x509`. It decodes the certificates of
`SpkiSigner::with_certificates` and `SpkiVerifier::from_certificates`, which
read the SubjectPublicKeyInfo of a certificate. It also decodes the chains of
`X509Chain::from_pem` and the CRLs of `x509_crls`, each CRL as a
`CertificateList`. These are the X.509 chains and the CRLs that an spki
signature carries in the detached metadata. The path check of the spki engine
reads the validity period, the subject, the SubjectPublicKeyInfo, and the
extensions `extKeyUsage`, `keyUsage`, and `subjectAltName` of a certificate with
it, and `x509_certificates` decodes the anchors and the intermediates of a file
with it. The unit tests build CRLs with its types, and build test certificates
with test-only structures that derive the `der` traits.

- `default-features = false` is mandatory, and no feature is turned on.
- In a build of `ostrya-sign`, the crate turns on the features `alloc`,
  `derive`, `flagset`, and `oid` of `der` and the feature `db` of `const-oid`.
  The derive of the test structures takes the feature `derive` of `der` from it,
  so the manifest of `ostrya-sign` names no other feature of `der`.
- A build of `ostrya-sign` with `x509` and `spki` holds 75 packages under 74
  distinct names on the host target, measured with `cargo tree -p
  ostrya-sign --no-default-features --features x509,spki -e normal,build`. With
  `--target all` it holds 77. Against a build with `spki` alone, the build adds
  `x509-cert` 0.3.1, `der_derive` 0.8.0, and `flagset` 0.4.7, and the three
  packages of `rustls-webpki` that the record of that crate names. A build with
  `x509` alone also adds `der`, `spki`, and `const-oid`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`. The three packages carry no build script.
- `x509-cert` and `der_derive` state `Apache-2.0 OR MIT`, and `flagset` states
  `Apache-2.0`. `x509-cert` states the minimum supported Rust version 1.87,
  `der_derive` 1.85, and `flagset` 1.65.
- `x509-cert` and `der_derive` set `#![forbid(unsafe_code)]`. `flagset` holds
  `unsafe` code in `FlagSet::new_unchecked` and in the `From` conversion of its
  macro. `der` 0.8.3 sets `#![deny(unsafe_code)]` and holds 4 `unsafe` blocks,
  each with `#[allow(unsafe_code)]`.
- The entry `x509-cert` in the dependency list of `ostrya-sign` does not change
  with the move to 0.3.1.
- The feature `spki` of `ostrya-cli` turns on `sign-x509` of `ostrya`. The
  `ostrya` command reads the chain files and the CRL files of `--x509-chain`,
  `--x509-crl`, and a key group with `X509Chain::from_pem` and `x509_crls`, and
  checks the leaf key of each chain. It also reads the anchors of
  `--x509-ca-file` and of the key directories, gives the verifiers the X.509
  trust and the path check, and keeps the CRL cache. This X.509 support costs
  about 597 KiB of the stripped `target/release/ostrya`, the binary
  `cargo build --release -p ostrya-cli` writes with its default feature set. Two
  builds of one tree under one toolchain are compared. The second build replaces
  the X.509 calls in `crates/ostrya-cli/src/main.rs` with stubs that read no
  file, attach no chain, give no anchor and no CRL, and give each verifier no
  X.509 trust, and drops `ostrya/sign-x509` from the feature `spki` of
  `crates/ostrya-cli/Cargo.toml`. `cargo tree -p ostrya-cli -e features
  -i ostrya-sign` confirms that the second build turns on no feature `x509` of
  `ostrya-sign`. `x509-cert` stays in the graph of the second build through
  `ostrya-server`. The first binary measures 27,925,152 bytes and the second
  27,313,824, a difference of 611,328 bytes. A rebuild of the first tree gives
  the same byte count.

## Authorized: the `rustls-webpki` crate

`rustls-webpki` 0.103.17 is authorized for `crates/ostrya-sign` alone, as an
optional dependency behind the feature `x509`. Its library name is `webpki`. It
builds the certification paths of the path check of the spki engine, with
`EndEntityCert::verify_for_usage`, and makes the trust anchors with
`anchor_from_trusted_cert`. It also parses each CRL with
`OwnedCertRevocationList::from_der`, and does the revocation check of a path
with the options of `RevocationOptionsBuilder`. The path check runs with the
features `x509` and `spki`. Each term below is measured on the resolved
dependency graph.

- License `ISC`.
- `default-features = false` is mandatory, with the feature `alloc` alone. The
  default feature `std` stays off. The features `ring`, `aws-lc-rs`,
  `aws-lc-rs-fips`, and `aws-lc-rs-unstable` stay off: each turns on a
  cryptographic backend, and `aws-lc-rs` links C. Without a backend, the crate
  supplies no signature algorithm. The spki engine supplies its own algorithms
  over `p256`, `p384`, `rsa`, `ed25519-dalek`, `ml-dsa`, `slh-dsa`, and `sha2`.
- The feature `alloc` names the weak feature `ring?/alloc`. So `cargo
  metadata --format-version 1 --all-features` puts `ring` 0.17.14 in the
  closure, and no build compiles it: `cargo tree --all-features -i ring` prints
  nothing. `ring` declares a `links` key, and the CI links guard holds it in its
  allowlist.
- The graph holds 9 packages under 9 distinct names, measured with
  `cargo tree -p rustls-webpki@0.103.17 -e normal,build`, which reads the
  features the workspace resolves: `rustls-webpki` 0.103.17, `rustls-pki-types`
  1.16.0, `untrusted` 0.9.0, `zeroize` 1.9.2, `zeroize_derive` 1.5.0,
  `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 2.0.119, and `unicode-ident`
  1.0.27. With `--target all` it holds the same 9.
  `cargo metadata --format-version 1 --all-features` counts 31 packages under 30
  distinct names for the closure: the weak feature adds `ring`, its build
  dependency `cc` with `find-msvc-tools`, `jobserver`, and `shlex`, `getrandom`
  0.2.17 and 0.4.3, `libc`, `cfg-if`, `r-efi`, `wasi`, `rand_core` 0.10.1, and
  `windows-sys` 0.52.0 with `windows-targets` and eight `windows_*` packages.
  `rand_core` is in it because `crypto-bigint` and `crypto-common` turn on the
  feature `sys_rng` of `getrandom` 0.4.3.
- A build of `ostrya-sign` with `x509` alone holds 40 packages under 39 distinct
  names on the host target, measured with `cargo tree -p
  ostrya-sign --no-default-features --features x509 -e normal,build`. With
  `--target all` it holds 41. A build with `x509` and `spki` holds 75 packages
  under 74 distinct names, and 77 with `--target all`. Against these builds
  without the crate, `rustls-webpki`, `rustls-pki-types`, and `untrusted` enter.
- No package in the graph of the build declares a `links` key, and no package
  name in it ends in `-sys`.
- Two packages carry a build script: `proc-macro2` and `quote`. Both were
  already in the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": `rustls-webpki` and `untrusted` state `ISC`,
  `rustls-pki-types`, `proc-macro2`, `quote`, and `syn` state `MIT OR
  Apache-2.0`, `zeroize` and `zeroize_derive` state `Apache-2.0 OR MIT`, and
  `unicode-ident` states `(MIT OR Apache-2.0) AND Unicode-3.0`. In the closure
  of `cargo metadata`, `ring` states `Apache-2.0 AND ISC`.
- The highest minimum supported Rust version in the graph is 1.85, stated by
  `zeroize` and `zeroize_derive`. `rustls-webpki` states 1.71, and `untrusted`
  states none. The workspace pins 1.97.1, so the requirement holds.
- `rustls-webpki` and `untrusted` hold no `unsafe` code.
- The crate was in the graph through `rustls` under `ostrya-fetch`, so no
  package entered `Cargo.lock` with it. The one change to the lock file is the
  entry `rustls-webpki` in the dependency list of `ostrya-sign`. The move of the
  signing stack to the new RustCrypto generation changes no package of this
  graph.
- No binary size is measured for the crate.

`sha2` 0.11, a foundation crate, enters `crates/ostrya-sign` behind the feature
`spki`, with `default-features = false` and the feature `oid`. It supplies
SHA-256, SHA-384, and SHA-512 to the certificate signature algorithms of the
path check. The feature `oid` supplies the `AssociatedOid` of each digest, which
the RSA signatures of the path check need. `rsa` 0.10.0 also turns on the
features `oid` and `zeroize`. The crate is in the graph through `rsa` 0.10.0,
`p256` 0.14.0, `p384` 0.14.0, and `ed25519-dalek` 3.0.0, so no package entered
`Cargo.lock` with the move to 0.11. `slh-dsa` 0.2.0 also takes it. `sha2` 0.10.9
stays in `Cargo.lock` through `pgp`, so the entry of `ostrya-sign` names
`sha2 0.11.3`.

## Authorized: the `rustls-pki-types` crate

`rustls-pki-types` 1.16.0 is authorized for `crates/ostrya-sign` alone, as an
optional dependency behind the feature `x509`. It supplies the types of the
interface of `rustls-webpki`, which that crate does not re-export:
`SignatureVerificationAlgorithm`, `AlgorithmIdentifier`, `TrustAnchor`,
`CertificateDer`, and `UnixTime`. Each term below is measured on the resolved
dependency graph.

- License `MIT OR Apache-2.0`.
- `default-features = false` is mandatory, with the feature `alloc` alone. The
  features `std` and `web` stay off. `rustls` under `ostrya-fetch` turns on
  `std`, so a build of the workspace resolves `alloc`, `default`, and `std`.
- The graph holds 7 packages under 7 distinct names, measured with
  `cargo tree -p rustls-pki-types -e normal,build`: `rustls-pki-types` 1.16.0,
  `zeroize` 1.9.2, `zeroize_derive` 1.5.0, `proc-macro2` 1.0.107, `quote`
  1.0.47, `syn` 2.0.119, and `unicode-ident` 1.0.27. With `--target all` and in
  the closure of `cargo metadata --format-version 1
  --all-features` it holds the same 7.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`. The crate carries no build script. `proc-macro2` and `quote` carry
  a build script, and both were already in the graph.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only", as the record of `rustls-webpki` states.
- The crate states the minimum supported Rust version 1.60. The highest in the
  graph is 1.85, stated by `zeroize`.
- The crate holds two `unsafe` blocks in `server_name.rs`, a `transmute` and a
  `str::from_utf8_unchecked`. The path check does not use server names.
- The crate was in the graph through `rustls`, so no package entered
  `Cargo.lock` with it. The one change to the lock file is the entry
  `rustls-pki-types` in the dependency list of `ostrya-sign`. The move of the
  signing stack to the new RustCrypto generation changes no package of this
  graph.

## Authorized: the `hmac` crate

`hmac` 0.13.0 is authorized for `crates/ostrya-remote` alone, as an optional
dependency behind the feature `s3`. It supplies HMAC-SHA256 to the SigV4 signer
in `crates/ostrya-remote/src/s3/sigv4.rs`, which derives the signing key and the
signature with it. `sha2` 0.11, a foundation crate, enters the same manifest
behind the same feature with `default-features = false` and no feature. `sha2`
0.11 has no feature `std`. Each term below is measured on the resolved
dependency graph.

- License `MIT OR Apache-2.0`.
- No feature is turned on. The one feature of the crate is `zeroize`, and the
  default feature set is empty. The resolved set holds the feature `zeroize`,
  which `rsa` 0.10.0 under `ostrya-sign` turns on.
- The crate takes `digest` 0.11.3 alone. The graph holds 20 packages under 20
  distinct names on the host target, measured with
  `cargo tree -p hmac@0.13.0 -e normal,build`, which reads the features the
  workspace resolves: `hmac` 0.13.0, `digest` 0.11.3, `block-buffer` 0.12.1,
  `crypto-common` 0.2.2, `hybrid-array` 0.4.15, `typenum` 1.20.1, `ctutils`
  0.4.8, `cmov` 0.5.4, `subtle` 2.6.1, `zeroize` 1.9.2, `zeroize_derive` 1.5.0,
  `proc-macro2` 1.0.107, `quote` 1.0.47, `syn` 2.0.119, `unicode-ident` 1.0.27,
  `const-oid` 0.10.3, `getrandom` 0.4.3, `rand_core` 0.10.1, `cfg-if` 1.0.5, and
  `libc` 0.2.191. Other crates of the workspace turn on the features of
  `digest`, `crypto-common`, and `hybrid-array` that pull in `const-oid`,
  `zeroize`, `getrandom`, `rand_core`, and `subtle`. With `--target all` it
  holds 21, adding `r-efi` 6.0.0, which `getrandom` reaches on a UEFI target.
  `cargo metadata --format-version 1 --all-features` counts the same 21 for the
  closure.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Four packages carry a build script: `getrandom`, `libc`, `proc-macro2`, and
  `quote`. All four were already in `Cargo.lock`.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": 13 packages state `MIT OR Apache-2.0`, 5 state
  `Apache-2.0 OR MIT`, `subtle` states `BSD-3-Clause`, and `unicode-ident`
  states `(MIT OR Apache-2.0) AND Unicode-3.0`. With `--target all`, `r-efi`
  states `MIT OR Apache-2.0 OR LGPL-2.1-or-later`.
- The highest minimum supported Rust version in the graph is 1.87, stated by
  `ctutils`. `hmac` states 1.85. The workspace pins 1.97.1, so the requirement
  holds.
- `hmac` sets `unsafe_code = "forbid"` in its manifest.
- With the move to 0.13.0, `hmac` 0.13.0 enters `Cargo.lock`. `pbkdf2` 0.13.0,
  under `pkcs8` 0.11.0 of `crates/ostrya-fetch`, and `rsa` 0.10.0, `rfc6979`
  0.6.0, and `slh-dsa` 0.2.0, under `ostrya-sign`, also take it. `hmac` 0.12.1
  stays in `Cargo.lock` through `hkdf` and through `rfc6979` 0.4.0 under `pgp`.
  The entries of `ostrya-remote` name `hmac 0.13.0` and `sha2 0.11.3`.
- The signer is in the binary of `ostrya-cli`, which turns on the feature `s3`
  in its default set. The cost of `hmac` alone is not measured. The feature `s3`
  costs 1,913,088 bytes of the stripped `target/release/ostrya`, the binary
  `cargo build --release -p ostrya-cli` writes with its default feature set,
  which holds `s3`. Two builds of one tree under one toolchain are compared. The
  second build takes the default set without `s3`:
  `--no-default-features --features
  smol,spki,gpg,receive,push,serve,send,lzma-static`. `cargo tree -p
  ostrya-cli -i quick-xml` with these features reaches no `quick-xml` package.
  The first binary measures 27,338,648 bytes and the second 25,425,560. A
  rebuild of the first tree gives the same byte count. The cost covers each part
  of the S3 support: the signer, the XML reader, the bucket client, the pull,
  the push, the writer lock, and the commands.

## Authorized: the `quick-xml` crate

`quick-xml` 0.42.0 is authorized for `crates/ostrya-remote` alone, as an
optional dependency behind the feature `s3`. It reads the XML bodies of the S3
responses: `ListObjectsV2`, `ListMultipartUploads`, the results of
`CreateMultipartUpload` and `CompleteMultipartUpload`, and the S3 `Error`
document. The reader reads a body of at most 4 MiB from a buffer in memory. Each
term below is measured on the resolved dependency graph.

- License `MIT`.
- `default-features = false` is mandatory, and no feature is turned on. The
  default feature set is empty. The features `encoding`, `serialize`,
  `serde-types`, `async-tokio`, `arbitrary`, `document-features`, `escape-html`,
  and `overlapped-lists` stay off. `encoding` pulls `encoding_rs` 0.8.42, under
  `(Apache-2.0 OR MIT) AND BSD-3-Clause`, with a build script, and four more
  packages: `simdutf8`, `core_detect`, `multiversion_no_op`, and `scopeguard`.
  S3 sends UTF-8 alone, so the reader has no use for the feature.
- The reader refuses a `DOCTYPE`. The crate does not read entity definitions and
  does not expand an entity. It gives each reference to the caller, and the
  caller accepts the five predefined entities and character references alone.
  The crate has no depth limit, so the caller refuses a body whose elements are
  deeper than 32 levels.
- The graph holds 2 packages under 2 distinct names on the host target:
  `quick-xml` 0.42.0 and `memchr` 2.8.3, measured with
  `cargo tree -p quick-xml -e normal,build`, which reaches the crate through the
  default set of `ostrya-cli`. The subtree of `quick-xml` in
  `cargo tree --all-features -p ostrya-remote -e normal,build` holds the same 2.
  With `--target all` it holds the same 2. `cargo metadata --format-version 1
  --all-features` counts the same 2 for the closure.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- No package in the graph carries a build script.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": `quick-xml` states `MIT`, and `memchr` states
  `Unlicense OR MIT`.
- The highest minimum supported Rust version in the graph is 1.86, stated by
  `quick-xml`. `memchr` states 1.61. The workspace pins 1.97.1, so the
  requirement holds.
- `quick-xml` sets `#![forbid(unsafe_code)]`. `memchr` holds `unsafe` code for
  its SIMD paths, and it was already in the graph.
- One package enters `Cargo.lock` with it: `quick-xml` 0.42.0. `memchr` 2.8.3
  was already in the graph through `nom`, `pgp`, `serde_json`, and
  `buffer-redux`. The lock file also gains the entry `quick-xml` in the
  dependency list of `ostrya-remote`.
- The reader is in the binary of `ostrya-cli`, which turns on the feature `s3`
  in its default set. In a test program, the reader of the S3 listing and the S3
  error costs 45,528 bytes of a stripped release binary. The feature `s3` costs
  1,913,088 bytes of the stripped `target/release/ostrya`, the binary
  `cargo build --release -p ostrya-cli` writes with its default feature set,
  which holds `s3`. Two builds of one tree under one toolchain are compared. The
  second build takes the default set without `s3`:
  `--no-default-features --features
  smol,spki,gpg,receive,push,serve,send,lzma-static`. `cargo tree -p
  ostrya-cli -i quick-xml` with these features reaches no `quick-xml` package.
  The first binary measures 27,338,648 bytes and the second 25,425,560. A
  rebuild of the first tree gives the same byte count. The cost covers each part
  of the S3 support: the signer, the XML reader, the bucket client, the pull,
  the push, the writer lock, and the commands.

## Authorized: the `serde` and `serde_json` crates

`serde` 1.0.230 and `serde_json` 1.0.154 are authorized for `crates/ostrya`, as
optional dependencies behind the feature `oci`. They read the JSON text of an
OCI image configuration in `crates/ostrya/src/oci.rs`. The text has at most 1
MiB and is in memory. The types that implement `Deserialize` are private, and no
type of the two crates is in the public API.

`serde_json` 1.0.154 is also authorized for `crates/ostrya-container`, as a
regular dependency with the default feature set. It reads the JSON array of the
option `--entrypoint` in `crates/ostrya-container/src/args.rs`, and it writes
the JSON array of the Podman option `--entrypoint` in
`crates/ostrya-container/src/argv.rs`. That manifest does not name `serde`.

Each term below is measured on the resolved dependency graph.

- License `MIT OR Apache-2.0` for both crates.
- Both crates take the default feature set, which is `std`. `serde` also takes
  the feature `derive`, for the private types of the parser. `ostrya` does not
  turn on the features `alloc`, `rc`, and `unstable` of `serde`, or the features
  `alloc`, `arbitrary_precision`, `float_roundtrip`, `preserve_order`,
  `raw_value`, and `unbounded_depth` of `serde_json`. In a build with the
  feature `verify-gpg`, `alloc` is on for both crates, because `elliptic-curve`,
  which `pgp` reaches through `cx448`, turns on `serde_json/alloc`.
- The graph of the two crates holds 11 packages under 11 distinct names: `serde`
  1.0.230, `serde_core` 1.0.230, `serde_derive` 1.0.230, `serde_json` 1.0.154,
  `itoa` 1.0.19, `memchr` 2.8.3, `zmij` 1.0.23, `proc-macro2` 1.0.107, `quote`
  1.0.47, `syn` 3.0.10, and `unicode-ident` 1.0.27. The subtrees of the two
  crates in `cargo tree -p ostrya
  --no-default-features --features smol,oci -e normal,build` hold these 11 on
  the host target. `cargo tree -p serde -p serde_json -e normal,build
  --target all` and the closure of `cargo metadata --format-version 1
  --all-features` hold the same 11.
- The feature `oci` adds 6 packages to a build of `ostrya` with a runtime
  feature alone: `serde`, `serde_core`, `serde_derive`, `serde_json`, `memchr`,
  and `zmij`. The other 5 are in each build. The build with `smol` goes from 170
  to 176 packages, and with `--target all` from 182 to 188. The build with
  `tokio` goes from 154 to 160, and with `--target all` from 164 to 170. In a
  build with `s3`, `memchr` is present, and `oci` adds the other 5. In a build
  with `verify-gpg`, `oci` adds `serde_derive` alone, and with `--target all` it
  adds no package. A build with the default features holds neither `serde` nor
  `serde_json`.
- No package in the graph declares a `links` key, and no package name in it ends
  in `-sys`.
- Six packages carry a build script: `serde`, `serde_core`, `serde_json`,
  `proc-macro2`, `quote`, and `zmij`.
- Every license in the graph is permissive by the rule in "Requirement:
  permissive licenses only": 8 packages state `MIT OR Apache-2.0`, `memchr`
  states `Unlicense OR MIT`, `zmij` states `MIT`, and `unicode-ident` states
  `(MIT OR Apache-2.0) AND Unicode-3.0`.
- The highest minimum supported Rust version in the graph is 1.71, stated by 9
  of the packages. `itoa` states 1.68, and `memchr` states 1.61. The workspace
  pins 1.97.1, so the requirement holds.
- 9 of the 11 packages hold `unsafe` code. `serde_derive` and `quote` hold none.
- No package enters `Cargo.lock` with the two crates. `pgp` takes `serde_json`
  through `cx448` and `elliptic-curve`. The dependency list of `ostrya` gains
  the entries `serde` and `serde_json`.
- The parser is in the binary of `ostrya-cli`, which turns on the feature `oci`
  in its default set. The feature adds `serde_derive` to the host graph of
  `ostrya-cli`, which goes from 343 to 344 packages. The graph of
  `cargo tree -p ostrya-cli -e normal,build --target all` holds 361 packages
  with and without the feature. In a build of `ostrya-cli` with `smol` alone,
  `oci` adds the 6 packages of the item above, and the graph goes from 192
  to 198.
- The feature `oci` costs 148,480 bytes of the stripped `target/release/ostrya`,
  the binary `cargo build --release -p ostrya-cli --bin ostrya` writes with its
  default feature set, which holds `oci`. The profile `release` does not strip
  the binary, so `strip` of GNU Binutils 2.46 strips a copy of each binary with
  no option. Two builds of one tree under Rust 1.97.1 on `x86_64` Linux are
  compared. The second build takes the default set without `oci`:
  `--no-default-features --features
  smol,spki,gpg,receive,push,serve,send,s3,lzma-static`. `cargo tree -p
  ostrya-cli -i serde_derive` with these features reaches no `serde_derive`
  package. The first binary measures 29,458,688 bytes and the second 29,310,208.
  A rebuild of the first tree gives the same byte count. The cost covers the
  parser, the writer of the OCI config commit, and the option with its help.
- `ostrya-guide` also turns on the feature `oci`, for its doctests.
  `ostrya-container` turns it on for the image configuration of a commit.
- The feature `oci` and `serde_json` add 6 packages to a build of
  `ostrya-container`: `serde`, `serde_core`, `serde_derive`, `serde_json`,
  `memchr`, and `zmij`. The graph of
  `cargo tree -p ostrya-container -e normal,build` holds 192 packages, and the
  graph of `ostrya-mountd`, which the launcher takes, holds 185. The seventh
  package is `ostrya-container`. With `tokio` in place of `smol`, the two graphs
  hold 176 and 169 packages. With `--target all`, they hold 206 and 199 packages
  with `smol`, and 190 and 183 with `tokio`.
- `ostrya-container` adds no external package to `Cargo.lock`. Its dependency
  list there is `clap`, `ostrya`, `ostrya-mount`, `ostrya-mountd`, `ostrya-rt`,
  `ostrya-sys`, `rustix`, and `serde_json`.
- `ostrya-container` takes `rustix` 1 with the features `std`, `event`, `fs`,
  `mount`, and `process`. `event` gives the poll of standard error before the
  launcher writes an error text, and the poll that waits for the end of the
  probe of Podman. `process` gives the effective user id, and the pidfd and the
  signal of the probe. The dev-dependencies name `rustix` with the feature
  `net`, for a socket in the tests. `ostrya-mountd` takes `event` and `process`,
  and `ostrya-mount` takes `net`, so the three features add no package to the
  graph.
