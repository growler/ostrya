# Sign and verify {#guide-signing}

This page is for the operator who signs the commits of a repository and for the
operator of a host that verifies them. The procedures sign a commit with each
engine. They also sign a summary and a static delta with the `ed25519` engine.
Then they set the keys that a pull trusts: the public keys of a remote and a
trust group. The last procedure signs with an X.509 certificate chain.

## The engines {#guide-signing-engines}

A signature is in the detached metadata of its commit, so a signature does not
change the checksum of the commit. Ostrya has three signature engines:

- `ed25519`: Ed25519 keys as base64 text. A secret key is the 32-byte seed and
  the 32-byte public key. The `ostree` command has the same engine.
- `spki`: keys in the PKCS#8 and SubjectPublicKeyInfo forms of P-256, P-384,
  Ed25519, RSA, ML-DSA, and SLH-DSA. An spki signature can carry the X.509
  certificate chain of its key.
- `gpg`: OpenPGP keys. GnuPG makes the signature, and Ostrya verifies it with no
  GnuPG program.

The option [`--sign-type`](../man/ostrya-sign.1.md#ostrya-sign-1-opt-sign-type)
selects the engine of the keys after it. If the command line has no
`--sign-type`, each key uses the `ed25519` engine. See [Signing
details](../format/signing.md) for the signed data and the format of each
engine.

## Conditions {#guide-signing-conditions}

- The command `ostrya` is installed with its default features, which hold the
  `spki` and `gpg` engines. See [Features of the
  command](../intro/install.md#intro-install-features).
- The commands `openssl`, `base64`, and `gpg` are installed.
- The working directory is empty. Run each command of this page in it.

The checksums, the dates, the key fingerprints, and the paths in your output are
different from the output on this page. The page shows no output of `openssl`
and `gpg`.

## Make a repository and the keys {#guide-signing-keys}

1. Make a repository in the mode `archive`, and commit a directory:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   372c6efba83aab148e6d917c4948991806021288f5cfc69172063d03b407c254
   ```

2. Make an Ed25519 key with `openssl`:

   ```sh
   openssl genpkey -algorithm ed25519 -out ed25519.pem
   ```

3. Write the key in the form of the `ed25519` engine. The last 32 bytes of the
   DER form of the secret key are the seed. The last 32 bytes of the DER form of
   the public key are the public key:

   ```sh
   openssl pkey -in ed25519.pem -outform DER | tail -c 32 > seed.bin
   openssl pkey -in ed25519.pem -pubout -outform DER | tail -c 32 > public.bin
   cat seed.bin public.bin | base64 -w0 > ed25519.secret
   base64 -w0 public.bin > ed25519.pub
   ```

4. Make a P-256 key for the `spki` engine, and write its public key:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out spki.pem
   openssl pkey -in spki.pem -pubout -out spki.pub
   ```

Keep each secret key file away from the hosts that only verify.

## Sign and verify a commit {#guide-signing-commit}

1. Sign the commit with the Ed25519 key and with the P-256 key. The commands
   print nothing:

   ```sh
   ostrya sign --repo=repo exampleos/stable --keys-file=ed25519.secret
   ostrya sign --repo=repo exampleos/stable --sign-type=spki --keys-file=spki.pem
   ```

2. Verify the Ed25519 signature:

   ```sh
   ostrya sign --repo=repo exampleos/stable --verify --keys-file=ed25519.pub
   ```

   ```text
   signature 1: good
   verification OK
   ```

3. Verify the signatures of the two engines in one run:

   ```sh
   ostrya sign --repo=repo exampleos/stable --verify --sign-type=ed25519 --keys-file=ed25519.pub --sign-type=spki --keys-file=spki.pub
   ```

   ```text
   ed25519:
   signature 1: good
   verification OK
   spki:
   signature 1: good
   verification OK
   ```

With `--verify` and no key, `ostrya sign` reads the key directories
`/etc/ostree` and `/usr/share/ostree`. See
[`--keys-dir`](../man/ostrya-sign.1.md#ostrya-sign-1-opt-keys-dir). `ostrya
commit` can also sign the new commit. See
[`--sign`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-sign).

## Sign with GPG {#guide-signing-gpg}

GnuPG keeps the secret key in a GnuPG home directory. This procedure makes a new
home in the working directory, so it does not change your own GnuPG home.

1. Make a GnuPG home and a signing key in it:

   ```sh
   mkdir -m 700 gnupg
   gpg --homedir gnupg --batch --passphrase '' --quick-gen-key 'Example Release <release@example.com>' ed25519 sign never
   ```

2. Sign the commit. The last operand selects the key by the email address of its
   user ID:

   ```sh
   ostrya sign --repo=repo exampleos/stable --sign-type=gpg --gpg-homedir=gnupg release@example.com
   ```

3. Export the public key, and verify the signature with it:

   ```sh
   gpg --homedir gnupg --export release@example.com > release.gpg
   ostrya sign --repo=repo exampleos/stable --verify --sign-type=gpg --keys-file=release.gpg
   ```

   ```text
   signature 1: good key 467061656004DC7426BC214D9E2ADA439C09D661 (Example Release <release@example.com>)
   verification OK
   ```

4. Stop the GnuPG agent of the new home:

   ```sh
   gpgconf --homedir gnupg --kill gpg-agent
   ```

## Sign the summary {#guide-signing-summary}

The file `summary.sig` holds the signatures of the summary. A client that checks
them knows that the list of refs comes from the key holder.

1. Write the summary and sign it with the Ed25519 key:

   ```sh
   ostrya summary --repo=repo -u --keys-file=ed25519.secret
   ```

2. Verify the signature of the summary:

   ```sh
   ostrya summary --repo=repo --verify --keys-file=ed25519.pub
   ```

   ```text
   signature 1: good
   verification OK
   ```

See [ostrya-summary(1)](../man/ostrya-summary.1.md).

## Sign a static delta {#guide-signing-delta}

1. Commit a second build, and sign it:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   ostrya sign --repo=repo exampleos/stable --keys-file=ed25519.secret
   ```

   ```text
   d4b7f3e48a6bd3d3f5a38bf944e2b5cc22090524b016999aa2e72cb3baad3bda
   ```

2. Generate a signed static delta from the parent commit to the new commit:

   ```sh
   ostrya static-delta --repo=repo generate --keys-file=ed25519.secret exampleos/stable
   ```

   ```text
   Generating static delta:
     From: 372c6efba83aab148e6d917c4948991806021288f5cfc69172063d03b407c254
     To:   d4b7f3e48a6bd3d3f5a38bf944e2b5cc22090524b016999aa2e72cb3baad3bda
   ```

3. List the static deltas, and verify the signature of the delta:

   ```sh
   ostrya static-delta --repo=repo list
   ostrya static-delta --repo=repo verify --keys-file=ed25519.pub $(ostrya static-delta --repo=repo list)
   ```

   ```text
   372c6efba83aab148e6d917c4948991806021288f5cfc69172063d03b407c254-d4b7f3e48a6bd3d3f5a38bf944e2b5cc22090524b016999aa2e72cb3baad3bda
   Verification OK
   ```

See [ostrya-static-delta(1)](../man/ostrya-static-delta.1.md).

## Sign with a key group {#guide-signing-key-groups}

A key group [`[ex-ostrya key
"NAME"]`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ex-ostrya-key-name)
of `config` names one signing key. The config key
[`sign-summary`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-sign-summary)
of `[ex-ostrya server]` names the key groups that sign these summaries:

- each summary that a push writes again;
- each summary that a command writes again under the config key
  [`auto-update-summary`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-auto-update-summary).

`ostrya summary -u` does not read `sign-summary`. It signs only with the keys of
its command line. The config key
[`sign`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-sign)
of a client group names more key groups. These key groups sign the new commits
of a push and the commits that the server makes.

1. Make the key group `release` with the Ed25519 key. A relative path is
   relative to the repository root, so give an absolute path:

   ```sh
   ostrya config --repo=repo --group='ex-ostrya key "release"' set type ed25519
   ostrya config --repo=repo --group='ex-ostrya key "release"' set secret-key-file "$PWD/ed25519.secret"
   ```

2. Sign each summary with the group. Also write the summary again after each
   change of a ref:

   ```sh
   ostrya config --repo=repo --group='ex-ostrya server' set sign-summary release
   ostrya config --repo=repo set core.auto-update-summary true
   ```

3. Commit to a new ref, `exampleos/testing`. Do not sign this commit:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/testing --subject='Test 1' rootfs
   ```

   ```text
   fa6f43b85329a55548feccd1a3e592f9d99a7c4a9bf4ae50b10d9a83a88026d6
   ```

4. Verify the signature of the new summary:

   ```sh
   ostrya summary --repo=repo --verify --keys-file=ed25519.pub
   ```

   ```text
   signature 1: good
   verification OK
   ```

See [Signing key
keys](../man/ostrya-config.1.md#ostrya-config-1-signing-key-keys) for the keys
of each key type.

## Trust public keys for a remote {#guide-signing-remote}

The config keys of a remote set the signatures that a pull from the remote
requires. The config key
[`sign-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify)
selects the engines. The config keys
[`verification-ENGINE-key`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-verification-engine-key)
and
[`verification-ENGINE-file`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-verification-engine-file)
hold the trusted public keys.

1. Make a second repository, and add the first repository as the remote
   `origin`. The remote trusts the Ed25519 public key and checks no GPG
   signature:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ostrya remote add --repo=client --no-gpg-verify --sign-verify=ed25519=inline:$(cat ed25519.pub) origin file://$PWD/repo
   ostrya config --repo=client --group='remote "origin"' get sign-verify
   ```

   ```text
   ed25519
   ```

2. Pull the signed ref:

   ```sh
   ostrya pull --repo=client origin exampleos/stable
   ```

   ```text
   4 metadata, 2 content objects imported; 11 bytes content written
   ```

3. Pull the ref with no signature. The pull refuses the commit and writes no
   ref:

   ```sh
   ostrya pull --repo=client origin exampleos/testing
   ```

   ```text
   error: signature: commit fa6f43b85329a55548feccd1a3e592f9d99a7c4a9bf4ae50b10d9a83a88026d6: sign-api verification is enabled, but it carries no signature
   ```

See [Verification](../man/ostrya-config.1.md#ostrya-config-1-verification) for
each config key of the check, and
[`--sign-verify`](../man/ostrya-remote.1.md#ostrya-remote-1-add-opt-sign-verify)
for the forms of a key.

## Trust a key set with a trust group {#guide-signing-trust-groups}

A trust group [`[ex-ostrya trust
"NAME"]`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ex-ostrya-trust-name)
is a named set of trusted keys. In a transfer with a trust group, only the keys
of the group check the commits. Ostrya then reads no system key store. These
transfers use a trust group:

- a pull from a remote with the config key
  [`trust`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-trust);
- `ostrya pull-local` with the option
  [`--trust`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-trust);
- a push to a server whose client group has
  [`verify=trust:NAME`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-verify);
- `ostrya receive --one-way` with the option
  [`--trust`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-trust).

1. Make a third repository, and write the trust group `release` with the Ed25519
   public key:

   ```sh
   ostrya init --repo=host --mode=bare-user
   ostrya config --repo=host --group='ex-ostrya trust "release"' set sign-verify ed25519
   ostrya config --repo=host --group='ex-ostrya trust "release"' set verification-ed25519-key $(cat ed25519.pub)
   ```

2. Pull the signed ref from the repository `repo` with the trust group:

   ```sh
   ostrya pull-local --repo=host --trust=release repo exampleos/stable
   ```

   ```text
   4 metadata, 2 content objects imported; 11 bytes content written
   ```

3. Pull the ref with no signature. The trust group refuses the commit:

   ```sh
   ostrya pull-local --repo=host --trust=release repo exampleos/testing
   ```

   ```text
   error: signature: commit fa6f43b85329a55548feccd1a3e592f9d99a7c4a9bf4ae50b10d9a83a88026d6: sign-api verification is enabled, but it carries no signature
   ```

See [Trust keys](../man/ostrya-config.1.md#ostrya-config-1-trust-keys) for the
keys of a trust group.

## Sign with an X.509 certificate chain {#guide-signing-x509}

An spki signature can carry the certificate chain of its key. Then a verifier
can trust a certificate authority in place of each key. The [path
check](../format/extensions/x509-chains.md#the-path-check) refuses a certificate
signature with SHA-1, so give `-sha256` to `openssl`.

1. Write the file `x509.cnf` with the extensions of the two certificates:

   ```text
   [req]
   distinguished_name=dn
   [dn]
   [ca]
   basicConstraints=critical,CA:TRUE
   keyUsage=critical,keyCertSign,cRLSign
   [leaf]
   basicConstraints=critical,CA:FALSE
   keyUsage=critical,digitalSignature
   extendedKeyUsage=codeSigning
   subjectAltName=URI:https://build.example.com/release
   ```

2. Make the key and the certificate of the certificate authority:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
   openssl req -x509 -new -sha256 -key ca.key -subj /CN=Example-CA -days 3650 -config x509.cnf -extensions ca -out ca.pem
   ```

3. Make the signing key and its certificate:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.key
   openssl req -new -sha256 -key leaf.key -subj /CN=release -config x509.cnf -out leaf.csr
   openssl x509 -req -sha256 -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile x509.cnf -extensions leaf -out leaf.pem
   ```

4. Sign the commit of `exampleos/testing`, and attach the chain:

   ```sh
   ostrya sign --repo=repo exampleos/testing --sign-type=spki --keys-file=leaf.key --x509-chain=leaf.pem
   ```

5. Verify the signature with the certificate authority and the identity of the
   signer:

   ```sh
   ostrya sign --repo=repo exampleos/testing --verify --sign-type=spki --x509-ca-file=ca.pem --x509-identity=uri:https://build.example.com/release
   ```

   ```text
   signature 1: good
   verification OK
   ```

6. Verify with a different identity. The certificate does not match it:

   ```sh
   ostrya sign --repo=repo exampleos/testing --verify --sign-type=spki --x509-ca-file=ca.pem --x509-identity=uri:https://other.example.com/
   ```

   ```text
   signature 1: no public key
     certificate "CN=release" matches no identity of the verifier
   verification FAILED
   ```

A remote and a trust group trust a certificate authority with the config key
[`verification-spki-ca-file`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-verification-spki-ca-file).

A certificate revocation list (CRL) names the revoked certificates of an issuer.
The option [`--x509-crl`](../man/ostrya-sign.1.md#ostrya-sign-1-opt-x509-crl) of
`ostrya sign` attaches the CRLs of a file to the spki signatures. A verifier
refuses a chain with a certificate that a CRL of the check revokes.

The config key
[`verification-spki-crl-file`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-verification-spki-crl-file)
gives more CRLs to a remote or a trust group. The config key
[`verification-spki-revocation`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-verification-spki-revocation)
sets whether each certificate must have a current CRL. See [X.509
chains](../format/extensions/x509-chains.md) for the path check and the
revocation lists.

## What a pull verifies {#guide-signing-pull}

A pull from a remote checks the signatures that the config keys of the remote
turn on:

- The commit of each ref that the pull fetches.
- Each parent commit that the depth of the pull takes.
- Each commit of a chain of static deltas.
- The summary, if the pull reads the summary and a check of the summary is on.
  [`gpg-verify-summary`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-gpg-verify-summary)
  turns on the GPG check, and
  [`sign-verify-summary`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify-summary)
  selects the engines of the other check. A pull whose operands all name a
  commit by its checksum reads no summary.

A commit that fails the check stops the pull, and the pull writes no ref for it.
A pull checks no signature of an
[attachment](../format/extensions/related-commits.md#attachments), unless the
attachment is also a commit of this list. `ostrya pull-local` checks signatures
only with
[`--remote`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-remote), with
`--trust`, or with a switch that turns a check on. See
[Verification](../man/ostrya-config.1.md#ostrya-config-1-verification).

## Result {#guide-signing-result}

The repository `repo` holds two signed commits at `exampleos/stable`, a signed
summary, and a signed static delta. The commit of `exampleos/testing` has an
X.509 signature. The repositories `client` and `host` each hold the signed
commit. Their pulls refused the commit with no signature.

## Reference {#guide-signing-reference}

- [ostrya-sign(1)](../man/ostrya-sign.1.md): the signature and the verification
  of a commit, the key directories, and the X.509 options.
- [ostrya-summary(1)](../man/ostrya-summary.1.md) and
  [ostrya-static-delta(1)](../man/ostrya-static-delta.1.md): the signature of
  the summary and of a static delta.
- [Verification](../man/ostrya-config.1.md#ostrya-config-1-verification), [Trust
  keys](../man/ostrya-config.1.md#ostrya-config-1-trust-keys), and [Signing key
  keys](../man/ostrya-config.1.md#ostrya-config-1-signing-key-keys): the keys of
  a remote, of a trust group, and of a key group.
- [Signing details](../format/signing.md): the signed data and the format of
  each engine.
- [X.509 chains](../format/extensions/x509-chains.md): the chains, the path
  check, and the revocation of a key.
