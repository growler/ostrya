# Install {#intro-install}

This page is for the operator who installs the `ostrya` command and the mount
daemon `ostrya-mountd`. It gives the Homebrew formula, the files of a GitHub
release, the build with Cargo, the features of the command, the Nix packages and
the NixOS modules, the Debian packages, and the man pages.

## Conditions {#intro-install-conditions}

- A Linux host, or a macOS host with macOS 15.4 or later. On macOS, the tests
  run on Apple silicon. On macOS, `ostrya-mountd` and `mount.ostrya` build.
  `ostrya-mountd` writes `ostrya-mountd: this program runs on Linux alone` to
  standard error and exits with the status 1. `mount.ostrya` writes
  `mount.ostrya: this program runs on Linux alone` to standard error and exits
  with the status 1. The Debian packages cover Linux on `x86_64` and `aarch64`
  alone. The Nix flake covers Linux on `x86_64` and `aarch64`, and macOS on
  Apple silicon. On macOS, the flake gives the package `ostrya` alone.
- For a build from source:
  - Rust 1.97.1 or later, from the stable channel.
  - A C compiler. A build with the default features compiles liblzma and PCRE2
    from their sources.
  - The source tree of Ostrya, from <https://github.com/growler/ostrya>.

## Homebrew {#intro-install-homebrew}

The [Homebrew](https://brew.sh/) formula `ostrya` of the tap `growler/tap`
installs the command on macOS with Apple silicon. Homebrew installs only from a
tap that you trust. First, trust the tap. Then install the formula:

```sh
brew trust growler/tap
brew install growler/tap/ostrya
```

The formula installs the command `ostrya` from the archive
`ostrya-darwin-arm64.tar.gz` of the GitHub release, and the man pages of
sections 1 and 5. The formula needs macOS 15, and the command needs macOS 15.4
or later. The formula also installs GnuPG, which the feature `gpg` uses to make
a GPG signature. The option `--without-gnupg` does not install GnuPG.

## Files of a GitHub release {#intro-install-release}

Each [release](https://github.com/growler/ostrya/releases) has these files:

`ostrya-darwin-arm64.tar.gz`
:  The command `ostrya` for macOS on Apple silicon, the man pages of sections 1
   and 5 in `man/`, and the license.

`ostrya_VERSION~ubuntu24.04_amd64.deb`
:  The Debian package `ostrya` for Ubuntu 24.04 on `x86_64`.

`ostrya-mountd_VERSION~ubuntu24.04_amd64.deb`
:  The Debian package `ostrya-mountd` for Ubuntu 24.04 on `x86_64`.

`SHA256SUMS`
:  The SHA-256 checksum of each file.

[Debian packages](#intro-install-debian) gives the content of each package. To
install a package, download the package and `SHA256SUMS` into one directory.
Then check the checksum and install the package with apt:

```sh
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./ostrya_0.22.0~ubuntu24.04_amd64.deb
```

## Build with Cargo {#intro-install-cargo}

1. In the root of the source tree, build and install the command:

   ```sh
   cargo install --locked --path crates/ostrya-cli
   ```

   `--locked` builds with the dependency versions of `Cargo.lock`. Cargo puts
   the binary `ostrya` in `~/.cargo/bin`. The option `--root DIR` puts it in
   `DIR/bin`.

2. Make sure that the binary runs:

   ```sh
   ostrya --version
   ```

   ```text
   ostrya 0.22.0
   ```

## Features of the command {#intro-install-features}

The crate `ostrya-cli` gives the command `ostrya`. Its default features are all
the features below other than `tokio`. The Cargo options `--no-default-features`
and `--features` select a different set.

- `smol`: the async runtime `smol`.
- `tokio`: the async runtime `tokio`, in place of `smol`.
- `spki`: the spki signing engine, and the X.509 certificate chains of a
  signature.
- `gpg`: GPG signing through the `gpg` command, and GPG verification.
- `receive`: `ostrya receive`, the server side of a push over ssh.
- `push`: the client side of a push, for `ostrya push` and `ostrya push-tree`.
- `serve`: `ostrya serve`, the HTTP server of a repository.
- `send`: `ostrya send`, the server side of a pull over ssh. `send --one-way`
  also needs `push`.
- `s3`: the pull from and the push to a bucket repository at an `s3://` address.
  It also gives `ostrya remote init`, `ostrya remote fsck`, and `ostrya remote
  prune`.
- `oci`: `ostrya commit --oci-config`, which attaches an OCI image configuration
  to a commit.
- `lzma-static`: liblzma, for xz in static deltas, compiled from source and
  linked statically.

## Libraries that the binary links {#intro-install-libraries}

On Linux, the binary of a build with the default features links only `libc`,
`libm`, and `libgcc_s` at run time. On macOS, it links only `libSystem.B.dylib`,
`Security.framework`, and `CoreFoundation.framework`. The command reads the
trust store of macOS through the two frameworks.

- liblzma gives xz in static deltas. The feature `lzma-static` compiles it from
  source and links it statically. Without the feature, the binary links the
  liblzma of the system.
- PCRE2 compiles the expression of [`commit
  --tar-pathname-filter`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-tar-pathname-filter).
  The Cargo configuration of the source tree compiles PCRE2 from source and
  links it statically, also for `cargo install --path`.
- The feature `gpg` signs with the `gpg` command of GnuPG, so a GPG signature
  needs GnuPG at run time. GPG verification occurs in the process and needs no
  GnuPG.

## Nix packages {#intro-install-nix}

The flake of the source tree gives two packages:

- `ostrya`: the command `ostrya` and its man pages of sections 1 and 5.
- `ostrya-mountd`: the mount daemon `ostrya-mountd` and the mount helper
  `mount.ostrya`. It also holds the systemd units of the daemon, the sysusers.d
  file of the group `ostrya-mount`, and the man pages of section 8.

To build the command, run this in the root of the source tree:

```sh
nix build .#ostrya
```

The result is `./result/bin/ostrya`. On Linux, the command
`nix build .#ostrya-mountd` builds the second package.

The overlay `overlays.default` of the flake adds the two packages to `pkgs`, so
another flake can use `pkgs.ostrya` and `pkgs.ostrya-mountd`.

## NixOS modules {#intro-install-nixos}

The flake gives the NixOS module `nixosModules.default`. It imports the two
modules `nixosModules.ostrya-serve` and `nixosModules.ostrya-mountd`, which are
also available alone.

### The HTTP server {#intro-install-nixos-serve}

Each item of `services.ostrya-serve.instances` runs one `ostrya serve` process
as the systemd unit `ostrya-serve-<name>.service`. If an option of an instance
has no value, the unit adds no flag for it. Then the key of `[ex-ostrya server]`
in the repository config applies. The option `listen` gives `127.0.0.1:8080` by
default. An empty list gives no `--listen` flag. The client groups, the trust
groups, and the key groups are in the repository config.

Two instances can serve one repository. The example below serves plain HTTP on
port 80 and HTTPS on port 443. The keys of `[ex-ostrya server]` apply to the two
instances, so the TLS files are options of the `https` instance.

```nix
services.ostrya-serve.instances =
  let
    common = {
      repo = "/srv/ostree/repo";
      user = "ostree";
      group = "ostree";
      openFirewall = true;
    };
  in
  {
    http = common // {
      listen = [ { address = "::"; port = 80; } ];
    };
    https = common // {
      listen = [ { address = "::"; port = 443; } ];
      tls.certFile = "/etc/ostrya/server.pem";
      tls.keyFile = "/etc/ostrya/server.key";
    };
  };
```

### The mount daemon {#intro-install-nixos-mountd}

The option `services.ostrya-mountd.enable` does these steps:

- It installs the units of the daemon and enables the socket unit.
- It creates the group `ostrya-mount`.
- It puts the package in `environment.systemPackages`, where mount(8) finds the
  helper.

The options `socketConfig` and `serviceConfig` add settings to the units. The
example below serves all connections with one process and lets the user `alice`
mount through the daemon:

```nix
services.ostrya-mountd = {
  enable = true;
  socketConfig.Accept = false;
};
users.users.alice.extraGroups = [ "ostrya-mount" ];
```

## Debian packages {#intro-install-debian}

The source tree has two Debian source packages, in `crates/ostrya-cli/debian`
and `crates/ostrya-mountd/debian`. Build each package in the directory that
holds its `debian` directory: `crates/ostrya-cli` or `crates/ostrya-mountd`. The
build uses the default features, so it needs a C compiler and a Rust toolchain.

The unit of `ostrya serve` is in `crates/ostrya-cli/systemd`, and the units of
the mount daemon are in `crates/ostrya-mountd/systemd`.

The package `ostrya` holds:

- the command `/usr/bin/ostrya`;
- the template unit `ostrya-serve@.service`;
- the sysusers.d file of the user `ostrya`;
- the man pages of sections 1 and 5.

The instance `ostrya-serve@NAME.service` runs `ostrya serve` as the user
`ostrya`, with the settings of the environment file
`/etc/ostrya/serve/NAME.conf`:

- `OSTRYA_REPO` gives the path of the repository;
- `OSTRYA_SERVE_ARGS` gives the other arguments of `ostrya serve`.

Two instances can serve the same repository, for example one with plain HTTP and
one with HTTPS. The package does not enable the unit. The package recommends
`gnupg`.

The package `ostrya-mountd` holds:

- the mount daemon `/usr/sbin/ostrya-mountd`;
- the mount helper `/usr/sbin/mount.ostrya`;
- the systemd units of the daemon: `ostrya-mountd.socket`,
  `ostrya-mountd.service`, and `ostrya-mountd@.service`;
- the sysusers.d file of the group `ostrya-mount`;
- the man pages of section 8.

The package does not enable the socket unit.

## Man pages {#intro-install-man}

The Homebrew formula, the Nix packages, and the Debian packages install the man
pages. The archive of a GitHub release holds them in `man/`. A build with Cargo
does not install them. The source tree holds them as roff files in
`crates/ostrya-cli/man/` and `crates/ostrya-mountd/man/`. After a build with
Cargo, copy them into a directory of the man path, for example
`/usr/local/share/man/man1` for the pages of section 1.

## Result {#intro-install-result}

The command `ostrya` is on the host and gives its version. The Homebrew formula,
a Nix package, or a Debian package also installs the man pages. To make a first
repository, see [Quick start](quick-start.md).

## Reference {#intro-install-reference}

- [ostrya(1)](../man/ostrya.1.md): the global options and the subcommands.
- [ostrya-serve(1)](../man/ostrya-serve.1.md): the options of the HTTP server.
- [ostrya-mountd(8)](../man/ostrya-mountd.8.md) and
  [mount.ostrya(8)](../man/mount.ostrya.8.md): the mount daemon and the mount
  helper.
- [Server keys](../man/ostrya-config.1.md#ostrya-config-1-server-keys) in
  `ostrya-config(1)`: the keys of `[ex-ostrya server]`.
