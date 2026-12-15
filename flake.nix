{
  description = "ostrya — a pure-Rust async reimplementation of the ostree repository format";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      rust-overlay,
      ...
    }:
    let
      overlays.default = import ./nix/overlay.nix;
    in
    # Linux, and macOS on Apple silicon. Nixpkgs 26.11 does not support
    # x86_64-darwin. The package `ostrya-mountd` and the NixOS modules are for
    # Linux alone. On macOS the shell has no `ostree` binary, so the
    # conformance and interop tests that drive it skip.
    flake-utils.lib.eachSystem
      [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ]
      (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [
              (import rust-overlay)
              overlays.default
            ];
          };
          inherit (pkgs) lib;

          rustExtensions.extensions = [
            "rust-analyzer"
            "rustfmt"
            "clippy"
            "rust-src"
          ];

          # The portable crates are checked for macOS and Windows, and the rlib
          # of `ostrya-fetch` is built for them. The toolchain carries the
          # standard library of each of those targets, so `cargo check
          # --target` and `cargo build --lib --target` need no other setup,
          # except the import-library tool of the Windows build below.
          rustExtensions.targets = [
            "x86_64-pc-windows-gnu"
            "x86_64-apple-darwin"
            "aarch64-apple-darwin"
          ];

          # The binaries the test suite and the CI guards run. Each test that
          # needs one of these skips where it is absent, so the shell carries
          # them to run the whole suite rather than a subset.
          devPackages =
            with pkgs;
            [
              # `gpg` signs a commit, `gpgv` checks a signature against a
              # keyring, and `gpgconf` shuts an agent down between tests.
              gnupg

              # The cross-check in `crates/ostrya/tests/sign_spki.rs` signs
              # with `openssl` and verifies with Ostrya, and the other way
              # round.
              openssl

              # The license and PCRE2 guards in `.github/workflows/ci.yml` read
              # the `cargo metadata` JSON with jq.
              jq
            ]
            # These packages build for Linux alone.
            ++ lib.optionals stdenv.hostPlatform.isLinux [
              # The reference the conformance and interop tests drive as a
              # black box. `getBin` selects the binary output, so libostree's
              # headers and its `.pc` file stay out of the shell.
              (lib.getBin ostree)

              # `setfattr` and `getfattr` for the xattr tests.
              attr

              # The fsync-ordering assertions in
              # `crates/ostrya-cli/tests/cli.rs` read an `strace` log.
              strace

              # `unshare` for the tests that want uid 0 in a user namespace.
              util-linux
            ];

          mkDevShell =
            toolchain:
            pkgs.mkShell {
              packages = [ toolchain ] ++ devPackages;
              # The Windows build of `ostrya-fetch` compiles `raw-dylib` import
              # libraries for `getrandom` and `windows-sys`, and rustc needs an
              # import-library tool for them. This names `llvm-dlltool` by its
              # store path, so no other LLVM binary enters the PATH.
              CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = "-C dlltool=${lib.getBin pkgs.llvmPackages.llvm}/bin/llvm-dlltool";
              shellHook = ''
                export RUST_BACKTRACE=1
              '';
            };
        in
        {
          packages = {
            inherit (pkgs) ostrya;
            default = pkgs.ostrya;
          }
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            inherit (pkgs) ostrya-mountd;
          };

          # default pins the version CI enforces, which is the workspace's
          # `rust-version`. stable and nightly are there when you need them.
          devShells = {
            default = mkDevShell (pkgs.rust-bin.stable."1.97.1".default.override rustExtensions);
            stable = mkDevShell (pkgs.rust-bin.stable.latest.default.override rustExtensions);
            nightly = mkDevShell (
              pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.default.override rustExtensions)
            );
          };

          formatter = pkgs.nixfmt-rfc-style;
        }
      )
    // {
      inherit overlays;

      # Each item of `services.ostrya-serve.instances` runs one `ostrya serve`
      # process. `services.ostrya-mountd` runs the socket-activated mount
      # daemon. The packages default to those of this flake. `default` imports
      # the two modules.
      nixosModules = {
        ostrya-serve = import ./nix/module.nix { inherit self; };
        ostrya-mountd = import ./nix/mountd-module.nix { inherit self; };
        default = {
          imports = [
            self.nixosModules.ostrya-serve
            self.nixosModules.ostrya-mountd
          ];
        };
      };
    };
}
