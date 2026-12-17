#!/usr/bin/env bash
# Print the Homebrew formula for ostrya.
# Usage: formula.sh <version> <SHA256SUMS file>
set -euo pipefail

version="$1"
sums="$2"
asset="ostrya-darwin-arm64.tar.gz"

sha="$(awk -v f="$asset" '$2 == f { print $1 }' "$sums")"
if [ -z "$sha" ]; then
  echo "no checksum for $asset in $sums" >&2
  exit 1
fi

cat <<EOF
class Ostrya < Formula
  desc "OSTree repository tool in pure Rust"
  homepage "https://github.com/growler/ostrya"
  url "https://github.com/growler/ostrya/releases/download/v${version}/${asset}"
  sha256 "${sha}"
  license "MIT"

  depends_on arch: :arm64
  depends_on macos: :sequoia
  depends_on "gnupg" => :recommended

  def install
    bin.install "ostrya"
    man1.install Dir["man/*.1"]
    man5.install Dir["man/*.5"]
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ostrya --version")
  end
end
EOF
