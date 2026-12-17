#!/usr/bin/env bash
# Print the release notes of one version: its section of CHANGELOG.md, without
# the heading. Each list item is put on one line, because a GitHub release
# shows each line break of its notes.
# Usage: notes.sh <version> <CHANGELOG.md>
set -euo pipefail

version="$1"
changelog="$2"

awk -v head="## [${version}]" '
  index($0, head) == 1 { found = 1; next }
  !found { next }
  /^## \[/ { exit }
  /^  [^ ]/ && item != "" { sub(/^ +/, ""); item = item " " $0; next }
  {
    if (item != "") { print item; item = "" }
    if (/^- /) { item = $0 } else { print }
  }
  END {
    if (item != "") print item
    if (!found) {
      print "no section " head " in " FILENAME > "/dev/stderr"
      exit 1
    }
  }
' "$changelog"
