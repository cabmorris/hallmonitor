#!/usr/bin/env bash
# Fails if the demo imports the library's internal packages, or replaces the
# published library with a local copy. Go allows the first, because the demo's
# path is inside the library's.
set -euo pipefail
cd "$(dirname "$0")"

imports="$(go list -f '{{join .Imports "\n"}}
{{join .TestImports "\n"}}
{{join .XTestImports "\n"}}' ./...)"
if grep '^github.com/cabmorris/hallmonitor/internal' <<<"$imports"; then
  echo "the demo must import only the public package" >&2
  exit 1
fi
if [ "$(go list -m -f '{{if .Replace}}replaced{{end}}' github.com/cabmorris/hallmonitor)" = replaced ]; then
  echo "go.mod must not replace the library" >&2
  exit 1
fi
