#!/bin/sh
# Run from the repository or extracted release root.
set -eu
bin=${1:-./constellation-verifier}
check() {
  expected=$1
  shift
  code=0
  "$bin" "$@" || code=$?
  if [ "$code" != "$expected" ]; then
    echo "Expected exit $expected, received $code" >&2
    exit 1
  fi
}
file=examples/export/records.ndjson
anchors=examples/trust/anchors.txt
check 0 log -file "$file" -anchors "$anchors"
check 1 log -file examples/altered.jsonl -anchors "$anchors"
check 7 log -file "$file" -anchors examples/trust/prefix.txt
check 7 log -file "$file"
check 0 package -dir examples/export -key examples/trust/signer.pem -key-id example -anchors "$anchors"
check 7 package -dir examples/export -key examples/trust/signer.pem -key-id example
check 7 package -dir examples/export -key examples/trust/signer.pem -key-id example -anchors examples/export/witness.txt
echo "All example verdicts matched."
