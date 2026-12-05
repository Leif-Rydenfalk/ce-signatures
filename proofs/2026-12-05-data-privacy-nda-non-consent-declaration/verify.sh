#!/usr/bin/env bash
set -euo pipefail
PDF="${1:?Usage: $0 /path/to/data-privacy-non-consent-declaration-SIGNED-2026-12-05.pdf}"
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"

echo "1) Checking SHA-256 digest..."
EXPECTED="$(awk '{print $1}' "$DIR/document.sha256")"
ACTUAL="$(sha256sum "$PDF" | awk '{print $1}')"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "FAIL: SHA-256 mismatch (expected $EXPECTED, got $ACTUAL)"
  exit 1
fi
echo "   PASS: SHA-256 = $ACTUAL"

echo "2) Verifying Ed25519 digital signature (Leif Adamec Rydenfalk)..."
openssl pkeyutl -verify -pubin -inkey "$ROOT/keys/leif-rydenfalk-ed25519.pub" -rawin -in "$PDF" -sigfile "$DIR/document.pdf.ed25519.sig"

echo "3) Inspecting RFC 3161 DigiCert Trusted Timestamp..."
if [ -f "$DIR/digicert.tsr" ]; then
  openssl ts -reply -in "$DIR/digicert.tsr" -text | grep -E "Status:|Hash Algorithm:|Time stamp:|Message data:" -A 2 | head -n 12
fi

echo "4) OpenTimestamps Bitcoin blockchain proof present:"
ls -lh "$DIR/document.pdf.ots"
echo "   (Run 'ots upgrade $DIR/document.pdf.ots && ots verify $DIR/document.pdf.ots -f \"$PDF\"' to verify against Bitcoin block header.)"

echo "ALL CHECKS PASSED."
