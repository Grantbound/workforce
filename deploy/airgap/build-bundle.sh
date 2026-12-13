#!/usr/bin/env bash
set -euo pipefail

# Builds an offline air-gapped deployment bundle for Grantbound Workforce
# Includes: Helm chart, vendored @grantbound/core tarball, built dist/, and SHA-256 manifest.

OUT_DIR="${1:-./dist-airgap}"
mkdir -p "$OUT_DIR"

echo "Packaging Grantbound Workforce air-gap bundle into $OUT_DIR ..."
tar -czf "$OUT_DIR/grantbound-workforce-offline.tar.gz" \
  package.json package-lock.json tsconfig.base.json \
  vendor/ packages/ apps/web/dist/ deploy/helm/ deploy/docker/

sha256sum "$OUT_DIR/grantbound-workforce-offline.tar.gz" > "$OUT_DIR/SHA256SUMS"
echo "Air-gap bundle ready:"
cat "$OUT_DIR/SHA256SUMS"
