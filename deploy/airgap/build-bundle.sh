#!/usr/bin/env bash
set -euo pipefail

# Builds an offline air-gapped deployment bundle for Grantbound Workforce.
# Includes: built backend/web dist/, vendored @grantbound/core, Helm chart, Docker Compose,
# Dockerfile, and portable relative SHA256SUMS manifest.
#
# Usage:
#   ./deploy/airgap/build-bundle.sh [OUT_DIR] [--with-docker] [--skip-build]

OUT_DIR="./dist-airgap"
WITH_DOCKER="false"
SKIP_BUILD="false"

for arg in "$@"; do
  case "$arg" in
    --with-docker)
      WITH_DOCKER="true"
      ;;
    --skip-build)
      SKIP_BUILD="true"
      ;;
    -*)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
    *)
      OUT_DIR="$arg"
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

if [ "$SKIP_BUILD" != "true" ]; then
  echo "Building Grantbound Workforce workspace packages and web bundle ..."
  npm run build
fi

if [ ! -f "packages/control-plane/dist/src/cli.js" ] || [ ! -f "apps/web/dist/index.html" ]; then
  echo "Error: build outputs missing (packages/control-plane/dist or apps/web/dist). Run 'npm run build' first." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ARCHIVE_NAME="grantbound-workforce-offline.tar.gz"

echo "Packaging Grantbound Workforce air-gap bundle into $ABS_OUT_DIR ..."

INCLUDE_PATHS=(
  package.json
  package-lock.json
  tsconfig.base.json
  Dockerfile
  vendor
  packages
  apps/web/dist
  deploy/helm
  deploy/docker
)

# Include vendored @grantbound runtime package if installed in node_modules
if [ -d "node_modules/@grantbound" ]; then
  INCLUDE_PATHS+=(node_modules/@grantbound)
fi

tar -czf "$ABS_OUT_DIR/$ARCHIVE_NAME" \
  --exclude='*.map' \
  --exclude='packages/*/test' \
  --exclude='.DS_Store' \
  "${INCLUDE_PATHS[@]}"

CHECKSUM_FILES=("$ARCHIVE_NAME")

if [ "$WITH_DOCKER" = "true" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: --with-docker requested but 'docker' CLI is not installed." >&2
    exit 1
  fi
  IMAGE_TAG="${GRANTBOUND_IMAGE:-grantbound/workforce-control-plane:0.1.0}"
  IMAGE_TAR="grantbound-workforce-image.tar.gz"
  echo "Building and exporting Docker image $IMAGE_TAG ..."
  docker build -t "$IMAGE_TAG" "$REPO_ROOT"
  docker save "$IMAGE_TAG" | gzip -c > "$ABS_OUT_DIR/$IMAGE_TAR"
  CHECKSUM_FILES+=("$IMAGE_TAR")
fi

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  else
    echo "Error: neither sha256sum nor shasum found." >&2
    exit 1
  fi
}

(
  cd "$ABS_OUT_DIR"
  compute_sha256 "${CHECKSUM_FILES[@]}" > SHA256SUMS
)

echo "Air-gap bundle ready in $ABS_OUT_DIR:"
cat "$ABS_OUT_DIR/SHA256SUMS"
