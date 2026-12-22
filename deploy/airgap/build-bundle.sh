#!/usr/bin/env bash
set -euo pipefail

# Builds an offline air-gapped deployment bundle for Grantbound Workforce (v0.2.0).
# Includes: built backend/web dist/, vendored @grantbound/core, Helm chart, Docker Compose,
# Dockerfile, CycloneDX SBOM, portable relative SHA256SUMS manifest, and optional Cosign signatures.
#
# Usage:
#   ./deploy/airgap/build-bundle.sh [OUT_DIR] [--with-docker] [--with-companions] [--skip-build] [--sign] [--cosign-key PATH]

WORKFORCE_VERSION="${WORKFORCE_VERSION:-0.2.0}"
ORIG_PWD="$(pwd)"
OUT_DIR="./dist-airgap"
WITH_DOCKER="false"
WITH_COMPANIONS="${WITH_COMPANION_IMAGES:-false}"
SKIP_BUILD="false"
SIGN_BUNDLE="${COSIGN_SIGN:-false}"
COSIGN_KEY="${COSIGN_KEY:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --with-docker)
      WITH_DOCKER="true"
      shift
      ;;
    --with-companions)
      WITH_DOCKER="true"
      WITH_COMPANIONS="true"
      shift
      ;;
    --skip-build)
      SKIP_BUILD="true"
      shift
      ;;
    --sign)
      SIGN_BUNDLE="true"
      shift
      ;;
    --cosign-key)
      if [ "$#" -lt 2 ]; then
        echo "Error: --cosign-key requires a key path argument." >&2
        exit 1
      fi
      SIGN_BUNDLE="true"
      COSIGN_KEY="$2"
      shift 2
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
    *)
      OUT_DIR="$1"
      shift
      ;;
  esac
done

resolve_caller_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$ORIG_PWD" "$1" ;;
  esac
}

OUT_DIR="$(resolve_caller_path "$OUT_DIR")"
if [ -n "$COSIGN_KEY" ]; then
  COSIGN_KEY="$(resolve_caller_path "$COSIGN_KEY")"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

if [ "$SKIP_BUILD" != "true" ]; then
  echo "Building Grantbound Workforce v${WORKFORCE_VERSION} workspace packages and web bundle ..."
  npm run build
fi

if [ ! -f "packages/control-plane/dist/src/cli.js" ] || [ ! -f "apps/web/dist/index.html" ]; then
  echo "Error: build outputs missing (packages/control-plane/dist or apps/web/dist). Run 'npm run build' first." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ARCHIVE_NAME="grantbound-workforce-${WORKFORCE_VERSION}-offline.tar.gz"
SBOM_NAME="grantbound-workforce-${WORKFORCE_VERSION}-sbom.cdx.json"

echo "Packaging Grantbound Workforce v${WORKFORCE_VERSION} air-gap bundle into $ABS_OUT_DIR ..."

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

# Include full production runtime dependencies (e.g. @grantbound/*, pg, and transitive runtime deps)
# Exclude dev-only tooling and frontend-bundled packages from the offline runtime tarball.
if [ -d "node_modules" ]; then
  INCLUDE_PATHS+=(node_modules)
fi

tar -czf "$ABS_OUT_DIR/$ARCHIVE_NAME" \
  --exclude='*.map' \
  --exclude='packages/bot-runtime/src' \
  --exclude='packages/computer-agent/src' \
  --exclude='packages/computer-supervisor/src' \
  --exclude='packages/connectors/src' \
  --exclude='packages/control-plane/src' \
  --exclude='packages/identity/src' \
  --exclude='packages/model-router/src' \
  --exclude='packages/*/test' \
  --exclude='packages/*/dist/test' \
  --exclude='packages/*/dist-test' \
  --exclude='.DS_Store' \
  --exclude='node_modules/@playwright' \
  --exclude='node_modules/playwright*' \
  --exclude='node_modules/typescript' \
  --exclude='node_modules/vite' \
  --exclude='node_modules/@vitejs' \
  --exclude='node_modules/rollup*' \
  --exclude='node_modules/@rollup' \
  --exclude='node_modules/esbuild' \
  --exclude='node_modules/@esbuild' \
  --exclude='node_modules/@types' \
  --exclude='node_modules/react' \
  --exclude='node_modules/react-dom' \
  --exclude='node_modules/scheduler' \
  "${INCLUDE_PATHS[@]}"

CHECKSUM_FILES=("$ARCHIVE_NAME")

# Generate CycloneDX SBOM (prefers syft; falls back to npm sbom --sbom-format=cyclonedx)
echo "Generating CycloneDX SBOM ($SBOM_NAME) ..."
if command -v syft >/dev/null 2>&1; then
  syft "dir:$REPO_ROOT" -o "cyclonedx-json=$ABS_OUT_DIR/$SBOM_NAME"
  CHECKSUM_FILES+=("$SBOM_NAME")
elif npm sbom --sbom-format=cyclonedx --omit=dev > "$ABS_OUT_DIR/$SBOM_NAME" 2>/dev/null; then
  CHECKSUM_FILES+=("$SBOM_NAME")
else
  echo "Warning: neither 'syft' nor 'npm sbom' succeeded; writing minimal CycloneDX metadata stub." >&2
  cat > "$ABS_OUT_DIR/$SBOM_NAME" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "@grantbound/workforce",
      "version": "${WORKFORCE_VERSION}"
    }
  },
  "components": []
}
EOF
  CHECKSUM_FILES+=("$SBOM_NAME")
fi

if [ "$WITH_DOCKER" = "true" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: --with-docker requested but 'docker' CLI is not installed." >&2
    exit 1
  fi
  IMAGE_TAG="${GRANTBOUND_IMAGE:-grantbound/workforce-control-plane:${WORKFORCE_VERSION}}"
  IMAGE_TAR="grantbound-workforce-${WORKFORCE_VERSION}-image.tar.gz"
  echo "Building and exporting Docker image $IMAGE_TAG ..."
  docker build -t "$IMAGE_TAG" "$REPO_ROOT"
  EXPORT_IMAGES=("$IMAGE_TAG")
  if [ "$WITH_COMPANIONS" = "true" ]; then
    COMPANIONS=(
      "${POSTGRES_IMAGE:-pgvector/pgvector:pg16}"
      "${MINIO_IMAGE:-cgr.dev/chainguard/minio:latest}"
      "${MINIO_CLIENT_IMAGE:-cgr.dev/chainguard/minio-client:latest}"
    )
    for img in "${COMPANIONS[@]}"; do
      if docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"; then
        EXPORT_IMAGES+=("$img")
      else
        echo "Warning: companion image '$img' is not cached locally and could not be pulled; skipping." >&2
      fi
    done
  fi
  docker save "${EXPORT_IMAGES[@]}" | gzip -c > "$ABS_OUT_DIR/$IMAGE_TAR"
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

# Optional Cosign signature (keyed when COSIGN_KEY is set, or keyless OIDC bundle)
if [ "$SIGN_BUNDLE" = "true" ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "Error: Cosign signing requested (--sign / COSIGN_SIGN=true) but 'cosign' CLI is not installed." >&2
    exit 1
  fi
  echo "Signing air-gap artifacts with cosign ..."
  for target in "${CHECKSUM_FILES[@]}" "SHA256SUMS"; do
    TARGET_PATH="$ABS_OUT_DIR/$target"
    if [ -n "$COSIGN_KEY" ]; then
      cosign sign-blob --yes \
        --key "$COSIGN_KEY" \
        --output-signature "${TARGET_PATH}.sig" \
        "$TARGET_PATH"
    else
      cosign sign-blob --yes \
        --bundle "${TARGET_PATH}.bundle" \
        "$TARGET_PATH"
    fi
  done
fi

echo "Air-gap bundle v${WORKFORCE_VERSION} ready in $ABS_OUT_DIR:"
cat "$ABS_OUT_DIR/SHA256SUMS"
