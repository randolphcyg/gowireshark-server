#!/bin/bash
set -e

# Parse arguments
PLATFORM=""
TAG_SUFFIX=""
VERSION="${VERSION:-}"
APT_MIRROR="${APT_MIRROR:-}"
SAVE_IMAGE=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ubuntu|--ubuntu-amd64)
      PLATFORM="linux/amd64"
      TAG_SUFFIX="-amd64"
      shift
      ;;
    --ubuntu-arm64)
      PLATFORM="linux/arm64"
      TAG_SUFFIX="-arm64"
      shift
      ;;
    --platform)
      PLATFORM="$2"
      # Tag suffix for multi-arch: e.g. gowireshark:1.0-amd64
      ARCH_TAG=$(echo "$2" | sed 's|linux/||')
      TAG_SUFFIX="-$ARCH_TAG"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --no-save)
      SAVE_IMAGE=0
      shift
      ;;
    --apt-mirror)
      APT_MIRROR="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--version VERSION] [--ubuntu|--ubuntu-amd64|--ubuntu-arm64] [--platform linux/amd64|linux/arm64] [--apt-mirror URL] [--no-save]"
      echo ""
      echo "  (no --platform)  Build for native host architecture (local dev)"
      echo "  --ubuntu                 Build linux/amd64 image for common Ubuntu x86_64 servers"
      echo "  --ubuntu-amd64           Same as --ubuntu"
      echo "  --ubuntu-arm64           Build linux/arm64 image for Ubuntu ARM64 servers"
      echo "  --platform linux/amd64   Cross-build for Ubuntu/Debian x86_64 servers"
      echo "  --platform linux/arm64   Build for ARM64 servers"
      echo "  --apt-mirror URL         Override Ubuntu apt mirror"
      echo "  --no-save                Build image but do not save tar.gz"
      exit 1
      ;;
  esac
done

# Get git commit hash
GIT_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

# Get current build time
BUILD_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Default version
DEFAULT_VERSION="1.0"

# Read version input
if [ -z "$VERSION" ] && [ -t 0 ]; then
  read -p "Enter version (default: $DEFAULT_VERSION): " VERSION
fi
VERSION=${VERSION:-$DEFAULT_VERSION}

echo "========================================"
echo "  GoWireshark Build"
echo "========================================"
echo "Version:    $VERSION"
echo "Git Commit: $GIT_COMMIT"
echo "Build Time: $BUILD_TIME"
if [ -n "$PLATFORM" ]; then
  echo "Platform:   $PLATFORM (cross-build via QEMU)"
else
  echo "Platform:   native ($(uname -m))"
fi
if [ -n "$APT_MIRROR" ]; then
  echo "Apt Mirror: $APT_MIRROR"
fi
echo "========================================"

# Build docker image. Context is this repo; Dockerfile uses module versions.
echo "Building Docker image..."
DOCKER_BUILD_CMD="docker build"

if [ -n "$PLATFORM" ]; then
  DOCKER_BUILD_CMD="$DOCKER_BUILD_CMD --platform $PLATFORM"
fi

APT_MIRROR_ARG=()
if [ -n "$APT_MIRROR" ]; then
  APT_MIRROR_ARG=(--build-arg "APT_MIRROR=$APT_MIRROR")
fi

$DOCKER_BUILD_CMD \
  --build-arg VERSION="$VERSION" \
  --build-arg BUILD_TIME="$BUILD_TIME" \
  --build-arg GIT_COMMIT="$GIT_COMMIT" \
  "${APT_MIRROR_ARG[@]}" \
  -t "gowireshark:${VERSION}${TAG_SUFFIX}" \
  -t "gowireshark:latest${TAG_SUFFIX}" \
  -f Dockerfile \
  .

# Save and compress image
if [ "$SAVE_IMAGE" -eq 1 ]; then
  echo "Saving image to tarball..."
  TARBALL="gowireshark-${VERSION}${TAG_SUFFIX}.tar.gz"
  docker save "gowireshark:latest${TAG_SUFFIX}" | gzip > "$TARBALL"
else
  TARBALL="(skipped)"
fi

echo "========================================"
echo "Build complete!"
echo "Image file: $TARBALL"
if [ -n "$PLATFORM" ]; then
  echo "Deploy: scp $TARBALL user@ubuntu-server: && docker load < $TARBALL"
fi
echo "========================================"
