#!/bin/bash
# Lilac installer for Pterodactyl. Runs in the install container with the
# server's files at /mnt/server.
#
# LILAC_VERSION  "latest" (newest release), a release tag like "v0.1.0",
#                or a branch name like "main" to build from source.
# GITHUB_REPO    owner/name of the repository (default rexsystems/lilac-rust)
# GITHUB_TOKEN   token that can read the repository (needed while it is private)
set -euo pipefail

REPO="${GITHUB_REPO:-rexsystems/lilac-rust}"
VERSION="${LILAC_VERSION:-latest}"
TOKEN="${GITHUB_TOKEN:-}"
DIR=/mnt/server
mkdir -p "$DIR"
cd "$DIR"

# Install whichever of the named tools the install image lacks.
ensure() {
  local need=()
  for tool in "$@"; do
    command -v "$tool" >/dev/null || need+=("$tool")
  done
  if [ ${#need[@]} -gt 0 ]; then
    apt-get update -qq >/dev/null
    apt-get install -y -qq --no-install-recommends ca-certificates "${need[@]}" >/dev/null
  fi
}
API="${GITHUB_API:-https://api.github.com}"

AUTH=()
if [ -n "$TOKEN" ]; then
  AUTH=(-H "Authorization: Bearer $TOKEN")
fi

case "$(uname -m)" in
  x86_64|amd64) ASSET=lilac-linux-x86_64 ;;
  aarch64|arm64) ASSET=lilac-linux-arm64 ;;
  *) ASSET="" ;;
esac

download_release() {
  ensure curl python3
  local url
  if [ "$VERSION" = "latest" ]; then
    url="$API/repos/$REPO/releases/latest"
  else
    url="$API/repos/$REPO/releases/tags/$VERSION"
  fi
  local json
  json=$(curl -fsSL "${AUTH[@]}" -H "Accept: application/vnd.github+json" "$url") || return 1
  local found asset_url tag
  found=$(echo "$json" | ASSET="$ASSET" python3 -c '
import json, os, sys
r = json.load(sys.stdin)
for a in r.get("assets", []):
    if a.get("name") == os.environ["ASSET"]:
        print(a["url"], r.get("tag_name", "?"))
        break
') || return 1
  [ -n "$found" ] || return 1
  read -r asset_url tag <<<"$found"
  echo "Downloading $ASSET from release $tag"
  curl -fsSL "${AUTH[@]}" -H "Accept: application/octet-stream" -o lilac.new "$asset_url" || return 1
}

build_from_source() {
  local ref="$VERSION"
  [ "$ref" = "latest" ] && ref=main
  echo "Building Lilac from source ($REPO @ $ref). This takes a few minutes."
  ensure git
  if ! command -v cargo >/dev/null; then
    echo "cargo is missing: use a Rust install image (rust:1-bookworm)." >&2
    return 1
  fi
  local src
  src=$(mktemp -d)
  local url="${LILAC_SOURCE_URL:-https://github.com/$REPO.git}"
  if [ -n "$TOKEN" ]; then
    local basic
    basic=$(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)
    git -c "http.extraHeader=Authorization: Basic $basic" clone -q --depth 1 --branch "$ref" "$url" "$src"
  else
    git clone -q --depth 1 --branch "$ref" "$url" "$src"
  fi
  # Lighter than the full release profile, so it fits the install container's memory.
  (cd "$src" && CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    cargo build --release --locked -p lilac)
  cp "$src/target/release/lilac" lilac.new
  rm -rf "$src"
}

if [ "$VERSION" = "latest" ] || [[ "$VERSION" == v* ]]; then
  if [ -z "$ASSET" ] || ! download_release; then
    echo "No ready-made binary for this machine in the release, so building it instead."
    build_from_source
  fi
else
  build_from_source
fi

chmod +x lilac.new
mv -f lilac.new lilac
./lilac --version

# lilac.yml and the plugins folder are created on the first start and are
# kept on reinstall, so updating never touches your settings.
echo "Lilac installed. Start the server to create lilac.yml and the plugins folder."
