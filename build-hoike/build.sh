#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || -z ${1:-} ]]; then
    echo "Usage: $0 OUTPUT_BINARY" >&2
    exit 2
fi
output="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# HOIKE_COMMIT and HOIKE_PATCH=none let the post-quantum stacks build a later
# commit that already carries the fix.
commit=${HOIKE_COMMIT:-97d6b508673d2cc9f9568b61aa20dfa29f152d4c}
patched=1
if [[ ${HOIKE_PATCH:-} == none ]]; then patched=0; fi
work="$(mktemp -d)"
container=""
cleanup() {
    if [[ -n "$container" ]]; then podman rm "$container" >/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT

mkdir "$work/src"
# A commit that exists in a local checkout (HOIKE_REPO, default ../hoike) is
# taken from there, so an unpublished commit can be built. Otherwise the
# source repository is public: use the GitHub CLI when it is logged in, or
# fetch the same tarball anonymously.
repo="${HOIKE_REPO:-$here/../../hoike}"
if git -C "$repo" cat-file -e "$commit^{commit}" 2>/dev/null; then
    git -C "$repo" archive "$commit" | tar -x -C "$work/src"
else
    if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
        gh api "repos/czinda/hoike/tarball/$commit" > "$work/source.tar.gz"
    else
        curl -fsSL --retry 3 -o "$work/source.tar.gz" "https://codeload.github.com/czinda/hoike/tar.gz/$commit"
    fi
    tar -xzf "$work/source.tar.gz" --strip-components=1 -C "$work/src"
fi
regression=""
if [[ $patched == 1 ]]; then
    (cd "$work/src" && patch -p1 < "$here/revoked-on.patch")
    regression="RUN cargo test --locked -p hoike-sign --features dogtag-sync revoked_on_is_normalized_to_unix_seconds"
fi
cat > "$work/Containerfile" <<CONTAINERFILE
FROM docker.io/library/node:24-bookworm-slim AS webui
WORKDIR /webui
COPY src/webui/package.json src/webui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY src/webui/ ./
RUN npm run build

FROM docker.io/library/rust:1.97-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev cmake build-essential patch && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY src/ ./
COPY --from=webui /webui/dist ./webui/dist
ENV CARGO_BUILD_JOBS=3
$regression
RUN cargo build --release --locked --features tls,metrics,pkcs11,dogtag-sync,embed-webui && strip target/release/hoike
CONTAINERFILE
# Build for the host's own architecture, which is what the stack images use.
podman build --iidfile "$work/image-id" -f "$work/Containerfile" "$work"
container="$(podman create --entrypoint /bin/true "$(cat "$work/image-id")")"
podman cp "$container:/build/target/release/hoike" "$work/hoike"
install -m 755 "$work/hoike" "$output"
echo "Built $output from $commit"
