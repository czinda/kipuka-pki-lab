#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# KIPUKA_COMMIT and KIPUKA_PATCH=none let the post-quantum stacks build a
# later commit without the lab patch.
commit=${KIPUKA_COMMIT:-1ea215340ece3d8c31836519cae3d286ffa1aa53}
patched=1
if [[ ${KIPUKA_PATCH:-} == none ]]; then patched=0; fi
repo="${KIPUKA_REPO:-$here/../../kipuka}"
out="${KIPUKA_OUTPUT:-$here/../.build/kipuka}"
# KIPUKA_BUILDER=fedora builds on the stack images' own base. The post-quantum
# build links OpenSSL dynamically, so it must be built against the OpenSSL the
# containers run.
image=quay.io/hummingbird/rust:latest-builder toolchain=""
if [[ ${KIPUKA_BUILDER:-} == fedora ]]; then image=quay.io/fedora/fedora:${KIPUKA_FEDORA:-45} toolchain="cargo rust gcc"; fi
name="kipuka-builder-$$"
# Podman on macOS shares /private/tmp with its VM; elsewhere use /tmp.
tmproot=/tmp
if [[ -d /private/tmp ]]; then tmproot=/private/tmp; fi
work="$(mktemp -d "$tmproot/kipuka-build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
if ! git -C "$repo" cat-file -e "$commit^{commit}" 2>/dev/null; then
  git clone https://github.com/czinda/kipuka.git "$work/repo"
  repo="$work/repo"
fi
mkdir "$work/src"
git -C "$repo" archive "$commit" | tar -x -C "$work/src"
if [[ $patched == 1 ]]; then (cd "$work/src" && git apply "$here/fix.patch"); fi
if podman container exists "$name"; then
  echo "$name already exists; inspect and remove the prior build container first." >&2
  exit 1
fi
podman create --name "$name" --entrypoint /bin/sh "$image" -c 'sleep infinity'
trap 'podman rm -f "$name" >/dev/null; rm -rf "$work"' EXIT
podman start "$name"
podman exec "$name" mkdir -p /work
podman cp "$work/src/." "$name:/work"
podman exec -e PATCHED="$patched" -e TOOLCHAIN="$toolchain" "$name" /bin/sh -c '
  set -e
  dnf -y install $TOOLCHAIN openssl-devel krb5-devel sqlite-devel gcc-c++ make cmake pkgconf-pkg-config clang
  cd /work
  export CARGO_BUILD_JOBS=3
  if [ "$PATCHED" = 1 ]; then cargo test --locked -p kipuka-dogtag approval_nonce_tests; fi
  cargo build --locked --release --bin kipuka
'
mkdir -p "$(dirname "$out")"
podman cp "$name:/work/target/release/kipuka" "$out"
echo "Built $out"
