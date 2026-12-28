#!/usr/bin/env bash
# Post-quantum stacks: enroll through EST as an outside ML-DSA client. With
# "revocation", also revoke the certificate and check its signed status.
#
# The client key is disposable. It exists on tmpfs in the CA container for the
# length of the run and is removed on exit.
set -euo pipefail
mode=${1:-enroll}
dir=$(podman exec lab-ca mktemp -d /run/lab/probe.XXXXXX)
trap 'podman exec lab-ca rm -rf "$dir"' EXIT
podman exec -i lab-ca bash -s -- "$dir" <scripts/probe-client.sh
podman exec -i -w /run/lab -e PROBE_DIR="$dir" -e PROBE_MODE="$mode" lab-ca python3 - <scripts/revocation.py
