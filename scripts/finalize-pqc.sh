#!/usr/bin/env bash
# Post-quantum stacks: finish provisioning after the CA and KRA are installed.
# Nothing here handles a key file: every key was generated on its token.
set -euo pipefail
source scripts/lib.sh
health ca
health kra
for role in est ocsp ds; do podman cp .state/ca.pem "lab-$role:/opt/lab-ca.pem"; done
