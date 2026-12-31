#!/usr/bin/env bash
set -euo pipefail
umask 077
health() {
  for _ in {1..80}; do
    # healthcheck run drains stdin, which would eat an identity piped to `start --identity-stdin`.
    if podman healthcheck run "lab-$1" </dev/null >/dev/null 2>&1; then echo "lab-$1 ready"; return 0; fi
    if [[ $(podman inspect -f '{{.State.Running}}' "lab-$1") != true ]]; then break; fi
    sleep 1
  done
  echo "Health check failed. Inspect podman logs lab-$1" >&2
  return 1
}
send_files() {
  local target=$1
  shift
  podman exec lab-ca tar cf - -C /run/lab "$@" |
    podman exec -i "lab-$target" bash -ec 'mkdir -p /run/lab; chmod 700 /run/lab; tar xf - -C /run/lab'
}
seal() {
  podman exec lab-ca tar cf - -C /run/lab "$@" |
    age -r "${AGE_RECIPIENT:?Set AGE_RECIPIENT to your age public recipient}" -o .state/staged.age
  mv .state/staged.age .state/material.age
}
# The EST server's read-only admin credential, made in the container that
# holds it and kept on tmpfs. The plain stack seals it in material.age; an HSM
# stack seals it in the EST server's vault.
auditor_token() {
  podman exec "lab-$1" bash -ec 'umask 077; cd /run/lab
    [[ -s auditor.token ]] || openssl rand -hex 32 >auditor.token'
}
apps() {
  send_files ocsp ca.pem responder.pem responder.key seal.pem seal.key reader.pw hoike.toml
  podman exec lab-ocsp touch /var/lib/.configured /run/lab/.ready
  health ocsp
  send_files est ca.pem agent.pem agent.key server.pem server.key auditor.token
  podman exec lab-est touch /var/lib/.configured /run/lab/.ready
  health est
}
