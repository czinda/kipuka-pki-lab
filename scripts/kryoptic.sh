#!/usr/bin/env bash
set -euo pipefail
roles=(ds ca kra est ocsp)
new_tokens() {
  local role
  keys=$(for role in "${roles[@]}"; do
    printf '%s %s %s\n' "$role" "$(openssl rand -hex 16)" "$(openssl rand -hex 16)"
  done)
  printf '%s\n' "$keys" | age -r "$AGE_RECIPIENT" -o .state/pins.age
  if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
    # Initialize all five partitions inside the HSM in one pass (this also
    # touches /run/token/.slots-ready, releasing the HSM entrypoint to serve),
    # then place each role's user PIN into its own container for provisioning.
    printf '%s\n' "$keys" | podman exec -i lab-hsm bash -c 'source /opt/scripts/hsm.sh; hsm_init_slots'
    for role in "${roles[@]}"; do hsm_put_pin "$role"; done
  else
    for role in "${roles[@]}"; do token_access "$role" init; done
  fi
}
hsm_pin_owner() {
  case "$1" in ca|kra) echo pkiuser ;; ds) echo dirsrv ;; est|ocsp) echo nobody ;; *) return 64 ;; esac
}
hsm_put_pin() {
  # Shared mode: role containers have no local token db, so place just the
  # user PIN (owned by the service user) that provisioning scripts log in with.
  local role=$1 owner
  owner=$(hsm_pin_owner "$role")
  printf '%s\n' "$keys" | awk -v n="$role" '$1==n{print $2}' |
    podman exec -i "lab-$role" bash -c '
      owner='"$owner"'
      install -d -m 700 -o "$owner" /run/token
      read -r pin
      [[ $pin =~ ^[0-9a-f]{32}$ ]]
      printf %s "$pin" >/run/token/pin
      chown "$owner" /run/token/pin'
}
token_access() {
  printf '%s\n' "$keys" | awk -v name="$1" '$1 == name {print $2, $3}' |
    podman exec -i "lab-$1" bash /opt/scripts/token.sh "$1" "$2"
}
snapshot() {
  podman exec "lab-$1" python3 /opt/scripts/vault.py seal "$1"
}
unlock() {
  podman start "lab-$1"
  token_access "$1" open
  health "$1"
}
start_tokens() {
  if [[ ${1:-} == --identity-stdin ]]; then
    keys=$(age -d -i - .state/pins.age)
  else
    keys=$(op read "${AGE_OP_REF:-op://Private/age-private-key/notesPlain}" | age -d -i - .state/pins.age)
  fi
  if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
    podman start lab-hsm
    health hsm
  fi
  for role in ds ca kra ocsp est; do
    # A post-quantum stack has no EST or OCSP while no build of kipuka and
    # hoike is pinned in lab. The pins decide, not the built files: those are
    # shared by both post-quantum stacks and may be deleted to force a rebuild.
    if [[ ${LAB_PQC:-0} == 1 && ( $role == ocsp || $role == est ) ]] &&
       [[ -z ${PQC_KIPUKA_COMMIT:-} || -z ${PQC_HOIKE_COMMIT:-} ]]; then
      echo "lab-$role is not provisioned on this stack" >&2
      continue
    fi
    if ! podman exec "lab-$role" test -e /run/token/unlocked 2>/dev/null; then unlock "$role"; fi
    health "$role"
  done
}
