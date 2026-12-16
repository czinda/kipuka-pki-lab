#!/usr/bin/env bash
set -euo pipefail
roles=(ds ca kra est ocsp)
new_tokens() {
  local role
  keys=$(for role in "${roles[@]}"; do
    printf '%s %s %s\n' "$role" "$(openssl rand -hex 16)" "$(openssl rand -hex 16)"
  done)
  printf '%s\n' "$keys" | age -r "$AGE_RECIPIENT" -o .state/pins.age
  for role in "${roles[@]}"; do token_access "$role" init; done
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
  for role in ds ca kra ocsp est; do
    if ! podman exec "lab-$role" test -e /run/token/unlocked 2>/dev/null; then unlock "$role"; fi
    health "$role"
  done
}
