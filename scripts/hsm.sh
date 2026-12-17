#!/usr/bin/env bash
# Shared-HSM helpers, run inside the nethsm-hsm container.
# Slot order is fixed and must match Containerfile.nethsm: ds ca kra est ocsp.
set -euo pipefail
umask 077
hsm_roles=(ds ca kra est ocsp)

# Initialize one partition per role on the local kryoptic module. Reads
# 'role pin so' lines on stdin, exactly as kryoptic.sh new_tokens formats them.
# Each partition gets its user PIN and a non-extractable AES-256 wrap key
# (id fef0), matching token.sh so vault.py seals work unchanged over the proxy.
hsm_init_slots() {
  local module=/usr/lib64/pkcs11/libkryoptic_pkcs11.so
  local role pin so slot i=1
  declare -A slot_of
  for role in "${hsm_roles[@]}"; do slot_of[$role]=$i; i=$((i+1)); done
  install -d -m 700 /var/lib/token /run/token
  while read -r role pin so; do
    [[ -n ${slot_of[$role]:-} ]] || { echo "hsm_init_slots: unknown role $role" >&2; return 64; }
    [[ $pin =~ ^[0-9a-f]{32}$ && $so =~ ^[0-9a-f]{32}$ ]] || { echo "hsm_init_slots: bad pin/so for $role" >&2; return 64; }
    slot=${slot_of[$role]}
    LAB_SO=$so pkcs11-tool --module "$module" --slot "$slot" \
      --init-token --label "LAB-$role" --so-pin env:LAB_SO
    LAB_SO=$so LAB_PIN=$pin pkcs11-tool --module "$module" --slot "$slot" \
      --login --login-type so --so-pin env:LAB_SO --init-pin --pin env:LAB_PIN
    LAB_PIN=$pin pkcs11-tool --module "$module" --slot "$slot" \
      --login --pin env:LAB_PIN --keygen --key-type AES:32 --id fef0 --label lab-wrap \
      --private --sensitive --usage-decrypt | grep 'never extractable'
  done
  touch /run/token/.slots-ready
}

# Serve all partitions on one socket on the shared volume. Execs (becomes the
# container's foreground process).
hsm_serve() {
  # The role services connect as non-root users (pkiuser/dirsrv/nobody), so the
  # socket directory must be traversable by others and the socket itself must be
  # writable to them (connecting a unix socket requires write permission).
  # p11-kit creates the socket mode 0711 (root-only connect), so widen it once it
  # appears. Per-partition PINs remain the real access boundary: reaching the
  # server is not the same as logging into a partition.
  install -d -m 0711 /run/hsm
  # The socket is on a volume. One left by an unclean stop would satisfy the
  # chmod loop at once and leave the new socket root-only, so remove it first.
  rm -f /run/hsm/hsm.sock
  ( until [[ -S /run/hsm/hsm.sock ]]; do sleep 0.2; done; chmod 0666 /run/hsm/hsm.sock ) &
  exec p11-kit server -f -n /run/hsm/hsm.sock \
    -p /usr/lib64/pkcs11/libkryoptic_pkcs11.so 'pkcs11:'
}
