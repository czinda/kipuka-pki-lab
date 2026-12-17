#!/usr/bin/env bash
# Read the PIN on stdin. The SO PIN is retained only in the age-encrypted backup.
set -euo pipefail
umask 077
role=$1
case "$role" in
  ca|kra) owner=pkiuser ;;
  ds) owner=dirsrv ;;
  est|ocsp) owner=nobody ;;
  *) exit 64 ;;
esac
install -d -m 700 -o "$owner" /run/token /var/lib/token
install -d -m 700 /var/lib/vault
read -r pin so
[[ $pin =~ ^[0-9a-f]{32}$ && $so =~ ^[0-9a-f]{32}$ ]]
printf %s "$pin" >/run/token/pin
chown "$owner" /run/token/pin
token() {
  LAB_PIN=$pin LAB_SO=$so runuser -u "$owner" -- pkcs11-tool \
    --module "${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}" --slot 1 "$@"
}
if [[ $2 == init ]]; then
  [[ ! -e /var/lib/token/token.sql ]]
  # pki-server constructs a clean environment during startup.
  if [[ $owner == pkiuser ]]; then
    install -d -m 700 -o pkiuser /home/pkiuser/.config /home/pkiuser/.config/kryoptic
    ln -s "$KRYOPTIC_CONF" /home/pkiuser/.config/kryoptic/token.conf
  fi
  token --init-token --label "LAB-$role" --so-pin env:LAB_SO
  token --login --login-type so --so-pin env:LAB_SO --init-pin --pin env:LAB_PIN
  token --login --pin env:LAB_PIN --keygen --key-type AES:32 --id fef0 --label lab-wrap \
        --private --sensitive --usage-decrypt | grep 'never extractable'
else
  # Shared HSM: the role container has no local token db; keys live on the HSM.
  [[ ${LAB_HSM_SHARED:-0} == 1 ]] || [[ -s /var/lib/token/token.sql ]]
  python3 /opt/scripts/vault.py open "$role"
  if [[ $role == est || $role == ocsp ]]; then touch /run/lab/.ready; fi
  touch /run/token/unlocked
fi
