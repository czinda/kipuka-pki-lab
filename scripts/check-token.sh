#!/usr/bin/env bash
set -euo pipefail
if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
  # Shared HSM: keys live on the HSM container; role has no local token db.
  [[ $LAB_HSM == 1 && -s /run/token/pin ]]
else
  [[ $LAB_HSM == 1 && -s /run/token/pin && -s /var/lib/token/token.sql ]]
fi
python3 /opt/scripts/vault.py verify "$1"
LAB_PIN=$(cat /run/token/pin)
export LAB_PIN
list() {
  pkcs11-tool --module "${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}" --token-label "LAB-$1" \
    --login --pin env:LAB_PIN --list-objects --type "$2"
}
case "$1" in
  ca|kra)
    expected=5
    grep -q ' /etc/pki tmpfs ' /proc/mounts
    grep -q ' /root tmpfs ' /proc/mounts
    grep -q '^internaldb.ldapconn.secureConn=true' "/etc/pki/pki-tomcat/$1/CS.cfg"
    ;;
  ds)
    # The DS TLS key is in the internal softoken (see directory-tls.sh), so
    # LAB-ds carries no private key, only the never-extractable sealing key
    # verified below. The instance config must be on tmpfs: it persists only
    # inside the sealed snapshot.
    expected=0
    grep -q ' /etc/dirsrv tmpfs ' /proc/mounts
    certutil -L -d "sql:/etc/dirsrv/slapd-lab" -n Server-Cert >/dev/null
    [[ ! -e /run/lab/ds.p12 ]]
    ;;
  est)
    expected=1
    grep -q 'key_file = "pkcs11:token=LAB-est;' /etc/kipuka.toml
    [[ ! -e /run/lab/server.key ]]
    ;;
  ocsp)
    expected=1
    grep -q '^type = "pkcs11"' /run/lab/hoike.toml
    [[ ! -e /run/lab/responder.key ]]
    ;;
  *) exit 64 ;;
esac
grep -q ' /run tmpfs ' /proc/mounts
keys=$(list "$1" privkey)
count=$(grep -c 'Private Key Object' <<<"$keys" || true)
[[ $count -ge $expected ]]
if grep -E 'Access:.*( |, )extractable(,|$)' <<<"$keys" | grep -v 'never extractable'; then exit 1; fi
list "$1" secrkey | grep 'never extractable' >/dev/null
echo "LAB-$1 verified $count private keys and authenticated snapshot"
