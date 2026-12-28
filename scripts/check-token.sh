#!/usr/bin/env bash
set -euo pipefail
if [[ ${LAB_PQC:-0} == 1 && ! -e /var/lib/.configured ]]; then
  echo "LAB-$1: not provisioned; no post-quantum build of its service is pinned yet" >&2
  exit 1
fi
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
    if [[ ${LAB_PQC:-0} == 1 ]]; then
      # Post-quantum: the TLS key is on LAB-ds and the softoken holds no key.
      expected=1
      grep -q '^nsSSLToken: LAB-ds$' /etc/dirsrv/slapd-lab/dse.ldif
      # certutil exits non-zero when there is no key, which is what we want.
      soft=$(certutil -K -d sql:/etc/dirsrv/slapd-lab -f /etc/dirsrv/slapd-lab/pwdfile.txt 2>&1 || true)
      grep -q 'no keys found' <<<"$soft"
    else
      certutil -L -d "sql:/etc/dirsrv/slapd-lab" -n Server-Cert >/dev/null
    fi
    [[ ! -e /run/lab/ds.p12 ]]
    ;;
  est)
    expected=1
    grep -q 'key_file = "pkcs11:token=LAB-est;' /etc/kipuka.toml
    [[ ! -e /run/lab/server.key ]]
    if [[ ${LAB_PQC:-0} == 1 ]]; then
      # The agent key is on the token too, and the listener is post-quantum only.
      expected=2
      grep -q '^agent_key_file = "pkcs11:token=LAB-est;' /etc/kipuka.toml
      grep -q '^pqc_only = true$' /etc/kipuka.toml
      [[ ! -e /run/lab/agent.key ]]
    fi
    ;;
  ocsp)
    expected=1
    grep -q '^type = "pkcs11"' /run/lab/hoike.toml
    [[ ! -e /run/lab/responder.key ]]
    if [[ ${LAB_PQC:-0} == 1 ]]; then
      # Post-quantum: the bundle seal key is on the token as well.
      expected=2
      [[ $(grep -c '^type = "pkcs11"' /run/lab/hoike.toml) == 2 ]]
      # "! command" never stops a script under set -e, so test it.
      if grep -q '^seal_key' /run/lab/hoike.toml; then exit 1; fi
      [[ ! -e /run/lab/seal.key ]]
    fi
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
