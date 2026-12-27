#!/usr/bin/env bash
# Post-quantum stacks: make an ML-DSA-65 key on this role's token and write a
# certificate request for it, or import the certificate issued for that key.
#
#   token-key.sh ROLE LABEL SUBJECT CSR_OUT    generate a key, write a PKCS #10
#   token-key.sh --import ROLE LABEL CERT_PEM  import the certificate as LABEL
#   token-key.sh --db ROLE                     only prepare the client database
#
# The key is generated through NSS on the token and never exists anywhere
# else. The NSS database used here (/run/token/nssdb, tmpfs) holds
# certificates only; it is rebuilt after a restart.
set -euo pipefail
umask 077
mode=request
case ${1:-} in --import) mode=import; shift ;; --db) mode=db; shift ;; esac
role=$1
case "$role" in
  ca|kra) owner=pkiuser ;;
  ds) owner=dirsrv ;;
  est|ocsp) owner=nobody ;;
  *) exit 64 ;;
esac
db=/run/token/nssdb
conf=/run/token/password.conf
module=${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}
[[ -s /run/token/pin ]] || { echo "Missing token PIN" >&2; exit 1; }
as_owner() { runuser -u "$owner" -- "$@"; }
if [[ ! -e $db/cert9.db ]]; then
  install -d -m 700 -o "$owner" "$db"
  # printf is a shell builtin, so neither secret appears in a process list.
  as_owner bash -ec 'umask 077
    pw=$(openssl rand -hex 16)
    printf %s "$pw" >/run/token/db.pw
    printf "internal=%s\nhardware-LAB-%s=%s\n" "$pw" "$1" "$(cat /run/token/pin)" >/run/token/password.conf' _ "$role"
  as_owner certutil -N -d "sql:$db" -f /run/token/db.pw
fi
if [[ -s /opt/lab-ca.pem ]] && ! as_owner certutil -L -d "sql:$db" -n "Kipuka Lab CA" >/dev/null 2>&1; then
  # The file is root's; the redirect is opened here and read by the owner.
  as_owner certutil -A -d "sql:$db" -n "Kipuka Lab CA" -t CT,, -a -f /run/token/db.pw </opt/lab-ca.pem
fi
private_keys() {
  LAB_PIN=$(cat /run/token/pin) as_owner pkcs11-tool --module "$module" --token-label "LAB-$role" \
    --login --pin env:LAB_PIN --list-objects --type privkey 2>/dev/null
}
case $mode in
  db) ;;
  request)
    label=$2 subject=$3 out=$4
    as_owner pki -d "$db" -f "$conf" --token "LAB-$role" nss-cert-request \
      --key-type MLDSA --key-strength 65 --subject "$subject" --csr /run/token/request.csr 2>/dev/null
    install -m 600 /run/token/request.csr "$out"
    unlink /run/token/request.csr
    openssl req -in "$out" -noout -verify 2>/dev/null
    # Every key on this token must be one that cannot leave it.
    keys=$(private_keys)
    grep -q 'Private Key Object; ML-DSA-65' <<<"$keys"
    if grep 'Access:' <<<"$keys" | grep -v 'never extractable'; then
      echo "LAB-$role holds a key that can be extracted" >&2; exit 1
    fi
    echo "LAB-$role: generated ML-DSA-65 key for $label"
    ;;
  import)
    label=$2 cert=$3
    install -m 600 -o "$owner" "$cert" /run/token/import.pem
    as_owner pki -d "$db" -f "$conf" --token "LAB-$role" nss-cert-import \
      --cert /run/token/import.pem "$label" 2>/dev/null
    unlink /run/token/import.pem
    # The import labels the certificate only; its key is the one with the same
    # id. Label the key too, so a service can find it by name.
    listing() {
      LAB_PIN=$(cat /run/token/pin) as_owner pkcs11-tool --module "$module" --token-label "LAB-$role" \
        --login --pin env:LAB_PIN --list-objects --type "$1" 2>/dev/null
    }
    certs=$(listing cert)
    grep -x "  label:      $label" <<<"$certs" >/dev/null
    LAB_PIN=$(cat /run/token/pin) LAB_PKCS11_MODULE=$module \
      as_owner python3 - "LAB-$role" "$label" </opt/scripts/key-label.py
    keys=$(listing privkey)
    [[ $(grep -cx "  label:      $label" <<<"$keys") == 1 ]]
    echo "LAB-$role: imported certificate $label and labelled its key"
    ;;
esac
