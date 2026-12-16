#!/usr/bin/env bash
set -euo pipefail
cd /run/lab
ds=/etc/dirsrv/slapd-lab
certutil -A -d "$ds" -n "Kipuka Lab CA" -t CT,, -a -i ca.pem -f "$ds/pwdfile.txt"
if [[ ${LAB_HSM:-0} == 1 ]]; then
  : "${KRYOPTIC_CONF:?KRYOPTIC_CONF must identify the lab token configuration}"
  test -r /run/token/pin
  # Fedora NSS already registers Kryoptic through p11-kit-proxy.
  modutil -dbdir "sql:$ds" -list | grep -F 'p11-kit-proxy' >/dev/null
  # NSS cannot import PKCS#12 private keys into this Kryoptic token.
  # Convert in tmpfs and import matching key/certificate objects directly.
  umask 077
  temp="$(mktemp -d /run/lab/ds-import.XXXXXX)"
  trap 'rm -rf "$temp"' EXIT
  openssl pkcs12 -in ds.p12 -nocerts -noenc -passin file:client.pw |
    openssl pkcs8 -topk8 -nocrypt -outform DER -out "$temp/key.der"
  openssl pkcs12 -in ds.p12 -clcerts -nokeys -passin file:client.pw |
    openssl x509 -outform DER -out "$temp/cert.der"
  LAB_PIN=$(cat /run/token/pin)
  export LAB_PIN
  module=${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}
  pkcs11-tool --module "$module" --token-label LAB-ds --login --pin env:LAB_PIN \
    --write-object "$temp/key.der" --type privkey --id 01 --label Server-Cert \
    --private --sensitive --usage-sign --usage-decrypt >/dev/null
  pkcs11-tool --module "$module" --token-label LAB-ds --login --pin env:LAB_PIN \
    --write-object "$temp/cert.der" --type cert --id 01 --label Server-Cert >/dev/null
  rm -rf "$temp"
  trap - EXIT
  # 389 DS reads one token-name/password pair per line at startup.
  {
    printf 'Internal (Software Token):'
    cat "$ds/pwdfile.txt"
    printf '\nLAB-ds:'
    cat /run/token/pin
    printf '\n'
  } > "$ds/pin.txt"
  chmod 600 "$ds/pin.txt"
  chown dirsrv:dirsrv "$ds/pin.txt"
else
  pk12util -i ds.p12 -d "$ds" -k "$ds/pwdfile.txt" -w client.pw
fi
chown dirsrv:dirsrv "$ds"/{cert9.db,key4.db}
ldapmodify -H ldap://ds.kipuka.localhost -x -D 'cn=Directory Manager' -y ds.pw <<EOF
dn: cn=config
changetype: modify
replace: nsslapd-security
nsslapd-security: on
-
replace: nsslapd-extract-pemfiles
nsslapd-extract-pemfiles: off
EOF
if [[ ${LAB_HSM:-0} == 1 ]]; then
  ldapmodify -H ldap://ds.kipuka.localhost -x -D 'cn=Directory Manager' -y ds.pw <<EOF
dn: cn=RSA,cn=encryption,cn=config
changetype: modify
replace: nsSSLToken
nsSSLToken: LAB-ds
-
replace: nsSSLPersonalitySSL
nsSSLPersonalitySSL: Server-Cert
EOF
fi
kill -TERM "$(cat /run/dirsrv/slapd-lab.pid)"
for _ in {1..60}; do pgrep -x ns-slapd >/dev/null || break; sleep 1; done
if pgrep -x ns-slapd >/dev/null; then exit 1; fi
sed -i 's/^nsslapd-port:.*/nsslapd-port: 0/' "$ds/dse.ldif"
if [[ ${LAB_HSM:-0} == 1 ]]; then
  unlink ds.p12
  python3 /opt/scripts/vault.py seal ds
  touch /run/token/unlocked
fi
touch /var/lib/.configured
