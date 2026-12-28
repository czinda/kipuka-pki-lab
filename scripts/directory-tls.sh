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
fi
# In every topology the DS TLS key lives in the internal NSS softoken, not on
# the HSM. With the key on a Kryoptic token (local or remote) ns-slapd exits at
# TLS startup: the secure listener resolves the server key by certificate
# (PK11_FindKeyByDERCert), which fails there, unlike Dogtag/JSS, which look keys
# up by nickname. Every PKI signing key still lives on the HSM. On the HSM
# stacks /etc/dirsrv is tmpfs and persists only inside the snapshot sealed
# below, whose wrap key never leaves the HSM, so this key is not on disk in the
# clear. DS serves from its default personality (Server-Cert).
if [[ ${LAB_PQC:-0} == 1 ]]; then
  # Post-quantum stacks: the ML-DSA key was generated on LAB-ds and its
  # certificate imported there (token-key.sh), so there is no key to import.
  # ns-slapd finds this key on the token, which it could not do for the
  # classical keys above. It logs in with the PIN from pin.txt, which lives on
  # this tmpfs and inside the sealed snapshot only.
  [[ ! -e ds.p12 ]]
  printf 'Internal (Software) Token:%s\nLAB-ds:%s\n' "$(cat "$ds/pwdfile.txt")" "$(cat /run/token/pin)" >"$ds/pin.txt"
  chown dirsrv:dirsrv "$ds/pin.txt"
  chmod 600 "$ds/pin.txt"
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
kill -TERM "$(cat /run/dirsrv/slapd-lab.pid)"
for _ in {1..60}; do pgrep -x ns-slapd >/dev/null || break; sleep 1; done
if pgrep -x ns-slapd >/dev/null; then exit 1; fi
sed -i 's/^nsslapd-port:.*/nsslapd-port: 0/' "$ds/dse.ldif"
if [[ ${LAB_PQC:-0} == 1 ]]; then
  sed -i 's/^nsSSLToken: .*/nsSSLToken: LAB-ds/' "$ds/dse.ldif"
  grep -q '^nsSSLToken: LAB-ds$' "$ds/dse.ldif"
  python3 /opt/scripts/vault.py seal ds
  touch /run/token/unlocked
elif [[ ${LAB_HSM:-0} == 1 ]]; then
  unlink ds.p12
  python3 /opt/scripts/vault.py seal ds
  touch /run/token/unlocked
fi
touch /var/lib/.configured
