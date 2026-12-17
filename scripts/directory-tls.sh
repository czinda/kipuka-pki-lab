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
# The DS TLS key lives in the internal NSS softoken, not on the HSM. NSS cannot
# serve LDAPS from a Kryoptic-resident key: the secure listener resolves the
# server key by certificate (PK11_FindKeyByDERCert), which fails for a key on
# the Kryoptic token -- unlike Dogtag/JSS, which look keys up by nickname. Every
# PKI signing key still lives on the HSM, and the HSM still wraps this instance's
# sealed snapshot (vault.py seal ds), so DS state stays HSM-protected at rest.
# This import matches the non-HSM path, so DS serves from its default personality
# (Server-Cert) on the internal token, unlocked by pwdfile.txt alone.
pk12util -i ds.p12 -d "$ds" -k "$ds/pwdfile.txt" -w client.pw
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
if [[ ${LAB_HSM:-0} == 1 ]]; then
  unlink ds.p12
  python3 /opt/scripts/vault.py seal ds
  touch /run/token/unlocked
fi
touch /var/lib/.configured
