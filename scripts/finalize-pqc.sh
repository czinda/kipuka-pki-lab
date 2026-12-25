#!/usr/bin/env bash
# Post-quantum stacks: finish provisioning after the CA and KRA are installed.
# Nothing here handles a key file: every key is generated on its token, and
# only requests and certificates move between containers.
set -euo pipefail
source scripts/lib.sh
health ca
health kra
for role in est ocsp ds; do podman cp .state/ca.pem "lab-$role:/opt/lab-ca.pem"; done
# token_cert ROLE LABEL SUBJECT PROFILE: a key on LAB-ROLE and its certificate.
token_cert() {
  local role=$1 label=$2 subject=$3 profile=$4
  podman exec "lab-$role" bash /opt/scripts/token-key.sh "$role" "$label" "$subject" /run/lab/request.csr
  podman exec "lab-$role" cat /run/lab/request.csr |
    podman exec -i lab-ca bash -ec 'umask 077; cat >/run/lab/request.csr
      bash /opt/scripts/issue-pqc.sh --issue "$1" /run/lab/request.csr /run/lab/issued.pem' _ "$profile"
  podman exec lab-ca cat /run/lab/issued.pem |
    podman exec -i "lab-$role" bash -ec 'umask 077; cat >"/run/lab/$2.pem"
      bash /opt/scripts/token-key.sh --import "$1" "$2" "/run/lab/$2.pem"
      unlink /run/lab/request.csr' _ "$role" "$label"
  podman exec lab-ca bash -ec 'unlink /run/lab/request.csr; unlink /run/lab/issued.pem'
}
token_cert ds Server-Cert "CN=ds.kipuka.localhost,O=Kipuka Lab" caMLDSAServerCert
send_files ds ca.pem ds.pw
# The CA and KRA move to LDAPS; seal that before they stop.
for role in ca kra; do
  podman exec "lab-$role" sed -i -e 's/^internaldb.ldapconn.port=.*/internaldb.ldapconn.port=636/' \
    -e 's/^internaldb.ldapconn.secureConn=.*/internaldb.ldapconn.secureConn=true/' "/etc/pki/pki-tomcat/$role/CS.cfg"
  snapshot "$role"
done
podman stop -t 15 lab-ca lab-kra
podman exec lab-ds bash /opt/scripts/directory-tls.sh
health ds
unlock ca
unlock kra
if [[ ! -x .build/kipuka-pqc || ! -x .build/hoike-pqc ]]; then
  echo "The CA, KRA and directory are up. EST and OCSP are not provisioned:" >&2
  echo "no post-quantum build of kipuka and hoike is pinned yet." >&2
fi
