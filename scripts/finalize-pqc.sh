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
if [[ -x .build/hoike-pqc ]]; then
  # The responder's two keys, its directory account and its configuration.
  podman cp .build/hoike-pqc lab-ocsp:/usr/local/bin/hoike
  token_cert ocsp ocsp-signing "CN=Hoike Signing,O=Kipuka Lab" caMLDSAOCSPCert
  token_cert ocsp bundle-seal "CN=Hoike Lab Bundle Seal,O=Kipuka Lab" caMLDSASealCert
  podman cp config/hoike-pqc.toml lab-ca:/run/hoike.toml
  podman exec lab-ca bash /opt/scripts/reader.sh
  send_files ocsp ca.pem reader.pw hoike.toml
  podman exec lab-ocsp bash -ec 'cd /run/lab; mv ocsp-signing.pem responder.pem; mv bundle-seal.pem seal.pem'
  snapshot ocsp
fi
if [[ -x .build/kipuka-pqc && -x .build/hoike-pqc ]]; then
  # The EST server's listener key and the key it presents to Dogtag as an agent.
  podman cp .build/kipuka-pqc lab-est:/usr/local/bin/kipuka
  token_cert est tls-server "CN=est.kipuka.localhost,O=Kipuka Lab" caMLDSAServerCert
  token_cert est dogtag-agent "UID=kipuka-est,O=Kipuka Lab" caMLDSAUserCert
  podman exec lab-est cat /run/lab/dogtag-agent.pem |
    podman exec -i lab-ca bash -ec 'umask 077; trap "rm -f /run/token/agent.pem" EXIT
      cat >/run/token/agent.pem; chown pkiuser /run/token/agent.pem
      bash /opt/scripts/issue-pqc.sh ca-user-add kipuka-est --fullName "Kipuka EST" >/dev/null
      bash /opt/scripts/issue-pqc.sh ca-user-cert-add kipuka-est --input /run/token/agent.pem >/dev/null
      bash /opt/scripts/issue-pqc.sh ca-group-member-add "Certificate Manager Agents" kipuka-est >/dev/null'
  podman cp config/kipuka-pqc.toml lab-est:/etc/kipuka.toml
  send_files est ca.pem
  podman exec lab-est bash -ec 'cd /run/lab; mv tls-server.pem server.pem; mv dogtag-agent.pem agent.pem
    sed -i "s|{module}|${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}|" /etc/kipuka.toml
    ! grep -q "{module}" /etc/kipuka.toml'
  auditor_token est
  snapshot est
fi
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
if [[ -x .build/hoike-pqc ]]; then
  podman exec lab-ocsp touch /var/lib/.configured /run/token/unlocked /run/lab/.ready
  health ocsp
fi
if [[ -x .build/kipuka-pqc && -x .build/hoike-pqc ]]; then
  podman exec lab-est touch /var/lib/.configured /run/token/unlocked /run/lab/.ready
  health est
fi
if [[ ! -x .build/kipuka-pqc || ! -x .build/hoike-pqc ]]; then
  echo "The CA, KRA and directory are up. EST and OCSP are not provisioned:" >&2
  echo "no post-quantum build of kipuka and hoike is pinned yet." >&2
fi
