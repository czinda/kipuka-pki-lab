#!/usr/bin/env bash
# Post-quantum stacks: act as the Dogtag administrator, whose key is on the CA
# token. Run in the CA container with the CA up.
#
#   issue-pqc.sh --issue PROFILE CSR_IN CERT_OUT   issue a certificate
#   issue-pqc.sh PKI_ARGS...                       any other pki command
set -euo pipefail
umask 077
bash /opt/scripts/token-key.sh --db ca
admin() {
  # The client checks the CA's server certificate against the lab responder,
  # which is not up while the stack is being provisioned. Only "responder
  # unreachable" is tolerated; a revoked answer still fails.
  runuser -u pkiuser -- pki -d /run/token/nssdb -f /run/token/password.conf \
    -U https://pki.kipuka.localhost:18443 --ignore-cert-status OCSP_SERVER_ERROR \
    -n LAB-ca:lab-admin "$@"
}
if [[ ${1:-} == --issue ]]; then
  profile=$2 csr=$3 out=$4
  # pkiuser cannot read /run/lab; pass the files through its own tmpfs.
  install -m 600 -o pkiuser "$csr" /run/token/issue.csr
  trap 'rm -f /run/token/issue.csr /run/token/issue.pem' EXIT
  admin ca-cert-issue --profile "$profile" --csr-file /run/token/issue.csr --output-file /run/token/issue.pem >/dev/null
  # Dogtag writes CRLF line endings, which strict PEM readers refuse.
  openssl x509 -in /run/token/issue.pem -out "$out"
  openssl verify -CAfile /opt/lab-ca.pem "$out"
else
  admin "$@"
fi
