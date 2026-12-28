#!/usr/bin/env bash
# Post-quantum stacks: create the Dogtag administrator from a key generated on
# the CA token. Run in the CA container after pkispawn, with the server stopped.
#
# pkispawn would generate the administrator's key in a software database and
# export it to a PKCS #12 file. Installing with pki_admin_setup=False skips
# that; this script issues the certificate with the CA's own offline tools,
# the same ones the installer uses for the system certificates.
set -euo pipefail
umask 077
profile=/usr/share/pki/ca/conf/mldsaAdminCert.profile
roles=("Administrators" "Certificate Manager Agents" "Security Domain Administrators"
  "Enterprise CA Administrators" "Enterprise KRA Administrators" "Enterprise RA Administrators"
  "Enterprise TKS Administrators" "Enterprise OCSP Administrators" "Enterprise TPS Administrators"
  "Enterprise EST Administrators")
# pki-server reads its inputs as pkiuser, who cannot enter /run/lab.
work=/run/token/work
install -d -m 700 -o pkiuser "$work"
trap 'rm -rf "$work"' EXIT
cd "$work"
bash /opt/scripts/token-key.sh ca lab-admin "CN=PKI Administrator,O=Kipuka Lab" "$work/admin.csr"
install -m 600 -o pkiuser /run/lab/admin.pw admin.pw
chown pkiuser admin.csr
# Created first so that pkiuser, who imports it below, can read it.
install -m 600 -o pkiuser /dev/null admin.pem
request=$(pki-server ca-cert-request-import --csr admin.csr --profile "$profile" 2>/dev/null |
  sed -n 's/^ *Request ID: //p')
[[ $request == 0x* ]]
pki-server ca-cert-create --request "$request" --profile "$profile" --type local \
  --key-algorithm ML-DSA-65 --signing-algorithm ML-DSA-65 2>/dev/null >admin.pem
pki-server ca-cert-import --cert admin.pem --profile "$profile" --request "$request" 2>/dev/null
pki-server ca-user-add caadmin --full-name "PKI Administrator" --type adminType --state 1 \
  --password-file admin.pw --cert admin.pem 2>/dev/null
for role in "${roles[@]}"; do
  # Adding an administrator already grants some of these.
  pki-server ca-user-role-add caadmin "$role" >/dev/null 2>&1 || true
done
[[ $(pki-server ca-user-role-find caadmin 2>/dev/null | grep -c 'Role ID') -eq ${#roles[@]} ]]
bash /opt/scripts/token-key.sh --import ca lab-admin "$work/admin.pem"
install -m 600 admin.pem /run/lab/admin.pem
# No administrator key may exist outside the token.
if ls /root/.dogtag/pki-tomcat/*.p12 >/dev/null 2>&1; then
  echo "An administrator PKCS #12 file exists" >&2; exit 1
fi
echo "Administrator created with its key on LAB-ca"
