#!/usr/bin/env bash
set -euo pipefail
umask 077
cd /run/lab
dir=/var/lib/pki/pki-tomcat
if [[ ${LAB_HSM:-0} == 0 ]]; then
certutil -L -d "$dir/alias" -n hoike_signing -a > responder.pem
fi
grep '^internal=' "$dir/conf/password.conf" | cut -d= -f2- > nss.pw
if [[ ${LAB_HSM:-0} == 0 ]]; then
pk12util -o responder.p12 -n hoike_signing -d "$dir/alias" -k nss.pw -w client.pw
openssl pkcs12 -in responder.p12 -nocerts -noenc -passin file:client.pw | openssl pkey -out responder.key
fi
openssl pkcs12 -in /root/.dogtag/pki-tomcat/ca_admin_cert.p12 -clcerts -nokeys -passin file:client.pw | openssl x509 -out agent.pem
openssl pkcs12 -in /root/.dogtag/pki-tomcat/ca_admin_cert.p12 -nocerts -noenc -passin file:client.pw | openssl pkey -out agent.key
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout seal.key -out seal.pem -days 365 -subj "/CN=Hoike Lab Bundle Seal" -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature
if [[ ${LAB_HSM:-0} == 1 ]]; then
  # Order RDNs O then CN: Dogtag renders the subject RFC 2253 (reversed), and the
  # caOCSPCert profile's subjectNameConstraint anchors on CN= (pattern CN=.*), so
  # a CN-first -subj becomes "O=...,CN=..." and is rejected. Matches the ds/est line.
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout responder.key -out server.csr -subj "/O=Kipuka Lab/CN=Hoike Signing"
  PROFILE=caOCSPCert python3 /opt/scripts/issue.py
  mv server.pem responder.pem
fi
openssl verify -CAfile ca.pem responder.pem agent.pem
for name in ds est; do
  openssl req -new -newkey "rsa:${LAB_RSA_BITS:-2048}" -noenc -keyout server.key -out server.csr -subj "/O=Kipuka Lab/CN=$name.kipuka.localhost" 2>/dev/null
  python3 /opt/scripts/issue.py
  openssl verify -CAfile ca.pem -verify_hostname "$name.kipuka.localhost" server.pem
  if [[ $name == ds ]]; then
    openssl pkcs12 -export -name Server-Cert -in server.pem -inkey server.key -out ds.p12 -passout file:client.pw
  fi
done
pki-server ca-sd-subsystem-add --subsystem EST --hostname est.kipuka.localhost --secure-port 9443 'Kipuka EST est.kipuka.localhost 9443'
pki-server ca-sd-subsystem-find
bash /opt/scripts/reader.sh
