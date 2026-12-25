#!/usr/bin/env bash
# Post-quantum stacks: the enrollment profiles the lab needs beyond the
# shipped caMLDSAServerCert. Run in the CA container with the server stopped.
set -euo pipefail
cd /var/lib/pki/pki-tomcat/ca
# The shipped caOCSPCert accepts RSA and EC keys only. Clone it for ML-DSA.
cp -p profiles/ca/caOCSPCert.cfg profiles/ca/caMLDSAOCSPCert.cfg
sed -i -E \
 -e 's/^name=.*/name=Kipuka OCSP responder certificate with an ML-DSA key/' \
 -e 's/(constraint\.params\.keyType=).*/\1MLDSA/' \
 -e 's/(constraint\.params\.keyParameters=).*/\144,65,87/' \
 profiles/ca/caMLDSAOCSPCert.cfg
grep -q '^policyset.ocspCertSet.3.constraint.params.keyType=MLDSA$' profiles/ca/caMLDSAOCSPCert.cfg
if ! grep -q '^profile.caMLDSAOCSPCert.class_id=' conf/CS.cfg; then
 sed -i '/^profile.list=/s/$/,caMLDSAOCSPCert/' conf/CS.cfg
 echo 'profile.caMLDSAOCSPCert.class_id=caEnrollImpl' >>conf/CS.cfg
 echo "profile.caMLDSAOCSPCert.config=$PWD/profiles/ca/caMLDSAOCSPCert.cfg" >>conf/CS.cfg
fi
# Shipped, but disabled: used for agent and client certificates.
sed -i -e 's/^enable=.*/enable=true/' profiles/ca/caMLDSAUserCert.cfg
grep -q '^enable=true$' profiles/ca/caMLDSAUserCert.cfg
