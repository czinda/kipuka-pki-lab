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
# hoike accepts only the key identifier, key usage and basic constraints
# extensions on a bundle seal certificate. Clone the OCSP profile without
# its access, extended key usage and no-check extensions, and add key usage.
cp -p profiles/ca/caMLDSAOCSPCert.cfg profiles/ca/caMLDSASealCert.cfg
sed -i -E \
 -e 's/^name=.*/name=Kipuka bundle seal certificate with an ML-DSA key/' \
 -e 's/^(policyset\.ocspCertSet\.list=).*/\11,2,3,4,9,10/' \
 -e '/^policyset\.ocspCertSet\.(5|6|8)\./d' \
 profiles/ca/caMLDSASealCert.cfg
{
 p=policyset.ocspCertSet.10
 echo "$p.constraint.class_id=noConstraintImpl"
 echo "$p.constraint.name=No Constraint"
 echo "$p.default.class_id=keyUsageExtDefaultImpl"
 echo "$p.default.name=Key Usage Default"
 echo "$p.default.params.keyUsageCritical=true"
 echo "$p.default.params.keyUsageDigitalSignature=true"
 for usage in NonRepudiation KeyEncipherment DataEncipherment KeyAgreement KeyCertSign CrlSign EncipherOnly DecipherOnly; do
  echo "$p.default.params.keyUsage$usage=false"
 done
} >>profiles/ca/caMLDSASealCert.cfg
if ! grep -q '^profile.caMLDSASealCert.class_id=' conf/CS.cfg; then
 sed -i '/^profile.list=/s/$/,caMLDSASealCert/' conf/CS.cfg
 echo 'profile.caMLDSASealCert.class_id=caEnrollImpl' >>conf/CS.cfg
 echo "profile.caMLDSASealCert.config=$PWD/profiles/ca/caMLDSASealCert.cfg" >>conf/CS.cfg
fi
