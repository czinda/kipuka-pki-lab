#!/usr/bin/env bash
set -euo pipefail
cd /var/lib/pki/pki-tomcat/ca
# Kipuka v0.3 uses 24 random bytes encoded as 48 lower-case hex characters.
# Keep the built-in profile intact. The EST clone still requires agent approval.
cp -p profiles/ca/caServerKeygen_UserCert.cfg profiles/ca/caServerKeygenEST.cfg
sed -i -E \
 -e 's/^name=.*/name=Kipuka EST server-side key generation/' \
 -e 's/^visible=.*/visible=false/' \
 -e 's/(password.minSize=).*/\148/' \
 -e 's/(password.min(UpperLetter|SpecialChar|LowerLetter|Number)=).*/\10/' \
 -e 's/(password.(seqLength|maxRepeatedChar)=).*/\149/' \
 profiles/ca/caServerKeygenEST.cfg
if ! grep -q '^profile.caServerKeygenEST.class_id=' conf/CS.cfg; then
 sed -i '/^profile.list=/s/$/,caServerKeygenEST/' conf/CS.cfg
 echo 'profile.caServerKeygenEST.class_id=caEnrollImpl' >>conf/CS.cfg
fi
sed -i '/^ca.connector.KRA.transportCertNickname=/d' conf/CS.cfg
echo 'ca.connector.KRA.transportCertNickname=kra_transport' >>conf/CS.cfg
