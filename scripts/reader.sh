set -euo pipefail
cd /run/lab
ldapmodify -x -H ldap://ds.kipuka.localhost -D 'cn=Directory Manager' -y ds.pw <<EOF
dn: cn=hoike,o=pki-tomcat-CA
changetype: add
objectClass: top
objectClass: person
cn: hoike
sn: OCSP
userPassword: $(cat reader.pw)

dn: ou=certificateRepository,ou=ca,o=pki-tomcat-CA
changetype: modify
add: aci
aci: (targetattr="cn || serialno || certStatus || notAfter || revokedOn || objectClass || modifyTimestamp || entryUUID")(version 3.0;acl "Hoike status read";allow (read,search,compare) userdn="ldap:///cn=hoike,o=pki-tomcat-CA";)
EOF
ldapsearch -LLL -x -H ldap://ds.kipuka.localhost -D 'cn=hoike,o=pki-tomcat-CA' -y reader.pw -b 'ou=certificateRepository,ou=ca,o=pki-tomcat-CA' '(certStatus=*)' cn certStatus | grep certStatus
python3 - <<'PY'
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from base64 import b64encode
ca=x509.load_pem_x509_certificate(open('ca.pem','rb').read())
s=open('/run/hoike.toml').read().format(issuer_name=b64encode(ca.subject.public_bytes()).decode(),issuer_key=b64encode(ca.public_key().public_bytes(Encoding.DER,PublicFormat.PKCS1)).decode())
open('hoike.toml','w').write(s)
PY
