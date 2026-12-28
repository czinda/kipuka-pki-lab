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
if [[ ${LAB_PQC:-0} == 1 ]]; then
python3 - <<'PQC'
# The issuer key hash covers the subjectPublicKey bits. Read them from the
# certificate's DER, so this does not depend on the key type.
import os
from base64 import b64encode
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
ca = x509.load_pem_x509_certificate(open('ca.pem', 'rb').read())
spki = ca.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
def tlv(data, at):
    n = data[at + 1]; head = 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(data[at + 2:at + 2 + k], 'big'); head += k
    return data[at], at + head, at + head + n
tag, start, end = tlv(spki, 0); assert tag == 0x30 and end == len(spki)
tag, _, after = tlv(spki, start); assert tag == 0x30
tag, start, end = tlv(spki, after); assert tag == 0x03 and end == len(spki) and spki[start] == 0
s = open('/run/hoike.toml').read().format(
    issuer_name=b64encode(ca.subject.public_bytes()).decode(),
    issuer_key=b64encode(spki[start + 1:end]).decode(),
    module=os.environ.get('LAB_PKCS11_MODULE', '/usr/lib64/pkcs11/libkryoptic_pkcs11.so'))
fd = os.open('hoike.toml', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, s.encode()); os.close(fd)
PQC
exit 0
fi
python3 - <<'PY'
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from base64 import b64encode
ca=x509.load_pem_x509_certificate(open('ca.pem','rb').read())
s=open('/run/hoike.toml').read().format(issuer_name=b64encode(ca.subject.public_bytes()).decode(),issuer_key=b64encode(ca.public_key().public_bytes(Encoding.DER,PublicFormat.PKCS1)).decode())
open('hoike.toml','w').write(s)
PY
