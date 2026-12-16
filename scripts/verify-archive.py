#!/usr/bin/env python3
"""Read public metadata only and compare the archived and returned public keys."""
import base64
import os
import re
import subprocess
import sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

cert = x509.load_pem_x509_certificate(sys.stdin.buffer.read())
cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
if not re.fullmatch(r"sskg-[a-f0-9]{12}\.kipuka\.localhost", cn):
    raise SystemExit("Unexpected test subject")
expected = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
data = subprocess.check_output([
    "ldapsearch", "-LLL", "-o", "ldif-wrap=no", "-x",
    "-H", "ldaps://ds.kipuka.localhost:636", "-D", "cn=Directory Manager",
    "-y", "/run/lab/ds.pw", "-b", "ou=keyRepository,ou=kra,o=pki-tomcat-KRA",
    f"(&(objectClass=keyRecord)(clientId=UID={cn},CN={cn})(status=active)(keyState=VALID))",
    "cn", "publicKeyData",
], env=dict(os.environ, LDAPTLS_CACERT="/run/lab/ca.pem")).decode()
keys = re.findall(r"^publicKeyData:: (.+)$", data, re.M)
if len(keys) != 1 or base64.b64decode(keys[0]) != expected:
    raise SystemExit("No unique matching active KRA archive record")
print("Verified matching active KRA archive record", re.search(r"^cn: (.+)$", data, re.M)[1])
