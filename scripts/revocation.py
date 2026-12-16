"""Enroll a disposable certificate, then verify signed OCSP status and time."""
import base64
import datetime
import os
import re
import ssl
import subprocess
import time
import urllib.request
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

ctx = ssl.create_default_context(cafile="ca.pem")
ctx.load_cert_chain("agent.pem", "agent.key")
client = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = "probe-" + uuid.uuid4().hex[:12] + ".kipuka.localhost"
csr = (x509.CertificateSigningRequestBuilder()
       .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
       .sign(key, hashes.SHA256()))
req = urllib.request.Request(
    "https://est.kipuka.localhost:9443/.well-known/est/simpleenroll",
    data=base64.b64encode(csr.public_bytes(serialization.Encoding.DER)),
    headers={"Content-Type": "application/pkcs10", "Content-Transfer-Encoding": "base64"},
)
with client.open(req, timeout=45) as reply:
    cert, = pkcs7.load_der_pkcs7_certificates(base64.b64decode(reply.read()))
with open("ca.pem","rb") as f:
    cert.verify_directly_issued_by(x509.load_pem_x509_certificate(f.read()))
if cert.public_key() != key.public_key() or cert.subject != csr.subject:
    raise SystemExit("Issued certificate does not match the disposable CSR")
urls = [x.access_location.value for x in cert.extensions.get_extension_for_class(
    x509.AuthorityInformationAccess).value if x.access_method == AuthorityInformationAccessOID.OCSP]
if urls != ["http://ocsp.kipuka.localhost:2560/ocsp"]:
    raise SystemExit("Unexpected OCSP AIA")
with open("probe.pem","wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

def status(wanted, digest):
    for _ in range(24):
        p = subprocess.run(["openssl","ocsp",digest,"-issuer","ca.pem","-cert","probe.pem",
                            "-url",urls[0],"-CAfile","ca.pem","-timeout","5","-no_nonce"],
                           capture_output=True, text=True)
        if p.returncode == 0 and "Response verify OK" in p.stderr and "probe.pem: "+wanted in p.stdout:
            print("Verified", digest, wanted, "for",name)
            return p.stdout
        time.sleep(1)
    raise SystemExit("Timed out waiting for signed OCSP status " + wanted)

status("good", "-sha256")
subprocess.run(["python3","/opt/scripts/issue.py",hex(cert.serial_number)], check=True)
data = subprocess.check_output([
    "ldapsearch","-LLL","-x","-H","ldaps://ds.kipuka.localhost:636",
    "-D","cn=hoike,o=pki-tomcat-CA","-y","reader.pw",
    "-b","ou=certificateRepository,ou=ca,o=pki-tomcat-CA",
    f"(&(cn={cert.serial_number})(certStatus=REVOKED))","revokedOn",
],env=dict(os.environ,LDAPTLS_CACERT="/run/lab/ca.pem")).decode()
expected = datetime.datetime.strptime(re.search(r"revokedOn: (\d+Z)", data)[1], "%Y%m%d%H%M%SZ")
for digest in ["-sha256","-sha1"]:
    response = status("revoked", digest)
    stamp = re.search(r"Revocation Time: (.+)",response)[1]
    if datetime.datetime.strptime(stamp, "%b %d %H:%M:%S %Y GMT") != expected:
        raise SystemExit("Revocation timestamp mismatch")
print("Signed revocation time matches Dogtag", expected.isoformat()+"Z")
