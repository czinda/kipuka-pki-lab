"""Enroll a disposable certificate, then verify signed OCSP status and time.

On a post-quantum stack (LAB_PQC=1) the client identity is the ML-DSA one
that probe-client.sh left in PROBE_DIR, the subscriber key is ML-DSA-65, and
PROBE_MODE=enroll stops after the enrollment checks.
"""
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

pqc = os.environ.get("LAB_PQC") == "1"
probe = os.environ.get("PROBE_DIR", ".")
probe_pem = probe + "/probe.pem" if pqc else "probe.pem"
MLDSA65 = "2.16.840.1.101.3.4.3.18"


def ocsp_urls(cert):
    return [x.access_location.value for x in cert.extensions.get_extension_for_class(
        x509.AuthorityInformationAccess).value if x.access_method == AuthorityInformationAccessOID.OCSP]


def spki(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def status(wanted, digest, pem, url, label):
    for _ in range(24):
        p = subprocess.run(["openssl","ocsp",digest,"-issuer","ca.pem","-cert",pem,
                            "-url",url,"-CAfile","ca.pem","-timeout","5","-no_nonce"],
                           capture_output=True, text=True)
        if p.returncode == 0 and "Response verify OK" in p.stderr and pem+": "+wanted in p.stdout:
            print("Verified", digest, wanted, "for", label)
            return p.stdout
        time.sleep(1)
    raise SystemExit("Timed out waiting for signed OCSP status " + wanted)


ctx = ssl.create_default_context(cafile="ca.pem")
if pqc:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    ctx.set_groups("X25519MLKEM768")
    ctx.load_cert_chain(probe + "/client.pem", probe + "/client.key")
    # kipuka refuses a client whose certificate the responder does not know
    # yet, and the responder learns of new certificates on its next poll.
    with open(probe + "/client.pem", "rb") as f:
        mine = x509.load_pem_x509_certificate(f.read())
    status("good", "-sha256", probe + "/client.pem", ocsp_urls(mine)[0], "the probe client")
    key = mldsa.MLDSA65PrivateKey.generate()
    digest = None
else:
    ctx.load_cert_chain("agent.pem", "agent.key")
    key = rsa.generate_private_key(public_exponent=65537, key_size=int(os.environ.get("LAB_RSA_BITS") or 2048))
    digest = hashes.SHA256()
client = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
)
name = "probe-" + uuid.uuid4().hex[:12] + ".kipuka.localhost"
csr = (x509.CertificateSigningRequestBuilder()
       .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
       .sign(key, digest))
req = urllib.request.Request(
    "https://est.kipuka.localhost:9443/.well-known/est/simpleenroll",
    data=base64.b64encode(csr.public_bytes(serialization.Encoding.DER)),
    headers={"Content-Type": "application/pkcs10", "Content-Transfer-Encoding": "base64"},
)
with client.open(req, timeout=45) as reply:
    cert, = pkcs7.load_der_pkcs7_certificates(base64.b64decode(reply.read()))
with open("ca.pem","rb") as f:
    cert.verify_directly_issued_by(x509.load_pem_x509_certificate(f.read()))
if spki(cert.public_key()) != spki(key.public_key()) or cert.subject != csr.subject:
    raise SystemExit("Issued certificate does not match the disposable CSR")
urls = ocsp_urls(cert)
if urls != ["http://ocsp.kipuka.localhost:2560/ocsp"]:
    raise SystemExit("Unexpected OCSP AIA")
if pqc:
    if cert.signature_algorithm_oid.dotted_string != MLDSA65:
        raise SystemExit("Issued certificate is not signed with ML-DSA-65")
    if not isinstance(cert.public_key(), mldsa.MLDSA65PublicKey):
        raise SystemExit("Issued certificate does not hold an ML-DSA-65 key")
    print("Verified EST enrollment of an ML-DSA-65 key for", name)
    if os.environ.get("PROBE_MODE") == "enroll":
        raise SystemExit(0)
with open(probe_pem,"wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

status("good", "-sha256", probe_pem, urls[0], name)
if pqc:
    subprocess.run(["bash","/opt/scripts/issue-pqc.sh","ca-cert-revoke",hex(cert.serial_number),
                    "--reason","Unspecified","--force"], check=True, stdout=subprocess.DEVNULL)
    print("revocation submitted")
else:
    subprocess.run(["python3","/opt/scripts/issue.py",hex(cert.serial_number)], check=True)
data = subprocess.check_output([
    "ldapsearch","-LLL","-x","-H","ldaps://ds.kipuka.localhost:636",
    "-D","cn=hoike,o=pki-tomcat-CA","-y","reader.pw",
    "-b","ou=certificateRepository,ou=ca,o=pki-tomcat-CA",
    f"(&(cn={cert.serial_number})(certStatus=REVOKED))","revokedOn",
],env=dict(os.environ,LDAPTLS_CACERT="/run/lab/ca.pem")).decode()
expected = datetime.datetime.strptime(re.search(r"revokedOn: (\d+Z)", data)[1], "%Y%m%d%H%M%SZ")
for digest in ["-sha256","-sha1"]:
    response = status("revoked", digest, probe_pem, urls[0], name)
    stamp = re.search(r"Revocation Time: (.+)",response)[1]
    if datetime.datetime.strptime(stamp, "%b %d %H:%M:%S %Y GMT") != expected:
        raise SystemExit("Revocation timestamp mismatch")
print("Signed revocation time matches Dogtag", expected.isoformat()+"Z")
