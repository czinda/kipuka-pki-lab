#!/usr/bin/env python3
"""Exercise EST serverkeygen without writing private key material to disk."""
import base64
import email
import email.policy
import ssl
import sys
import urllib.error
import urllib.request
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

URL = "https://est.kipuka.localhost:9443/.well-known/est/serverkeygen"
EXPECTED_OCSP = "http://ocsp.kipuka.localhost:2560/ocsp"


def main():
    ctx = ssl.create_default_context(cafile="/run/lab/ca.pem")
    ctx.load_cert_chain("/run/lab/agent.pem", "/run/lab/agent.key")
    # Avoid forwarding the client-authenticated request through an environment proxy.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
    )
    template_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = "sskg-" + uuid.uuid4().hex[:12] + ".kipuka.localhost"
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
           .sign(template_key, hashes.SHA256()))
    body = base64.b64encode(csr.public_bytes(serialization.Encoding.DER))
    request = urllib.request.Request(URL, data=body, method="POST", headers={
        "Content-Type": "application/pkcs10",
        "Content-Transfer-Encoding": "base64",
        "Accept": "multipart/mixed",
    })
    with opener.open(request, timeout=180) as response:
        content_type = response.headers.get("Content-Type", "")
        payload = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200 or len(payload) > 4 * 1024 * 1024:
            raise ValueError("Unexpected status or oversized response")
    if "\r" in content_type or "\n" in content_type:
        raise ValueError("Invalid Content-Type")
    message = email.message_from_bytes(
        b"Content-Type: " + content_type.encode("ascii") + b"\r\nMIME-Version: 1.0\r\n\r\n" + payload,
        policy=email.policy.default,
    )
    if message.get_content_type() != "multipart/mixed" or not message.is_multipart():
        raise ValueError("Expected multipart/mixed response")
    parts = {}
    for part in message.iter_parts():
        kind = part.get_content_type()
        if kind in parts:
            raise ValueError("Duplicate MIME part")
        parts[kind] = part.get_payload(decode=True)
    if set(parts) != {"application/pkcs7-mime", "application/pkcs8"}:
        raise ValueError("Unexpected certificate or private key MIME type")
    certificates = pkcs7.load_der_pkcs7_certificates(parts["application/pkcs7-mime"])
    key = serialization.load_der_private_key(parts["application/pkcs8"], password=None)

    def public_der(public_key):
        return public_key.public_bytes(serialization.Encoding.DER,
                                       serialization.PublicFormat.SubjectPublicKeyInfo)

    matches = [cert for cert in certificates if public_der(cert.public_key()) == public_der(key.public_key())]
    if len(matches) != 1:
        raise ValueError("Expected exactly one certificate matching the returned key")
    cert = matches[0]
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not names or names[0].value != cn:
        raise ValueError("Issued certificate subject differs from requested CN")
    if public_der(key.public_key()) == public_der(template_key.public_key()):
        raise ValueError("Returned key unexpectedly matches CSR template key")

    # Verify the actual issuer signature using the CA certificate supplied by the lab.
    with open("/run/lab/ca.pem", "rb") as ca_file:
        issuer = x509.load_pem_x509_certificate(ca_file.read())
    cert.verify_directly_issued_by(issuer)
    aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    ocsp_urls = [item.access_location.value for item in aia
                 if item.access_method == AuthorityInformationAccessOID.OCSP
                 and isinstance(item.access_location, x509.UniformResourceIdentifier)]
    if EXPECTED_OCSP not in ocsp_urls:
        raise ValueError("Expected OCSP AIA URL missing")
    with open("/run/lab/keygen-cert.pem", "wb") as out:
        out.write(cert.public_bytes(serialization.Encoding.PEM))
    print("Verified the returned key, issuer, certificate subject and OCSP AIA for", cn)


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as exc:
        print(f"FAIL: EST returned HTTP {exc.code}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # Avoid printing server responses or key material.
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
