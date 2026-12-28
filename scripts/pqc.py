"""Prove that one role of a post-quantum stack holds no classical key.

Runs inside a role container:  python3 pqc.py ROLE
Prints one line per finding, "OK|FAIL|INFO subject: detail", and exits 1 if
anything failed. There is no fallback: a classical key, a key outside the
token, or a listener that completes a classical-only handshake is a failure.
"""
import base64
import os
import re
import sqlite3
import subprocess
import sys

from cryptography import x509

ROLE = sys.argv[1]
OWNER = {"ca": "pkiuser", "kra": "pkiuser", "ds": "dirsrv", "est": "nobody", "ocsp": "nobody"}[ROLE]
MODULE = os.environ.get("LAB_PKCS11_MODULE", "/usr/lib64/pkcs11/libkryoptic_pkcs11.so")
ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
SEAL_CERT = "/run/lab/seal.pem"
ML_KEM_768 = "2.16.840.1.101.3.4.4.2"
NAMES = {ML_DSA_65: "ML-DSA-65", ML_KEM_768: "ML-KEM-768"}
# Where a key could hide. /usr is the image; the rest is written at run time.
ROOTS = ["/run", "/root", "/etc/pki", "/etc/dirsrv", "/etc/sysconfig", "/var/lib", "/var/log",
         "/home", "/tmp", "/opt"]
# Every group a client could offer that has no post-quantum part.
CLASSICAL_GROUPS = ["X25519", "X448", "P-256", "P-384", "P-521",
                    "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"]
LISTENERS = {"ca": ("pki.kipuka.localhost", 18443), "kra": ("kra.kipuka.localhost", 19443),
             "ds": ("ds.kipuka.localhost", 636), "est": ("est.kipuka.localhost", 9443)}
failed = False


def report(kind, subject, detail):
    global failed
    failed = failed or kind == "FAIL"
    print(f"{kind} {subject}: {detail}")


def token(*args):
    """pkcs11-tool on this role's token, as the service user that owns it."""
    with open("/run/token/pin") as f:
        env = dict(os.environ, LAB_PIN=f.read())
    return subprocess.run(
        ["runuser", "-u", OWNER, "--", "pkcs11-tool", "--module", MODULE, "--token-label",
         f"LAB-{ROLE}", "--login", "--pin", "env:LAB_PIN", *args],
        env=env, capture_output=True, check=True).stdout


def token_keys():
    blocks = re.split(r"(?m)^(?=Private Key Object)", token("--list-objects", "--type", "privkey").decode())
    keys = [b for b in blocks if b.startswith("Private Key Object")]
    if not keys:
        report("FAIL", f"LAB-{ROLE}", "no private key on the token")
    for block in keys:
        kind = block.splitlines()[0].split(";", 1)[1].strip()
        key_id = re.search(r"ID:\s+(\S+)", block)[1][:11]
        access = re.search(r"Access:\s+(.*)", block)[1]
        good = kind in NAMES.values() and "never extractable" in access and "sensitive" in access
        report("OK" if good else "FAIL", f"LAB-{ROLE} key {key_id}", f"{kind}; {access}")
    for line in token("--list-objects", "--type", "secrkey").decode().splitlines():
        if line.startswith("Secret Key Object"):
            report("OK" if "; AES" in line else "FAIL", f"LAB-{ROLE} secret key", line.split(";", 1)[1].strip())


def nss_databases():
    for root in ROOTS:
        for path, _, files in os.walk(root):
            if "key4.db" in files or "cert9.db" in files:
                yield path


def software_keys():
    """NSS software databases must hold no private key. Read without a password:
    the object class is stored in the clear (CKA_CLASS 3 is a private key)."""
    for path in nss_databases():
        db = os.path.join(path, "key4.db")
        if not os.path.exists(db):
            continue
        rows = sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute(
            "select count(*) from nssPrivate where a0 = x'00000003'").fetchone()[0]
        report("FAIL" if rows else "OK", f"software database {path}", f"{rows} private keys")


def der_key(data):
    """A whole-file DER private key or PKCS #12, judged by its ASN.1 shape."""
    if len(data) < 16 or data[0] != 0x30:
        return None
    if data[1] < 0x80:
        size, body = data[1], 2
    else:
        count = data[1] & 0x7F
        if not 1 <= count <= 4:
            return None
        size, body = int.from_bytes(data[2:2 + count], "big"), 2 + count
    if body + size != len(data):
        return None
    inner = data[body:body + 48]
    if inner[:3] == b"\x02\x01\x03" and bytes.fromhex("2a864886f70d010701") in inner:
        return "PKCS #12"
    if inner[:2] == b"\x02\x01" and inner[2] in (0, 1) and inner[3] in (0x30, 0x02, 0x04):
        return "DER private key"
    if inner[0] == 0x30 and bytes.fromhex("2a864886f70d0105") in inner:
        return "encrypted DER private key"
    return None


def key_files():
    found = False
    pem = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    for root in ROOTS:
        for path, _, files in os.walk(root):
            for name in files:
                full = os.path.join(path, name)
                if not os.path.isfile(full) or os.path.islink(full):
                    continue
                kind = None
                if name.lower().endswith((".p12", ".pfx")):
                    kind = "PKCS #12"
                elif name == "key3.db":
                    kind = "legacy NSS database"
                else:
                    try:
                        with open(full, "rb") as f:
                            if os.path.getsize(full) <= 65536:
                                data = f.read()
                                kind = der_key(data) or ("PEM private key" if pem.search(data) else None)
                            else:
                                tail = b""
                                while chunk := f.read(1 << 20):
                                    if pem.search(tail + chunk):
                                        kind = "PEM private key"
                                        break
                                    tail = chunk[-64:]
                    except OSError as error:
                        kind = f"unreadable, {error.strerror}"
                if kind:
                    found = True
                    report("FAIL", "key file", f"{full} ({kind})")
    if not found:
        report("OK", "key files", "no PEM, DER or PKCS #12 private key under " + " ".join(ROOTS))


def describe(cert):
    key = cert.public_key_algorithm_oid.dotted_string
    signature = cert.signature_algorithm_oid.dotted_string
    return key, signature, f"key {NAMES.get(key, key)}, signed with {NAMES.get(signature, signature)}"


def check_cert(where, cert):
    key, signature, text = describe(cert)
    good = key in NAMES and signature == ML_DSA_65
    report("OK" if good else "FAIL", f"{where} {cert.subject.rfc4514_string()}", text)
    return key


def token_certificates():
    kinds, seen = {}, set()
    listing = token("--list-objects", "--type", "cert").decode()
    for block in re.split(r"(?m)^Certificate Object", listing)[1:]:
        label = re.search(r"(?m)^\s+label:\s+(.+)$", block)
        cert_id = re.search(r"(?m)^\s+ID:\s+(\S+)$", block)
        name = label[1].strip() if label else "(no label)"
        where = f"LAB-{ROLE} certificate {name}:"
        if not cert_id:
            report("FAIL", where, "no ID, so it cannot be read or tied to a key")
            continue
        if cert_id[1] in seen:
            report("FAIL", where, f"shares ID {cert_id[1]} with another certificate, so it was not read")
            continue
        seen.add(cert_id[1])
        der = token("--read-object", "--type", "cert", "--id", cert_id[1].replace(":", ""))
        kinds[name] = check_cert(where, x509.load_der_x509_certificate(der))
    if not seen:
        report("FAIL", f"LAB-{ROLE} certificates", "none found on the token")
    return kinds


def software_certificates():
    for path in nss_databases():
        db = os.path.join(path, "cert9.db")
        if not os.path.exists(db):
            continue
        # CKA_CLASS 1 is a certificate; a11 is its DER value.
        for (der,) in sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute(
                "select a11 from nssPublic where a0 = x'00000001'"):
            check_cert(f"{path}:", x509.load_der_x509_certificate(der))


def repository():
    """Every certificate the CA has issued."""
    out = subprocess.run(
        ["ldapsearch", "-LLL", "-o", "ldif-wrap=no", "-x", "-H", "ldaps://ds.kipuka.localhost:636",
         "-D", "cn=Directory Manager", "-y", "/run/lab/ds.pw",
         "-b", "ou=certificateRepository,ou=ca,o=pki-tomcat-CA", "(userCertificate=*)", "userCertificate"],
        env=dict(os.environ, LDAPTLS_CACERT="/opt/lab-ca.pem"), capture_output=True, text=True)
    if out.returncode:
        report("FAIL", "CA repository", "could not be read: " + out.stderr.strip()[:120])
        return
    certs = [x509.load_der_x509_certificate(base64.b64decode(v))
             for v in re.findall(r"(?m)^userCertificate;binary:: (\S+)", out.stdout)]
    bad = 0
    for cert in certs:
        key, signature, text = describe(cert)
        if key not in NAMES or signature != ML_DSA_65:
            bad += 1
            report("FAIL", f"CA repository {cert.subject.rfc4514_string()}", text)
    if not certs:
        report("FAIL", "CA repository", "no certificates found")
    elif not bad:
        report("OK", "CA repository", f"{len(certs)} certificates, all ML-DSA or ML-KEM keys, all signed with ML-DSA-65")


def handshake(host, port, *options):
    out = subprocess.run(
        ["openssl", "s_client", "-connect", f"{host}:{port}", "-CAfile", "/opt/lab-ca.pem", *options],
        input="", capture_output=True, text=True, timeout=30)
    return out.stdout + out.stderr


def probe_result(text):
    """What a handshake attempt shows: "accepted", "refused", or "not run".

    Refused means the server said so with a TLS alert (handshake_failure or
    protocol_version). Anything else, such as a client that would not offer
    the group or a listener that is down, tested nothing.
    """
    if re.search(r"Cipher is (?!\(NONE\))\S", text):
        return "accepted"
    if re.search(r"SSL alert number (40|70)\b", text):
        return "refused"
    return "not run"


def tls(host, port):
    where = f"TLS {host}:{port}"
    text = handshake(host, port)
    signature = re.search(r"Peer signature type: (\S+)", text)
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", text)
    good = ("Verify return code: 0 (ok)" in text and signature and signature[1] == "mldsa65"
            and group and group[1] == "X25519MLKEM768")
    report("OK" if good else "FAIL", where,
           f"signature {signature[1] if signature else 'none'}, group {group[1] if group else 'none'}")
    report("INFO", where, "key exchange is the hybrid X25519MLKEM768; this TLS stack offers no pure ML-KEM group")
    probes = [(f"classical key exchange {name}", ["-tls1_3", "-groups", name]) for name in CLASSICAL_GROUPS]
    for label, options in probes + [("TLS 1.2", ["-tls1_2"])]:
        result = probe_result(handshake(host, port, *options))
        text = {"refused": "refused", "accepted": "ACCEPTED",
                "not run": "NOT TESTED: the probe got no TLS alert from the server"}[result]
        report("OK" if result == "refused" else "FAIL", where, f"{label} {text}")


def ocsp_response():
    """The responder answers over plain HTTP; what must be post-quantum is the signature."""
    from cryptography.x509 import ocsp
    where = "OCSP http://ocsp.kipuka.localhost:2560/ocsp"
    import tempfile
    with tempfile.NamedTemporaryFile() as saved:
        subprocess.run(
            ["openssl", "ocsp", "-issuer", "/opt/lab-ca.pem", "-cert", "/run/lab/responder.pem",
             "-url", "http://ocsp.kipuka.localhost:2560/ocsp", "-timeout", "10",
             "-respout", saved.name, "-noverify"],
            capture_output=True, timeout=30)
        der = saved.read()
    try:
        response = ocsp.load_der_ocsp_response(der)
        status = response.certificate_status.name
        signature = response.signature_algorithm_oid.dotted_string
    except Exception as error:  # no answer, or not a successful response
        report("FAIL", where, f"no usable response: {error}")
        return
    good = status == "GOOD" and signature == ML_DSA_65
    report("OK" if good else "FAIL", where,
           f"status {status}, signed with {NAMES.get(signature, signature)}")
    for cert in response.certificates:
        check_cert("OCSP responder certificate", cert)
    verified = subprocess.run(
        ["openssl", "ocsp", "-issuer", "/opt/lab-ca.pem", "-cert", "/run/lab/responder.pem",
         "-url", "http://ocsp.kipuka.localhost:2560/ocsp", "-CAfile", "/opt/lab-ca.pem", "-timeout", "10"],
        capture_output=True, text=True, timeout=30)
    ok = "Response verify OK" in verified.stdout + verified.stderr
    report("OK" if ok else "FAIL", where, "response verifies against the lab CA" if ok else "response does not verify")


def bundle_seal():
    """The newest bundle hoike serves from: its seal is CMS over the manifest."""
    import glob
    import struct
    import tempfile
    where = "OCSP bundle seal"
    bundles = glob.glob("/var/lib/hoike/bundles/*.ahu")
    if not bundles:
        report("FAIL", where, "no bundle found")
        return
    with open(max(bundles, key=os.path.getmtime), "rb") as f:
        data = f.read()
    magic, _, _, manifest_at, manifest_len, seal_at, seal_len = struct.unpack(">4sHHQIQI", data[:32])
    if magic != b"AHU1" or not seal_len:
        report("FAIL", where, "bundle has no seal")
        return
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        with open(f"{tmp}/manifest", "wb") as f:
            f.write(data[manifest_at:manifest_at + manifest_len])
        with open(f"{tmp}/seal", "wb") as f:
            f.write(data[seal_at:seal_at + seal_len])
        printed = subprocess.run(["openssl", "cms", "-cmsout", "-print", "-inform", "DER", "-in", f"{tmp}/seal"],
                                 capture_output=True, text=True).stdout
        # -nointern: the signer must be the pinned seal certificate itself.
        verified = subprocess.run(
            ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", f"{tmp}/seal",
             "-content", f"{tmp}/manifest", "-CAfile", "/opt/lab-ca.pem", "-certfile", SEAL_CERT,
             "-nointern", "-purpose", "any", "-out", "/dev/null"], capture_output=True, text=True)
    algorithms = re.findall(r"signatureAlgorithm:\s*\n\s*algorithm: \S+ \(([0-9.]+)\)", printed)
    good = algorithms == [ML_DSA_65]
    report("OK" if good else "FAIL", where,
           "signed with " + (", ".join(NAMES.get(a, a) for a in algorithms) or "nothing"))
    ok = verified.returncode == 0
    report("OK" if ok else "FAIL", where,
           "verifies against seal.pem" if ok else "does not verify against seal.pem")


def kra_config(kinds):
    for label in ("kra_transport", "kra_storage"):
        good = kinds.get(label) == ML_KEM_768
        report("OK" if good else "FAIL", f"KRA {label}", NAMES.get(kinds.get(label), "missing"))
    with open("/etc/pki/pki-tomcat/kra/CS.cfg") as f:
        config = dict(line.rstrip("\n").split("=", 1) for line in f if "=" in line)
    choice = config.get("kra.storageUnit.wrapping.choice")
    payload = config.get(f"kra.storageUnit.wrapping.{choice}.payloadEncryptionAlgorithm")
    report("OK" if choice == "2" and payload == "AES" else "FAIL", "KRA storage wrapping",
           f"choice {choice}, payload {payload}")
    # Never OK: nothing can be archived on this stack, and the check must say so.
    report("INFO", "key archival", "unavailable")
    report("INFO", "key archival", "Dogtag generates and archives only RSA and EC keys for server-side key generation")
    report("INFO", "key archival", "ML-KEM cannot wrap an existing symmetric key (passphrase archival)")
    report("INFO", "key archival", "Kryoptic cannot unwrap an ML-KEM private key (CKR_FUNCTION_NOT_SUPPORTED)")


key_files()
software_keys()
software_certificates()
if os.path.exists("/run/token/pin"):
    token_keys()
    kinds = token_certificates()
    if ROLE == "kra":
        kra_config(kinds)
else:
    report("FAIL", f"LAB-{ROLE}", "token is not unlocked")
if ROLE == "ca":
    repository()
if ROLE in LISTENERS:
    tls(*LISTENERS[ROLE])
if ROLE == "ocsp":
    ocsp_response()
    bundle_seal()
sys.exit(1 if failed else 0)
