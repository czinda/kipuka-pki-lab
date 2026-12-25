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
ML_KEM_768 = "2.16.840.1.101.3.4.4.2"
NAMES = {ML_DSA_65: "ML-DSA-65", ML_KEM_768: "ML-KEM-768"}
# Where a key could hide. /usr is the image; the rest is written at run time.
ROOTS = ["/run", "/root", "/etc/pki", "/etc/dirsrv", "/var/lib", "/home", "/tmp", "/opt"]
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


def key_files():
    found = False
    for root in ROOTS:
        for path, _, files in os.walk(root):
            for name in files:
                full = os.path.join(path, name)
                if not os.path.isfile(full) or os.path.islink(full):
                    continue
                if name.lower().endswith((".p12", ".pfx")):
                    found = True
                    report("FAIL", "key file", f"{full} (PKCS #12)")
                    continue
                try:
                    with open(full, "rb") as f:
                        head = f.read(65536)
                except OSError:
                    continue
                if re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", head):
                    found = True
                    report("FAIL", "key file", full)
    if not found:
        report("OK", "key files", "none under " + " ".join(ROOTS))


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
    kinds = {}
    listing = token("--list-objects", "--type", "cert").decode()
    for label, cert_id in re.findall(r"label:\s+(.+)\n(?:.*\n)*?\s+ID:\s+(\S+)", listing):
        der = token("--read-object", "--type", "cert", "--id", cert_id.replace(":", ""))
        kinds[label] = check_cert(f"LAB-{ROLE} certificate {label}:", x509.load_der_x509_certificate(der))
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
    for label, options in [("classical-only key exchange", ["-groups", "X25519:P-256:P-384"]),
                           ("TLS 1.2", ["-tls1_2"])]:
        # Refused unless a cipher was actually negotiated.
        refused = not re.search(r"Cipher is (?!\(NONE\))\S", handshake(host, port, *options))
        report("OK" if refused else "FAIL", where, f"{label} {'refused' if refused else 'ACCEPTED'}")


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
sys.exit(1 if failed else 0)
