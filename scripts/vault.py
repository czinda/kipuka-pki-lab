"""Seal a service snapshot using a fresh data key wrapped by that service's token."""
import os
from pathlib import Path
import subprocess
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

os.umask(0o077)
action, role = sys.argv[1:]
path = Path("/var/lib/vault/service.gcm")
files = {
    "ds": ["etc/dirsrv"],
    "ca": ["etc/pki", "root/.dogtag", "run/lab"],
    "kra": ["etc/pki", "root/.dogtag"],
    "est": ["run/lab"],
    "ocsp": ["run/lab"],
}[role]

def token(operation, nonce, data):
    return subprocess.run([
        "pkcs11-tool", "--module",
        os.environ.get("LAB_PKCS11_MODULE", "/usr/lib64/pkcs11/libkryoptic_pkcs11.so"),
        "--token-label", "LAB-" + role, "--login", "--pin", "env:LAB_PIN",
        "--id", "fef0", "--" + operation, "-m", "AES-GCM",
        "--iv", nonce.hex(), "--tag-bits-len", "128",
    ], env=dict(os.environ, LAB_PIN=Path("/run/token/pin").read_text()),
        input=data, stdout=subprocess.PIPE, check=True).stdout

def decrypt(blob):
    key = token("decrypt", blob[:12], blob[12:60])
    return AESGCM(key).decrypt(blob[60:72], blob[72:], role.encode())

if action == "seal":
    archive = subprocess.check_output(["tar", "-C", "/", "-cf", "-", *files])
    key = AESGCM.generate_key(bit_length=256)
    iv, nonce = os.urandom(12), os.urandom(12)
    blob = iv + token("encrypt", iv, key) + nonce + AESGCM(key).encrypt(nonce, archive, role.encode())
    if decrypt(blob) != archive:
        raise SystemExit("Snapshot verification failed")
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(blob)
    temporary.replace(path)
elif action == "open":
    subprocess.run(["tar", "-C", "/", "-xpf", "-"], input=decrypt(path.read_bytes()), check=True)
elif action == "verify":
    decrypt(path.read_bytes())
else:
    raise SystemExit("Unknown snapshot operation")
