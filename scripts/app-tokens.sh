#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ $EUID == 0 ]] || { echo "Run as root" >&2; exit 1; }
case ${1:-} in
  est)
    token=LAB-est
    label=tls-server
    key=/run/lab/server.key
    cert=/run/lab/server.pem
    config=/etc/kipuka.toml
    ;;
  ocsp)
    token=LAB-ocsp
    label=ocsp-signing
    key=/run/lab/responder.key
    cert=/run/lab/responder.pem
    config=/run/lab/hoike.toml
    ;;
  *) echo "Usage: $0 est|ocsp" >&2; exit 2 ;;
esac

module=${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}
test -r "$key"
test -r "$cert"
test -r "$config"
test -r /run/token/pin
export KRYOPTIC_CONF=/etc/kryoptic-lab.conf
LAB_PIN=$(cat /run/token/pin)
export LAB_PIN

chown nobody:nobody /run/lab
tmp=$(mktemp -d /run/lab/.token-import.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
chown nobody:nobody "$tmp" "$key"
# The importer runs with the same identity as the service.
setpriv --reuid=nobody --regid=nobody --clear-groups \
  openssl pkcs8 -topk8 -nocrypt -in "$key" -outform DER -out "$tmp/key.der"
setpriv --reuid=nobody --regid=nobody --clear-groups \
  pkcs11-tool --module "$module" --token-label "$token" --login --pin env:LAB_PIN \
    --write-object "$tmp/key.der" --type privkey --id 01 --label "$label" \
    --private --sensitive --usage-sign
objects=$(setpriv --reuid=nobody --regid=nobody --clear-groups \
  pkcs11-tool --module "$module" --token-label "$token" --login --pin env:LAB_PIN \
    --list-objects --type privkey --label "$label")
[[ "$objects" == *"$label"* ]] || { echo "Imported key not found" >&2; exit 1; }

python3 - "$config" "$token" "$label" "$module" "$1" <<'PY'
import re
import sys
from pathlib import Path

path, token, label, module, role = sys.argv[1:]
config = Path(path)
text = config.read_text()
if role == "est":
    old = 'key_file = "/run/lab/server.key"'
    new = f'key_file = "pkcs11:token={token};object={label};type=private"'
    if text.count(old) != 1 or re.search(r"^\[hsm\]", text, re.M):
        raise SystemExit("Unexpected EST configuration")
    text = text.replace(old, new, 1)
    text += f'\n[hsm]\nprovider = "kryoptic"\nlibrary_path = "{module}"\ntoken_label = "{token}"\npin = "env:LAB_PIN"\n'
else:
    pattern = r'(?ms)^\[ca\.signing_key\]\s*\n.*?(?=^\[|\Z)'
    replacement = (
        f'[ca.signing_key]\ntype = "pkcs11"\nmodule = "{module}"\n'
        f'token_label = "{token}"\nkey_label = "{label}"\npin_env = "LAB_PIN"\n'
    )
    text, count = re.subn(pattern, replacement, text)
    if count != 1:
        raise SystemExit("Unexpected Hoike configuration")
config.write_text(text)
PY
rm -f "$key"
echo "Imported $label into $token and updated $config"
