#!/usr/bin/env bash
# Post-quantum stacks: make a disposable ML-DSA-65 client identity in DIR, a
# tmpfs directory in the CA container. The caller removes DIR.
#
# The certificate comes from caMLDSAServerCert because kipuka accepts an ML-DSA
# client certificate only with a subjectAltName and the client-auth usage.
set -euo pipefail
umask 077
dir=$1
name="probe-client-$(openssl rand -hex 6).kipuka.localhost"
openssl genpkey -algorithm ML-DSA-65 -out "$dir/client.key"
openssl req -new -key "$dir/client.key" -subj "/CN=$name/O=Kipuka Lab" -out "$dir/client.csr"
bash /opt/scripts/issue-pqc.sh --issue caMLDSAServerCert "$dir/client.csr" "$dir/client.pem" >/dev/null
