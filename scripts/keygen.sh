#!/usr/bin/env bash
set -euo pipefail
podman exec -i --user nobody lab-est python3 - <test-keygen.py
podman exec lab-est cat /run/lab/keygen-cert.pem > .state/keygen-cert.pem
podman cp scripts/verify-archive.py lab-ca:/opt/verify-archive.py
podman exec -i lab-ca python3 /opt/verify-archive.py <.state/keygen-cert.pem
