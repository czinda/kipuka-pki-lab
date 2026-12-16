#!/usr/bin/env bash
set -euo pipefail
for _ in {1..180}; do
  if podman exec lab-ca /opt/health ca >/dev/null 2>&1; then break; fi
  sleep 1
done
podman exec lab-ca /opt/health ca
podman exec lab-ca cat /run/lab/ca.pem >.state/ca.pem
podman exec lab-ca tar cf - -C /run/lab ca.pem admin.pw client.pw ds.pw ca_admin.cert | podman exec -i lab-kra tar xf - -C /run/lab
podman cp .state/ca.pem lab-kra:/opt/lab-ca.pem
podman exec lab-kra bash /opt/scripts/kra.sh
podman exec lab-kra touch /var/lib/.configured
