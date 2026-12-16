#!/usr/bin/env bash
set -euo pipefail
podman exec lab-ca bash -ec 'cd /run/lab; umask 077; for id in ds admin client reader; do openssl rand -hex 24 | tr -d "\n" > "$id.pw"; done'
podman exec lab-ca cat /run/lab/ds.pw | podman exec -i lab-ds bash -ec 'umask 077; cat >/run/lab/ds.pw; bash /opt/scripts/ds.sh'
podman exec lab-ca bash /opt/scripts/ca.sh
podman exec lab-ca touch /var/lib/.configured
