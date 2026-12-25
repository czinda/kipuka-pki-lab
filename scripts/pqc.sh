#!/usr/bin/env bash
# Post-quantum stacks: run the pqc check in every role. Run it with no other
# check in flight: enroll and revocation hold a client key on tmpfs while
# they run, and this check would report it.
set -euo pipefail
status=0
for role in ds ca kra est ocsp; do
  echo "== $role"
  if ! podman exec "lab-$role" test -e /var/lib/.configured 2>/dev/null; then
    echo "FAIL $role: not provisioned; no post-quantum build of its service is pinned yet"
    status=1
    continue
  fi
  podman exec -i "lab-$role" python3 - "$role" <scripts/pqc.py || status=1
done
if [[ $status != 0 ]]; then echo "pqc check FAILED" >&2; fi
exit $status
