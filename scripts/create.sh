#!/usr/bin/env bash
set -euo pipefail
podman pod create --name kipuka-stack --share=net,ipc \
  --add-host est.kipuka.localhost:127.0.0.1 --add-host ocsp.kipuka.localhost:127.0.0.1 \
  --add-host ds.kipuka.localhost:127.0.0.1 --add-host pki.kipuka.localhost:127.0.0.1 \
  --add-host kra.kipuka.localhost:127.0.0.1 \
  -p 127.0.0.1:18443:18443 -p 127.0.0.1:19443:19443 -p 127.0.0.1:9443:9443 -p 127.0.0.1:2560:2560
create() {
  local role=$1 host=$2
  shift 2
  local image=localhost/kipuka-lab:fedora45-11.9.1
  if [[ $LAB_HSM == 1 ]]; then
    image=localhost/kipuka-lab:kryoptic-11.9.1
    set -- -e LAB_HSM=1 -v "stack-$role-token:/var/lib/token" -v "stack-$role-vault:/var/lib/vault" "$@"
    case $role in
      ca|kra) set -- --tmpfs /etc/pki:rw,mode=755 --tmpfs /root:rw,mode=700 "$@" ;;
      ds) set -- --tmpfs /etc/dirsrv:rw,mode=755 "$@" ;;
    esac
  fi
  podman create --name "lab-$role" --hostname "$host.kipuka.localhost" --pod kipuka-stack --init \
    --tmpfs /run:rw,nodev,nosuid,mode=755 --tmpfs /tmp:rw,nodev,nosuid,mode=1777 \
    --health-cmd "/opt/health $role" --health-interval=30s --health-timeout=12s \
    --health-start-period=300s --entrypoint /opt/scripts/entrypoint "$@" "$image" "$role"
  podman cp scripts "lab-$role:/opt/"
  podman cp scripts/health "lab-$role:/opt/health"
  podman start "lab-$role"
  for _ in {1..20}; do
    if podman exec "lab-$role" test -d /run/lab; then return 0; fi
    sleep 1
  done
  echo "Bootstrap failed for lab-$role" >&2
  return 1
}
dsconfig=(-v stack-ds-config:/etc/dirsrv)
if [[ $LAB_HSM == 1 ]]; then dsconfig=(); fi
create ds ds "${dsconfig[@]}" -v stack-ds-data:/var/lib/dirsrv -v stack-ds-log:/var/log/dirsrv
for role in ca kra; do
  host=$role
  if [[ $role == ca ]]; then host=pki; fi
  settings=(-v "stack-$role-etc:/etc/pki" -v "stack-$role-admin:/root/.dogtag")
  if [[ $LAB_HSM == 1 ]]; then settings=(); fi
  create "$role" "$host" "${settings[@]}" -v "stack-$role-lib:/var/lib/pki" \
   -v "stack-$role-log:/var/log/pki" -v "stack-$role-sys:/etc/sysconfig"
done
create est est -v stack-est-data:/var/lib/kipuka
create ocsp ocsp -v stack-ocsp-data:/var/lib/hoike
