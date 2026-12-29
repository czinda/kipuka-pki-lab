#!/usr/bin/env bash
set -euo pipefail
podman pod create --name kipuka-stack --share=net,ipc \
  --add-host est.kipuka.localhost:127.0.0.1 --add-host ocsp.kipuka.localhost:127.0.0.1 \
  --add-host ds.kipuka.localhost:127.0.0.1 --add-host pki.kipuka.localhost:127.0.0.1 \
  --add-host kra.kipuka.localhost:127.0.0.1 \
  -p 127.0.0.1:18443:18443 -p 127.0.0.1:19443:19443 -p 127.0.0.1:9443:9443 -p 127.0.0.1:2560:2560
# Shared-HSM container: the sole key holder. One kryoptic db, five slots,
# served on one socket on a shared volume. Created before any PKI role.
create_hsm() {
  podman create --name "lab-hsm" --hostname "hsm.kipuka.localhost" --pod kipuka-stack --init \
    --tmpfs /run:rw,nodev,nosuid,mode=755 --tmpfs /tmp:rw,nodev,nosuid,mode=1777 \
    -e LAB_HSM=1 -e "LAB_PQC=${LAB_PQC:-0}" -v "stack-hsm-token:/var/lib/token" -v "stack-hsm-sock:/run/hsm" \
    --health-cmd "/opt/health hsm" --health-interval=30s --health-timeout=12s \
    --health-start-period=300s --entrypoint /opt/scripts/entrypoint \
    localhost/kipuka-lab:nethsm-11.9.1 hsm
  podman cp scripts "lab-hsm:/opt/"
  podman cp scripts/health "lab-hsm:/opt/health"
  podman start "lab-hsm"
  for _ in {1..20}; do
    if podman exec lab-hsm test -d /run/token; then
      podman exec lab-hsm bash -c 'mkdir -p /etc/pkcs11/modules; printf "remote: unix:path=/run/hsm/hsm.sock\n" >/etc/pkcs11/modules/hsm.module'
      return 0
    fi
    sleep 1
  done
  echo "Bootstrap failed for lab-hsm" >&2
  return 1
}
create() {
  local role=$1 host=$2
  shift 2
  local image=localhost/kipuka-lab:fedora45-11.9.1
  if [[ $LAB_HSM == 1 ]]; then
    image=localhost/kipuka-lab:kryoptic-11.9.1
    if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
      # No local token db; reach the shared HSM over the socket via the proxy.
      # The sealed service snapshot is still a per-role local file (only the
      # wrap key lives on the HSM), so the vault volume is mounted as in the
      # embedded case; without it vault.py seal has no /var/lib/vault to write.
      set -- -e LAB_HSM=1 -e LAB_HSM_SHARED=1 -e LAB_PKCS11_MODULE=/usr/lib64/p11-kit-proxy.so \
        -v "stack-hsm-sock:/run/hsm" -v "stack-$role-vault:/var/lib/vault" "$@"
    else
      set -- -e LAB_HSM=1 -v "stack-$role-token:/var/lib/token" -v "stack-$role-vault:/var/lib/vault" "$@"
    fi
    # Scripts run with podman exec read LAB_PQC from the container.
    set -- -e "LAB_PQC=${LAB_PQC:-0}" -e "LAB_RSA_BITS=${LAB_RSA_BITS:-}" "$@"
    case $role in
      ca|kra) set -- --tmpfs /etc/pki:rw,mode=755 --tmpfs /root:rw,mode=700 "$@" ;;
      # The DS instance config (with its softoken TLS key) lives on tmpfs and
      # is restored from the sealed vault snapshot at each unlock.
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
    if podman exec "lab-$role" test -d /run/lab; then
      if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
        podman exec "lab-$role" bash -c 'mkdir -p /etc/pkcs11/modules; printf "remote: unix:path=/run/hsm/hsm.sock\n" >/etc/pkcs11/modules/hsm.module'
      fi
      return 0
    fi
    sleep 1
  done
  echo "Bootstrap failed for lab-$role" >&2
  return 1
}
if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then create_hsm; fi
dsconfig=(-v stack-ds-config:/etc/dirsrv)
# HSM stacks keep /etc/dirsrv on tmpfs (see create), so they drop the volume.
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
