set -euo pipefail
umask 077
cd /run/lab
if ! test -f /etc/dirsrv/slapd-lab/dse.ldif; then
  trap "unlink /run/lab/ds.inf 2>/dev/null || true" EXIT
  cat >ds.inf <<EOF
[general]
config_version = 2
full_machine_name = ds.kipuka.localhost
start = True
systemd = False
[slapd]
instance_name = lab
port = 389
root_dn = cn=Directory Manager
root_password = $(cat ds.pw)
self_sign_cert = False
EOF
  dscreate from-file ds.inf
  unlink ds.inf
  trap - EXIT
fi
if ! pgrep -x ns-slapd >/dev/null; then
  mkdir -p /run/dirsrv
  /usr/sbin/ns-slapd -D /etc/dirsrv/slapd-lab -i /run/dirsrv/slapd-lab.pid
fi
for _ in {1..30}; do
  if ldapsearch -x -H ldap://ds.kipuka.localhost -D 'cn=Directory Manager' -y ds.pw -s base -b '' vendorName >/dev/null 2>&1; then exit 0; fi
  sleep 1
done
exit 1
