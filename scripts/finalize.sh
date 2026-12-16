#!/usr/bin/env bash
set -euo pipefail
source scripts/lib.sh
health ca
health kra
nickname=kra_transport
podman exec lab-kra certutil -L -d /var/lib/pki/pki-tomcat/alias -n "$nickname" -a >.state/transport.pem
openssl verify -CAfile .state/ca.pem .state/transport.pem
podman cp .state/transport.pem lab-ca:/run/lab/transport.pem
if [[ $LAB_HSM == 0 ]]; then
# Hold a short-lived, encrypted copy over the CA restart. Only ciphertext goes to disk.
identity=$(age-keygen 2>/dev/null)
recipient=$(printf '%s\n' "$identity" | age-keygen -y)
podman exec lab-ca tar cf - -C /run/lab ca.pem agent.pem agent.key server.pem server.key responder.pem responder.key reader.pw seal.pem seal.key hoike.toml ds.pw admin.pw client.pw nss.pw |
  age -r "$recipient" -o .state/restart.age
trap 'unlink .state/restart.age' EXIT
else
  send_files ocsp ca.pem responder.pem responder.key seal.pem seal.key reader.pw hoike.toml
  send_files est ca.pem agent.pem agent.key server.pem server.key
  for role in ocsp est; do
    podman exec "lab-$role" bash /opt/scripts/app-tokens.sh "$role"
    snapshot "$role"
  done
  podman exec lab-ca bash -ec 'cd /run/lab; unlink ds.p12; unlink server.key; unlink responder.key; unlink seal.key'
fi
# Prepare configuration and trust before restarting the two independent Tomcats.
podman exec lab-ca bash -ec '
  cd /run/lab
  certutil -A -d /var/lib/pki/pki-tomcat/alias -n kra_transport -t ",," -a -i transport.pem -f nss.pw
  bash /opt/scripts/profile.sh
  grep "^ca.connector.KRA.host=kra.kipuka.localhost" /etc/pki/pki-tomcat/ca/CS.cfg
  grep "^ca.connector.KRA.port=19443" /etc/pki/pki-tomcat/ca/CS.cfg'
for role in ca kra; do
  podman exec "lab-$role" sed -i -e 's/^internaldb.ldapconn.port=.*/internaldb.ldapconn.port=636/' \
    -e 's/^internaldb.ldapconn.secureConn=.*/internaldb.ldapconn.secureConn=true/' "/etc/pki/pki-tomcat/$role/CS.cfg"
done
if [[ $LAB_HSM == 1 ]]; then
  snapshot ca
  snapshot kra
fi
podman stop -t 15 lab-ca lab-kra
podman exec lab-ds bash /opt/scripts/directory-tls.sh
health ds
if [[ $LAB_HSM == 1 ]]; then
  unlock ca
  unlock kra
  for role in ocsp est; do
    podman exec "lab-$role" touch /var/lib/.configured /run/token/unlocked /run/lab/.ready
    health "$role"
  done
else
podman start lab-ca lab-kra
printf '%s\n' "$identity" | age -d -i - .state/restart.age | podman exec -i lab-ca bash -ec 'mkdir -p -m700 /run/lab; tar xf - -C /run/lab'
unset identity
health ca
health kra
apps
fi
