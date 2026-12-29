set -euo pipefail
umask 077
mkdir -p /run/lab
cd /run/lab
ldapsearch -x -H ldap://ds.kipuka.localhost -D 'cn=Directory Manager' -y ds.pw -s base -b "" vendorName | grep vendorName
trap "unlink /run/lab/ca.cfg" EXIT
hsm_defaults=""
hsm_system=""
ocsp_nickname=hoike_signing
key_settings="pki_ocsp_signing_key_type=ecc
pki_ocsp_signing_key_algorithm=SHA256withEC
pki_ocsp_signing_key_size=nistp256
pki_ocsp_signing_signing_algorithm=SHA256withEC"
if [[ ${LAB_PQC:-0} == 1 ]]; then
    # Every system key is ML-DSA-65. The administrator is not set up by the
    # installer, which would put that key in a file (see admin-pqc.sh).
    key_settings="pki_admin_setup=False"
    for tag in ca_signing ocsp_signing audit_signing sslserver subsystem; do
        key_settings="$key_settings
pki_${tag}_key_type=mldsa
pki_${tag}_key_algorithm=ML-DSA-65
pki_${tag}_key_size=65
pki_${tag}_signing_algorithm=ML-DSA-65"
    done
fi
if [[ -n ${LAB_RSA_BITS:-} ]]; then
    # Every RSA system key at one size. The responder key stays P-256, as on
    # the other classical stacks.
    for tag in ca_signing audit_signing sslserver subsystem admin; do
        key_settings="$key_settings
pki_${tag}_key_type=rsa
pki_${tag}_key_algorithm=SHA256withRSA
pki_${tag}_key_size=$LAB_RSA_BITS"
    done
fi
if [[ ${LAB_HSM:-0} == 1 ]]; then
    export KRYOPTIC_CONF=/etc/kryoptic-lab.conf
    # Dogtag 11.10.1 sets the trust flags itself.
    if [[ ${LAB_PQC:-0} == 0 ]]; then python3 /opt/scripts/trust.py; fi
    [[ -s /run/token/pin ]] || { echo "Missing token PIN" >&2; exit 1; }
    hsm_defaults="pki_hsm_enable=True
pki_token_name=LAB-ca
pki_token_password=$(cat /run/token/pin)
pki_backup_keys=False"
    # Shared HSM needs no extra module here: nss-sysinit already injects
    # p11-kit-proxy, and /etc/pkcs11/modules/hsm.module points it at the remote
    # socket, so JSS sees the remote LAB-ca exactly as embedded mode sees the
    # local token. Registering a second module (pki_hsm_modulename) would make
    # LAB-ca appear twice; JSS then binds the key and the signing context to
    # different token objects and fails with "Key is not present on this token".
    hsm_system="pki_ca_signing_token=LAB-ca
pki_ocsp_signing_token=LAB-ca
pki_audit_signing_token=LAB-ca
pki_subsystem_token=LAB-ca
pki_sslserver_token=LAB-ca"
    ocsp_nickname=ca_ocsp_signing
    hsm_system="$hsm_system
pki_audit_signing_nickname=ca_audit_signing"
fi
cat >ca.cfg <<EOF
[DEFAULT]
pki_instance_name=pki-tomcat
pki_hostname=pki.kipuka.localhost
pki_https_port=18443
pki_http_port=8080
pki_admin_password=$(cat admin.pw)
pki_client_database_password=$(cat client.pw)
pki_client_pkcs12_password=$(cat client.pw)
pki_ds_hostname=ds.kipuka.localhost
pki_ds_ldap_port=389
pki_ds_password=$(cat ds.pw)
pki_security_domain_name=Kipuka Lab
pki_san_inject=True
pki_san_for_server_cert=pki.kipuka.localhost
$hsm_defaults
[Tomcat]
pki_systemd_service_create=False
[CA]
pki_ds_url=ldap://ds.kipuka.localhost:389
pki_default_ocsp_uri=http://ocsp.kipuka.localhost:2560/ocsp
pki_cert_id_generator=random
pki_request_id_generator=random
pki_ca_signing_nickname=ca_signing
pki_ca_signing_subject_dn=CN=Kipuka Fedora Lab CA,O=Kipuka Lab
pki_ocsp_signing_nickname=$ocsp_nickname
pki_ocsp_signing_subject_dn=CN=Hoike OCSP Responder,O=Kipuka Lab
$key_settings
pki_sslserver_subject_dn=CN=pki.kipuka.localhost,O=Kipuka Lab
$hsm_system
EOF
pkispawn -s CA -f /run/lab/ca.cfg

sed -i -e 's/^ca.ocsp=true$/ca.ocsp=false/' -e 's|^ca.Policy.rule.AuthInfoAccessExt.ad0_location=.*|ca.Policy.rule.AuthInfoAccessExt.ad0_location=http://ocsp.kipuka.localhost:2560/ocsp|' /etc/pki/pki-tomcat/ca/CS.cfg
certutil -L -d /var/lib/pki/pki-tomcat/alias -n ca_signing -a > ca.pem
cp ca.pem /opt/lab-ca.pem
if [[ ${LAB_PQC:-0} == 1 ]]; then
  bash /opt/scripts/admin-pqc.sh
  cp admin.pem ca_admin.cert
  bash /opt/scripts/profile-pqc.sh
else
  cp /root/.dogtag/pki-tomcat/ca_admin.cert .
fi
if [[ ${LAB_HSM:-0} == 1 ]]; then
  echo "KRYOPTIC_CONF=/etc/kryoptic-lab.conf" >> /etc/pki/pki-tomcat/tomcat.conf
  python3 /opt/scripts/vault.py seal "$(basename "$0" .sh)"
fi
