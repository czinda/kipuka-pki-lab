#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run inside the dedicated KRA container after the CA and DS are ready.
lab=/run/lab
for file in admin.pw client.pw ds.pw ca.pem; do
    [[ -s "$lab/$file" ]] || { echo "Missing required input: $file" >&2; exit 1; }
done
if [[ -e /var/lib/pki/pki-tomcat/kra/conf/CS.cfg ]]; then
    echo "KRA already configured; refusing to overwrite." >&2
    exit 1
fi
install -m 644 "$lab/ca.pem" /etc/pki/ca-trust/source/anchors/lab.pem
update-ca-trust
export REQUESTS_CA_BUNDLE="$lab/ca.pem"

work=$(mktemp -d /run/kra-install.XXXXXX)
trap 'rm -rf "$work"' EXIT
admin_pw=$(<"$lab/admin.pw")
client_pw=$(<"$lab/client.pw")
ds_pw=$(<"$lab/ds.pw")
# INI values must not contain line breaks.
for value in "$admin_pw" "$client_pw" "$ds_pw"; do
    [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || { echo "Invalid password file" >&2; exit 1; }
done
hsm_defaults=""
hsm_system=""
if [[ ${LAB_HSM:-0} == 1 ]]; then
    export KRYOPTIC_CONF=/etc/kryoptic-lab.conf
    python3 /opt/scripts/trust.py
    [[ -s /run/token/pin ]] || { echo "Missing token PIN" >&2; exit 1; }
    hsm_defaults="pki_hsm_enable=True
pki_token_name=LAB-kra
pki_token_password=$(cat /run/token/pin)
pki_backup_keys=False"
    if [[ ${LAB_HSM_SHARED:-0} == 1 ]]; then
        # Shared HSM: register p11-kit-proxy in the instance NSS db so JSS can
        # see the remote LAB-kra partition (instance db has no nss-sysinit).
        hsm_defaults="$hsm_defaults
pki_hsm_libfile=${LAB_PKCS11_MODULE:-/usr/lib64/p11-kit-proxy.so}
pki_hsm_modulename=lab-hsm"
    fi
    hsm_system="pki_storage_token=LAB-kra
pki_transport_token=LAB-kra
pki_audit_signing_token=LAB-kra
pki_subsystem_token=LAB-kra
pki_sslserver_token=LAB-kra"
fi
cat > "$work/kra.cfg" <<CONFIG
[DEFAULT]
pki_instance_name=pki-tomcat
pki_hostname=kra.kipuka.localhost
pki_http_port=19080
pki_https_port=19443
pki_tomcat_server_port=19005
pki_ajp_port=19009
pki_san_inject=True
pki_san_for_server_cert=kra.kipuka.localhost
pki_server_database_password=$client_pw
pki_client_database_password=$client_pw
pki_client_pkcs12_password=$client_pw
pki_admin_password=$admin_pw
pki_ds_url=ldap://ds.kipuka.localhost:389
pki_ds_password=$ds_pw
pki_security_domain_uri=https://pki.kipuka.localhost:18443
pki_security_domain_user=caadmin
pki_security_domain_password=$admin_pw
pki_security_domain_hostname=pki.kipuka.localhost
pki_security_domain_https_port=18443
pki_issuing_ca_uri=https://pki.kipuka.localhost:18443
$hsm_defaults
[Tomcat]
pki_systemd_service_create=False
[KRA]
pki_ds_url=ldap://ds.kipuka.localhost:389
pki_ds_hostname=ds.kipuka.localhost
pki_key_id_generator=random
pki_request_id_generator=random
pki_ds_base_dn=o=pki-tomcat-KRA
pki_ds_database=pki-tomcat-KRA
pki_admin_email=kraadmin@example.invalid
pki_admin_name=kraadmin
pki_admin_uid=kraadmin
pki_admin_nickname=kraadmin
pki_transport_nickname=kra_transport
pki_storage_nickname=kra_storage
pki_audit_signing_nickname=kra_audit_signing
pki_subsystem_nickname=subsystem
pki_sslserver_nickname=sslserver
$hsm_system
CONFIG
# Installer output can contain sensitive material. Keep it private and remove it.
if ! pkispawn -s KRA -f "$work/kra.cfg" >"$work/install.log" 2>&1; then
    cp "$work/install.log" /run/kra-failure.log
    echo "KRA installation failed. Inspect the protected PKI installer logs in /var/log/pki." >&2
    exit 1
fi
echo "KRA installation completed."
if [[ ${LAB_HSM:-0} == 1 ]]; then
  echo "KRYOPTIC_CONF=/etc/kryoptic-lab.conf" >> /etc/pki/pki-tomcat/tomcat.conf
  python3 /opt/scripts/vault.py seal "$(basename "$0" .sh)"
fi
