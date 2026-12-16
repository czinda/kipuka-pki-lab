FROM quay.io/fedora/fedora:45
# Fedora 45 currently carries the 11.10 line. Keep the signed 11.9 packages together.
RUN set -eu; mkdir -p /tmp/rpms; \
    base=https://kojipkgs.fedoraproject.org/packages/dogtag-pki/11.9.1/2.fc45.3/data/signed/f577861e; \
    for pkg in dogtag-pki-base dogtag-pki-ca dogtag-pki-java dogtag-pki-server dogtag-pki-tools dogtag-pki-kra python3-dogtag-pki; do \
      arch=noarch; if [ "$pkg" = dogtag-pki-tools ]; then arch=$(uname -m); fi; \
      curl -fsSL --retry 3 "$base/$arch/$pkg-11.9.1-2.fc45.3.$arch.rpm" -o "/tmp/rpms/$pkg.rpm"; \
    done; \
    rpmkeys --checksig /tmp/rpms/*.rpm; \
    dnf -y --setopt=localpkg_gpgcheck=True --setopt=install_weak_deps=False install \
      /tmp/rpms/*.rpm 389-ds-base openldap-clients openssl openssl3-libs nss-tools procps-ng krb5-libs tar; \
    rpm -q dogtag-pki-ca dogtag-pki-kra; dnf clean all; rm -rf /tmp/rpms
