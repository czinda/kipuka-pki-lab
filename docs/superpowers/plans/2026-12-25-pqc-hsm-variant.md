# Post-quantum option for the HSM stacks: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `./lab --kryoptic --pqc` and `./lab --nethsm --pqc` stand up a Dogtag PKI with no classical asymmetric key, every private key on Kryoptic, and a `pqc` check that proves it.

**Architecture:** Two more rendered variants beside the existing two, on Dogtag 11.10.1 images. Provisioning scripts branch on `LAB_PQC`. Every key is generated on its token through NSS (`pki nss-cert-request --token`), so no key file ever exists. Agent operations in checks use the `pki` client with the token-held admin key.

**Tech stack:** bash, Python 3 (`cryptography` 50), podman, Dogtag 11.10.1, JSS 5.10.1, NSS 3.135, Kryoptic 1.5.5, 389-DS 3.3.1, OpenSSL 4.0.4, p11-kit 0.26.6.

**Spec:** `docs/superpowers/specs/2026-12-24-pqc-hsm-variant-design.md`

## Global constraints

- This repo has no unit tests; the lab commands are the tests. "Test" below means a lab command or a lint command with stated expected output.
- A full `up` takes 20 minutes or more. Wait for it to exit before running checks.
- Never edit `.build/*`; it is rendered. Never tear down or re-provision the plain, `--kryoptic` or `--nethsm` stacks. The PQC stacks are new and may be torn down by this plan only by their own names (`hsmq-*`, `nethsmq-*`, pods `kipuka-hsm-pqc`, `kipuka-nethsm-pqc`, volumes `hsmqstack-*`, `nethsmqstack-*`).
- All new behavior is gated on `LAB_PQC=1`. `./lab`, `./lab --kryoptic`, `./lab --nethsm` must render and behave exactly as before.
- No PIN, password or key reaches disk unencrypted, a log, or an image layer. Use `AGE_RECIPIENT` from the environment; for local runs use a throwaway `age-keygen` identity kept in the scratchpad, never the owner's real recipient.
- Algorithms: ML-DSA-65 for every signing key and certificate; ML-KEM-768 for KRA transport and storage; TLS 1.3 with `X25519MLKEM768`. No fallback: a check that meets a classical key or a classical-only handshake fails and names it.
- Commits: conventional, unsigned here (`git -c commit.gpgsign=false commit`), trailer `Assisted-by: Claude Code (claude.ai/code)`. Do not push.

## Names fixed by this plan

| | Embedded + PQC | Shared + PQC |
|---|---|---|
| Flags | `--kryoptic --pqc` (either order) | `--nethsm --pqc` (either order) |
| Render key / dir | `kryoptic-pqc` / `.build/kryoptic-pqc` | `nethsm-pqc` / `.build/nethsm-pqc` |
| Container prefix | `hsmq-` | `nethsmq-` |
| Pod | `kipuka-hsm-pqc` | `kipuka-nethsm-pqc` |
| Volume prefix | `hsmqstack-` | `nethsmqstack-` |
| State | `.state-hsm-pqc` | `.state-nethsm-pqc` |
| CA / KRA / EST / OCSP ports | 48443 / 49443 / 49444 / 42560 | 58443 / 59443 / 59444 / 52560 |
| Image | `localhost/kipuka-lab:kryoptic-11.10.1` | role containers as left; HSM `localhost/kipuka-lab:nethsm-11.10.1` |
| Rendered entry | `lab --rendered-pqc` | `lab --rendered-nethsm-pqc` |
| Binaries | `.build/kipuka-pqc`, `.build/hoike-pqc` | same |

Token object labels (the NSS nickname becomes the key label):

| Token | Labels |
|---|---|
| `LAB-ca` | `ca_signing`, `ca_ocsp_signing`, `ca_audit_signing`, `sslserver`, `subsystem`, `lab-admin` |
| `LAB-kra` | `kra_transport`, `kra_storage`, `kra_audit_signing`, `sslserver`, `subsystem` |
| `LAB-ds` | `Server-Cert` |
| `LAB-est` | `tls-server`, `dogtag-agent` |
| `LAB-ocsp` | `ocsp-signing`, `bundle-seal` |

Profiles: `caMLDSAServerCert` (shipped) for TLS server certificates; `caMLDSAUserCert` (shipped, enabled by the lab) for agent and probe-client certificates; `caMLDSAOCSPCert` (lab clone of `caOCSPCert` with `keyType=MLDSA`, `keyParameters=44,65,87`) for the responder and the seal.

## Calls made in this plan (owner to check)

1. **`patches/` is not split by version.** The spec said to split it; the spike found 11.10.1 needs no patch, so the PQC image applies none and the directory stays as it is.
2. **Two PQC images, not three.** There is no PQC software-token stack, so `fedora45-11.10.1` and `kryoptic-11.10.1` are one image.
3. **Checks act as an outside client.** `enroll` and `revocation` generate a disposable ML-DSA client key in the check process, write it to tmpfs for the TLS library, and delete it before exiting. It is a subscriber's key, not a lab key. The `pqc` check's key-file scan runs with no other check in flight.
4. **Admin key lives on `LAB-ca`**, generated before install and handed to the installer as a request (`pki_admin_csr_path`).

## Assumed, not yet measured

The spike proved the paths this plan leans on, except these. Each is checked at the step named; if one is false, stop and rule on it under superpowers:executing-plans, and never fall back to a file key or a classical key.

- The installer accepts an admin request whose key is on the token (`pki_admin_csr_path`). The option exists in 11.10.1; it was not run. Task 3 Step 6.
- The `pki` client authenticates with a client key held on Kryoptic. Proven with the key in a software database and for the server side on the token. Task 3 Step 6.
- A key generated through NSS takes the certificate's nickname as its PKCS #11 label after import, so kipuka and hoike can find it by label. Seen for the Dogtag system keys. Task 3 Step 1.
- hoike `main` signs on Kryoptic with live nonces. Read from code only. Task 6 Step 5.

## Prerequisites in other repositories

Tasks 6 and 7 need builds of hoike and kipuka that do not exist yet. Each needs its own plan in its own repository; this plan only fixes what the lab will consume. Sizes are from reading the code, not from running it.

| Repo | Change | Lab consumes |
|---|---|---|
| hoike | Seal key on PKCS #11 (about 100 to 250 lines) | `[ca.seal_signing_key]` with the same fields as `[ca.signing_key]`: `type = "pkcs11"`, `module`, `token_label`, `key_label`, `pin_env` |
| kipuka | rustls provider `rustls-native-ossl`; TLS 1.3 only; groups limited to `X25519MLKEM768` | Behavior when `[tls] pqc_only = true` |
| kipuka | ML-DSA in the PKCS #11 TLS signer (about 60 to 100 lines) | `[tls] key_file = "pkcs11:token=LAB-est;object=tls-server;type=private"` |

> **Correction after Task 3 (measured on Kryoptic 1.5.5).** A key generated
> by `pki nss-cert-request` has no `CKA_LABEL`. Only the certificate object
> carries the label, and the key shares its `CKA_ID`. So `key_label` and
> `object=…;type=private` in this table, and in Tasks 6 and 7, do not find a
> key as written. Before the hoike and kipuka work starts, pick one: look the
> key up by certificate label and then `CKA_ID`, or have `token-key.sh` set
> the label on the key after generation and assert it.
| kipuka | Dogtag client over rustls with a PKCS #11 client key (about 150 to 350 lines) | `[dogtag] agent_key_file = "pkcs11:token=LAB-est;object=dogtag-agent;type=private"` |

The config names in the right-hand column are this plan's proposal; if those repositories choose others, change Tasks 6 and 7 to match. Tasks 1 to 5 do not depend on any of this.

## Review focus

1. A classical key that the token listing misses: a key in an NSS software database (`key4.db`) of the CA, KRA, directory or a client database. The `pqc` check must list software-token keys too and fail on any.
2. A TLS listener that still accepts a classical-only handshake (directory port 636, kipuka 9443). Probed per listener in Task 5.
3. Classical stacks changed by accident: rendered `.build/kryoptic` and `.build/nethsm` must be byte-identical before and after this branch. Pinned in Task 1.
4. A secret in the installer's config or log left on disk when install fails. Same handling as today's `ca.sh` and `kra.sh` traps; pinned in Task 3.
5. `keygen` reached on a PQC stack through `test` or CI. `test` must not call it; pinned in Tasks 1 and 9.

---

### Task 1: The `--pqc` flag, two rendered variants, and the refusals

**Files:**
- Modify: `lab`, `scripts/render.py`, `.github/workflows/ci.yml` (lint job only)

**Interfaces:**
- Produces: `python3 scripts/render.py kryoptic-pqc|nethsm-pqc`; env `LAB_PQC=1` in rendered runs; `VARIANTS` tuple gains a seventh element `version` (`"11.9.1"` or `"11.10.1"`) and render rewrites `11.9.1` in image tags to it.

- [ ] **Step 1: Record the baseline.** Run `python3 scripts/render.py && python3 scripts/render.py nethsm && (cd .build && find kryoptic nethsm -type f | sort | xargs shasum) > "$SCRATCH/render-before.txt"`, where `SCRATCH` is the session scratchpad directory.
- [ ] **Step 2: Write the failing lint.** In `ci.yml`'s "Render the HSM variants" step add the two PQC renders, `bash -n` on both rendered `lab` files, extend the leftover-name grep to the two new trees, and add: `! grep -rn '11\.9\.1' .build/kryoptic-pqc/lab .build/kryoptic-pqc/scripts .build/nethsm-pqc/lab .build/nethsm-pqc/scripts`.
- [ ] **Step 3: Run it.** Run the lint step's commands locally. Expected: `KeyError: 'kryoptic-pqc'`.
- [ ] **Step 4: Add the variants to `render.py`** with the names in the table above. Add `"pqc.sh"`, `"enroll.sh"` to `REWRITE_SCRIPTS`. Port maps: `{"18443":"48443","19443":"49443","9443":"49444","2560":"42560"}` and `{"18443":"58443","19443":"59443","9443":"59444","2560":"52560"}`.
- [ ] **Step 5: Parse the flag in `lab`.** Before the existing `if`, collect leading flags from `--kryoptic`, `--nethsm`, `--pqc` in any order. `--pqc` alone: print `--pqc needs --kryoptic or --nethsm; there is no post-quantum software-token stack` and exit 64. With `--pqc`, use `.state-hsm-pqc` or `.state-nethsm-pqc`, render the `-pqc` variant, and `exec bash lab --rendered-pqc` or `--rendered-nethsm-pqc`, which export `LAB_PQC=1` on top of what `--rendered` and `--rendered-nethsm` export. `export LAB_PQC=0` at the top beside `LAB_HSM=0`.
- [ ] **Step 6: Refuse `keygen` and drop it from `test`.** In the `case`: when `LAB_PQC == 1`, `keygen` prints `No server-side key generation on a post-quantum stack: Dogtag generates and archives only RSA and EC keys, and Kryoptic cannot unwrap ML-KEM keys. See docs/topologies.md.` and exits 64. `test` on PQC runs `status`, `enroll`, `revocation`, `pqc` (the last three arrive in Tasks 5 and 8; until then they exit 64 as unknown commands). Add `enroll` and `pqc` to the usage line.
- [ ] **Step 7: Verify.** Lint commands pass. `./lab --pqc status; echo $?` prints the message and `64`. `./lab --pqc --kryoptic keygen; echo $?` and `./lab --kryoptic --pqc keygen; echo $?` both print the keygen message and `64`. Re-run Step 1's checksum into a second file; `diff` of the two is empty.
- [ ] **Step 8: Commit** `feat(pqc): add the --pqc flag and two rendered variants`.

### Task 2: PQC images

**Files:**
- Create: `Containerfile.pqc`
- Modify: `Containerfile.nethsm` (add `ARG BASE=localhost/kipuka-lab:kryoptic-11.9.1` and `FROM ${BASE}`), `lab` (build branch), `build-kipuka/build.sh`, `build-hoike/build.sh`

**Interfaces:**
- Produces: images `kryoptic-11.10.1`, `nethsm-11.10.1`; label `kipuka.pqc-image` holding `cksum` of `Containerfile.pqc Containerfile.nethsm`; build scripts honor `KIPUKA_COMMIT`, `KIPUKA_OUTPUT`, `HOIKE_COMMIT`, and skip their patch when `KIPUKA_PATCH=none` / `HOIKE_PATCH=none`.

- [ ] **Step 1: Write the image test** as the last `RUN` of `Containerfile.pqc`, so a wrong image fails to build: `rpm -q dogtag-pki-ca dogtag-pki-kra | grep -c '11\.10\.1' | grep -qx 2`; `test -e /usr/share/pki/server/examples/installation/kra-pqc.cfg`; `! grep -E 'CURVE25519|SECP(256|384|521)R1' /etc/crypto-policies/back-ends/nss.config`; `grep -q mlkem768x25519 /etc/crypto-policies/back-ends/nss.config`.
- [ ] **Step 2: Write `Containerfile.pqc`.** `FROM quay.io/fedora/fedora:45`; `dnf -y --setopt=install_weak_deps=False install dogtag-pki-ca-11.10.1 dogtag-pki-kra-11.10.1 dogtag-pki-tools-11.10.1 dogtag-pki-server-11.10.1 python3-dogtag-pki-11.10.1 389-ds-base openldap-clients openssl nss-tools procps-ng krb5-libs tar kryoptic opensc`; remove `:CURVE25519`, `:SECP256R1`, `:SECP384R1`, `:SECP521R1` from `nss.config` with `sed`; the same `ENV KRYOPTIC_CONF` and one-slot `/etc/kryoptic-lab.conf` as `Containerfile.kryoptic`; then Step 1's `RUN`.
- [ ] **Step 3: Build branch in `lab`.** For `up` or `build` with `--pqc`: do not call `./lab build`; build `kryoptic-11.10.1` from `Containerfile.pqc` when its label is stale; for `--nethsm --pqc` also build `nethsm-11.10.1` with `--build-arg BASE=localhost/kipuka-lab:kryoptic-11.10.1 -f Containerfile.nethsm`. Then build the binaries if missing: `KIPUKA_COMMIT=$PQC_KIPUKA_COMMIT KIPUKA_PATCH=none KIPUKA_OUTPUT=$PWD/.build/kipuka-pqc bash build-kipuka/build.sh` and `HOIKE_COMMIT=$PQC_HOIKE_COMMIT HOIKE_PATCH=none bash build-hoike/build.sh "$PWD/.build/hoike-pqc"`. Define `PQC_KIPUKA_COMMIT` and `PQC_HOIKE_COMMIT` at the top of `lab`; until the prerequisite work lands they are empty and the binary builds are skipped with a one-line notice.
- [ ] **Step 4: Parameterize the two build scripts** as in Interfaces. Defaults keep today's commits and patches. hoike's build must enable the `pkcs11` and `dogtag-sync` features as it does today.
- [ ] **Step 5: Verify.** `./lab --kryoptic --pqc build` exits 0 and `podman image inspect localhost/kipuka-lab:kryoptic-11.10.1` succeeds. `./lab --nethsm --pqc build` likewise for `nethsm-11.10.1`. `podman build -f Containerfile.nethsm .` with no build arg still resolves to the 11.9.1 base (inspect the first `FROM` line of the build output).
- [ ] **Step 6: Commit** `feat(pqc): build Dogtag 11.10.1 images with a hybrid-only NSS policy`.

### Task 3: A post-quantum CA and KRA with every key on the token

**Files:**
- Create: `scripts/token-key.sh`, `scripts/profile-pqc.sh`
- Modify: `scripts/ca.sh`, `scripts/kra.sh`, `scripts/finalize.sh`, `scripts/provision-ca.sh`, `lab` (`provision`)

**Interfaces:**
- Produces: `bash /opt/scripts/token-key.sh ROLE LABEL SUBJECT CSR_OUT` generates an ML-DSA-65 key on `LAB-ROLE` as the role's service user and writes a PKCS #10 request; `bash /opt/scripts/token-key.sh --import ROLE LABEL CERT_PEM` imports the issued certificate so the key takes `LABEL`. Both use an NSS database at `/run/lab/nss-ROLE` that holds no key, and a password file built from `/run/token/pin` on tmpfs.
- Produces: admin certificate at `/run/lab/admin.pem`, key `lab-admin` on `LAB-ca`. Scripts act as the admin with `pki -d /run/lab/nss-ca -f /run/lab/nss-ca/password.conf -U https://pki.kipuka.localhost:18443 -n LAB-ca:lab-admin ...`.

- [ ] **Step 1: Write `token-key.sh`.** Generate: `runuser -u OWNER -- pki -d DB -f PWCONF --token LAB-ROLE nss-cert-request --key-type MLDSA --key-strength 65 --subject SUBJECT --csr CSR_OUT`. Import: `pki -d DB -f PWCONF nss-cert-import --cert CERT_PEM LAB-ROLE:LABEL`. Owners as in `scripts/token.sh`. After generating, assert with `pkcs11-tool --list-objects --type privkey` that the new key reads `never extractable`.
- [ ] **Step 2: PQC branch in `ca.sh`.** When `LAB_PQC=1`: skip `trust.py`; first run `token-key.sh ca lab-admin "CN=PKI Administrator,O=Kipuka Lab" /run/lab/admin.csr`; add to `ca.cfg` the five blocks from `/usr/share/pki/server/examples/installation/ca-pqc.cfg` (`pki_<tag>_key_type=mldsa`, `_key_algorithm=ML-DSA-65`, `_key_size=65`, `_signing_algorithm=ML-DSA-65` for `ca_signing`, `ocsp_signing`, `audit_signing`, `sslserver`, `subsystem`) in place of the EC OCSP lines; set `pki_admin_key_type=mldsa`, `pki_admin_key_size=65`, `pki_admin_key_algorithm=ML-DSA-65`, `pki_admin_csr_path=/run/lab/admin.csr`, `pki_import_admin_cert=False`, `pki_client_admin_cert_p12=` unset. After `pkispawn`: `token-key.sh --import ca lab-admin /root/.dogtag/pki-tomcat/ca_admin.cert`, copy that certificate to `/run/lab/admin.pem`, and assert `! ls /root/.dogtag/pki-tomcat/*.p12`.
- [ ] **Step 3: PQC branch in `kra.sh`.** Skip `trust.py`; add the blocks from `kra-pqc.cfg` (ML-KEM-768 for `storage` and `transport` with empty `_signing_algorithm`; ML-DSA-65 for `audit_signing`, `sslserver`, `subsystem`); reuse the CA admin certificate (`pki_admin_cert_file=/run/lab/admin.pem`, `pki_import_admin_cert=True`).
- [ ] **Step 4: `profile-pqc.sh`.** Clone `caOCSPCert.cfg` to `caMLDSAOCSPCert.cfg` with the two `sed` edits, register it in `CS.cfg` (`profile.list`, `profile.caMLDSAOCSPCert.class_id=caEnrollImpl`, `profile.caMLDSAOCSPCert.config=<path>`), and set `enable=true` in `caMLDSAUserCert.cfg`. `finalize.sh` calls it instead of `profile.sh` on PQC, and skips the three KRA key-generation settings and the transport-certificate import (they serve only server-side key generation).
- [ ] **Step 5: Provision as far as the KRA.** With a throwaway `AGE_RECIPIENT`: `./lab --kryoptic --pqc up`. It will stop at `material.sh` (Task 6 rewrites it). Expected before that point: `hsmq-ca ready`, `hsmq-kra ready`.
- [ ] **Step 6: Verify.** In `hsmq-ca`: token listing shows six `ML-DSA-65` private keys, all `never extractable`; `certutil -K -d /var/lib/pki/pki-tomcat/alias` (software token) reports `no keys found`; `pki ... -n LAB-ca:lab-admin ca-user-find` lists `caadmin`. In `hsmq-kra`: two `ML-KEM-768` and three `ML-DSA-65` private keys. On both: no `ca.cfg`/`kra.cfg`/install log containing a password remains (`grep -rl pki_token_password /run /root /tmp` prints nothing).
- [ ] **Step 7: Commit** `feat(pqc): install the CA and KRA with ML-DSA and ML-KEM keys on the token`.

### Task 4: The directory server's key on its token

**Files:**
- Modify: `scripts/directory-tls.sh`, `scripts/entrypoint`, `scripts/check-token.sh`, `scripts/material.sh` (directory part only)

**Interfaces:**
- Consumes: `token-key.sh`, `caMLDSAServerCert`, `pki ... -n LAB-ca:lab-admin ca-cert-issue --profile P --csr-file F --output-file O`.
- Produces: `LAB-ds:Server-Cert`; `nsSSLToken: LAB-ds` in `dse.ldif`.

- [ ] **Step 1: Write the failing check.** In `check-token.sh`'s `ds` case under `LAB_PQC=1`: `expected=1`; `grep -q '^nsSSLToken: LAB-ds$' /etc/dirsrv/slapd-lab/dse.ldif`; `certutil -K -d sql:/etc/dirsrv/slapd-lab -f /etc/dirsrv/slapd-lab/pwdfile.txt 2>&1 | grep -q 'no keys found'`. Run `./lab --kryoptic --pqc tokens`. Expected: fails at `ds`.
- [ ] **Step 2: PQC branch in `directory-tls.sh`.** Generate with `token-key.sh ds Server-Cert "CN=ds.kipuka.localhost,O=Kipuka Lab" ds.csr` (run in the directory container), have the CA issue from `caMLDSAServerCert`, import as `LAB-ds:Server-Cert`. Write `pin.txt` (`Internal (Software) Token:<pwdfile>` and `LAB-ds:<pin>`), mode 600, owner `dirsrv`; it lives on the tmpfs `/etc/dirsrv` and inside the sealed snapshot only. While the server is stopped, `sed` `nsSSLToken: internal (software)` to `nsSSLToken: LAB-ds` in `dse.ldif`. No `ds.p12` is created or sent.
- [ ] **Step 3: `entrypoint`.** The `ds` case exports `KRYOPTIC_CONF=/etc/kryoptic-lab.conf` when `LAB_HSM=1` (harmless on the classical HSM stacks, where the key is not on the token; confirm their rendered output changes only by this line).
- [ ] **Step 4: Verify.** Re-provision the PQC stack (tear down only `kipuka-hsm-pqc` and `hsmqstack-*`). `./lab --kryoptic --pqc tokens` passes for `ds`, `ca`, `kra`. From `hsmq-ca`: `echo | openssl s_client -connect ds.kipuka.localhost:636 -CAfile /opt/lab-ca.pem` shows `Peer signature type: mldsa65`, `Negotiated TLS1.3 group: X25519MLKEM768`, `Verify return code: 0`.
- [ ] **Step 5: Commit** `feat(pqc): serve LDAPS from an ML-DSA key on the directory token`.

### Task 5: The `pqc` check, Dogtag side

**Files:**
- Create: `scripts/pqc.sh` (host side, loops roles), `scripts/pqc.py` (runs inside a role container)
- Modify: `lab`

**Interfaces:**
- Produces: `./lab <variant> --pqc pqc`. `pqc.py ROLE` prints one line per finding as `OK|FAIL|INFO <subject>: <detail>` and exits 1 on any `FAIL`. `pqc.sh` runs it in every role and exits non-zero if any did.

- [ ] **Step 1: Write `pqc.py` with these assertions**, each as its own function:
  - `token_keys(role)`: every private key on `LAB-<role>` is `ML-DSA-65` or `ML-KEM-768` and `never extractable`; secret keys are AES only.
  - `software_keys(role)`: every NSS database under `/var/lib/pki`, `/etc/pki/pki-tomcat`, `/etc/dirsrv`, `/root`, `/run/lab` holds no key.
  - `key_files(role)`: no file under `/run`, `/root`, `/etc/pki`, `/etc/dirsrv`, `/var/lib` matches `BEGIN .*PRIVATE KEY`, and no `*.p12`/`*.pfx` exists.
  - `certificates(role)`: every certificate on the token and in the NSS databases has subject key and signature algorithm in {ML-DSA-65, ML-KEM-768 (key only)}.
  - `repository()` (CA only): every certificate in `ou=certificateRepository` has an ML-DSA signature and an ML-DSA or ML-KEM key.
  - `tls(host, port)`: `openssl s_client` reports `mldsa65` and `X25519MLKEM768`; a second handshake with `-groups X25519:P-256:P-384` must fail; a third with `-tls1_2` must fail. Prints `INFO ... key exchange: hybrid X25519MLKEM768 (pure ML-KEM not offered by this TLS stack)`.
  - `kra_config()` (KRA only): transport and storage certificates carry ML-KEM-768 keys and `kra.storageUnit.wrapping.choice=2`.
  - `archival()` (KRA only): prints `INFO key archival: unavailable` followed by the three reasons from the spec. Never `OK`.
- [ ] **Step 2: Prove it can fail.** Run `pqc.py ca` inside the classical image against nothing: `podman run --rm -v ./scripts:/opt/scripts:ro localhost/kipuka-lab:kryoptic-11.9.1 bash -c 'openssl genrsa -out /run/x.key 2048 2>/dev/null; python3 /opt/scripts/pqc.py ca'`. Expected: exit 1 with `FAIL key file: /run/x.key`.
- [ ] **Step 3: Wire it.** `pqc)` in `lab`'s `case`, refused with exit 64 unless `LAB_PQC=1`. Listeners probed at this point: CA, KRA, directory. `est` is added in Task 7.
- [ ] **Step 4: Verify.** `./lab --kryoptic --pqc pqc` exits 0 for `ds`, `ca`, `kra`, with the archival `INFO` lines visible.
- [ ] **Step 5: Commit** `feat(pqc): add the pqc check for tokens, certificates and TLS`.

### Task 6: hoike with its responder and seal keys on the token

Blocked on the hoike prerequisite. Until then `PQC_HOIKE_COMMIT` is empty and this task cannot start.

**Files:**
- Create: `config/hoike-pqc.toml`
- Modify: `scripts/material.sh`, `scripts/finalize.sh`, `scripts/app-tokens.sh`, `scripts/reader.sh`, `scripts/health`, `scripts/check-token.sh`, `lab`

**Interfaces:**
- Consumes: `token-key.sh`, `caMLDSAOCSPCert`, hoike's `[ca.seal_signing_key]`.
- Produces: `LAB-ocsp:ocsp-signing`, `LAB-ocsp:bundle-seal`; `/run/lab/responder.pem`, `/run/lab/seal.pem`.

- [ ] **Step 1: Failing check.** `check-token.sh` `ocsp` under PQC: `expected=2`; `grep -c '^type = "pkcs11"' /run/lab/hoike.toml` is 2; neither `responder.key` nor `seal.key` exists. Run `tokens`; expected: fails at `ocsp`.
- [ ] **Step 2: `hoike-pqc.toml`.** Copy `config/hoike.toml`; set `sig_alg = "ml-dsa-65"`; remove `seal_key`; add `[ca.signing_key]` and `[ca.seal_signing_key]` as PKCS #11 blocks (`module = "/usr/lib64/pkcs11/libkryoptic_pkcs11.so"`, `token_label = "LAB-ocsp"`, `key_label = "ocsp-signing"` / `"bundle-seal"`, `pin_env = "LAB_PIN"`); keep `nonce_policy = "live"`, `ca_cert`, and `[gossip] enabled = false`. On the shared stack `module` is the p11-kit proxy; substitute `${LAB_PKCS11_MODULE}` at provisioning as `app-tokens.sh` does today.
- [ ] **Step 3: `material.sh` PQC branch.** No `openssl req -newkey`, no `seal.key`, no `agent.key`, no `ds.p12`. `reader.sh`'s issuer-key line assumes RSA (`PublicFormat.PKCS1`); for ML-DSA write the raw subject public key bits instead (`PublicFormat.Raw`).
- [ ] **Step 4: `finalize.sh` PQC branch for `ocsp`.** In the responder container: `token-key.sh ocsp ocsp-signing "CN=Hoike Signing,O=Kipuka Lab" ...` and `token-key.sh ocsp bundle-seal "CN=Hoike Lab Bundle Seal,O=Kipuka Lab" ...`; issue both from `caMLDSAOCSPCert` in the CA container; import both. `app-tokens.sh` is not called on PQC (it imports file keys).
- [ ] **Step 5: First run of hoike `main` on Kryoptic.** This was not run in the spike. Expected: `hsmq-ocsp ready`, and from `hsmq-ca` `openssl ocsp -issuer /opt/lab-ca.pem -cert /run/lab/responder.pem -url http://ocsp.kipuka.localhost:2560/ocsp -CAfile /opt/lab-ca.pem` prints `Response verify OK` and `: good`. If hoike fails here, use superpowers:systematic-debugging and record a ruling; do not fall back to a file key.
- [ ] **Step 6: Verify.** `tokens` passes for `ocsp`; `pqc` passes for `ocsp` including a new assertion `ocsp_response()`: a fresh response's signature algorithm is ML-DSA-65 and the newest bundle's seal verifies against `seal.pem` with an ML-DSA signature.
- [ ] **Step 7: Commit** `feat(pqc): run hoike with ML-DSA responder and seal keys on the token`.

### Task 7: kipuka with its TLS and agent keys on the token

Blocked on the kipuka prerequisite.

**Files:**
- Create: `config/kipuka-pqc.toml`
- Modify: `scripts/finalize.sh`, `scripts/check-token.sh`, `scripts/health`, `scripts/pqc.py`, `lab`

**Interfaces:**
- Consumes: `token-key.sh`, `caMLDSAServerCert`, `caMLDSAUserCert`.
- Produces: `LAB-est:tls-server`, `LAB-est:dogtag-agent`; `/run/lab/server.pem`, `/run/lab/agent.pem`; the agent certificate added to Dogtag's `Certificate Manager Agents` group for a user `kipuka-est`.

- [ ] **Step 1: Failing check.** `check-token.sh` `est` under PQC: `expected=2`; `key_file` and `agent_key_file` in `/etc/kipuka.toml` both start with `pkcs11:token=LAB-est;`; `! grep -q skip_mtls /etc/kipuka.toml`; neither `server.key` nor `agent.key` exists.
- [ ] **Step 2: `kipuka-pqc.toml`.** Copy `config/kipuka.toml`; `[tls] key_file` and `[dogtag] agent_key_file` as in the prerequisites table; `[tls] pqc_only = true`; `[dogtag] profile_id = "caMLDSAServerCert"`; remove `kra_url` and `sskg_profile_id`; `[est] serverkeygen = false`; add the `[hsm]` block `app-tokens.sh` writes today (`provider`, `library_path`, `token_label = "LAB-est"`, `pin = "env:LAB_PIN"`).
- [ ] **Step 3: `finalize.sh` PQC branch for `est`.** Generate both keys with `token-key.sh`; issue `tls-server` from `caMLDSAServerCert` (subject `CN=est.kipuka.localhost,O=Kipuka Lab`) and `dogtag-agent` from `caMLDSAUserCert` (subject `UID=kipuka-est,O=Kipuka Lab`); import both; in the CA container run `pki ... ca-user-add kipuka-est --fullName "Kipuka EST"`, `ca-user-cert-add kipuka-est --input /run/lab/agent.pem`, `ca-group-member-add "Certificate Manager Agents" kipuka-est`.
- [ ] **Step 4: Verify.** `hsmq-est ready`; `tokens` passes for `est`; `pqc` passes with `tls("est.kipuka.localhost", 9443)` added, including the two refused handshakes.
- [ ] **Step 5: Commit** `feat(pqc): run kipuka with ML-DSA TLS and agent keys on the token`.

### Task 8: Checks as a post-quantum client

**Files:**
- Create: `scripts/enroll.sh`, `scripts/enroll.py`, `scripts/probe-client.sh`
- Modify: `scripts/revocation.py`, `scripts/issue.py` callers, `lab` (`status`, `enroll`, `revocation`, `test`)

**Interfaces:**
- Produces: `probe-client.sh DIR` (CA container): generates an ML-DSA-65 key with `openssl genpkey` into `DIR/client.key` on tmpfs (mode 600), gets a certificate from `caMLDSAUserCert` through `pki ... -n LAB-ca:lab-admin ca-cert-issue`, writes `DIR/client.pem`. The caller removes `DIR` in a `trap`.
- Produces: `./lab <variant> --pqc enroll`.

- [ ] **Step 1: `enroll.py`.** As `scripts/revocation.py`'s first half, with `mldsa.MLDSA65PrivateKey.generate()` for the subscriber key, the request signed with ML-DSA (`.sign(key, None)`), TLS client identity from `probe-client.sh`, and assertions: the certificate's key equals the request's, its signature algorithm is ML-DSA-65, it verifies against `ca.pem`, and the OCSP AIA is the expected URL. Prints `Verified EST enrollment of an ML-DSA-65 key for <cn>`.
- [ ] **Step 2: `revocation.py` under `LAB_PQC`.** Same substitutions for the probe key and client identity; revoke with `pki ... ca-cert-revoke <serial> --reason Unspecified --force` instead of `issue.py`; the SHA-1 CertID round stays (a hash, not a key).
- [ ] **Step 3: `status` inside a container.** On PQC, replace the host `curl` loop with `podman exec lab-ca curl --noproxy '*' --cacert /opt/lab-ca.pem ...` for the same three URLs, because the host's OpenSSL may not verify ML-DSA.
- [ ] **Step 4: Verify.** `./lab --kryoptic --pqc test` runs `status`, `enroll`, `revocation`, `pqc` and exits 0. After it, `podman exec hsmq-ca find /run -name 'client.key'` prints nothing.
- [ ] **Step 5: Commit** `feat(pqc): enroll and revoke as an ML-DSA client`.

### Task 9: The shared-HSM PQC stack

**Files:**
- Modify: only what Step 2 shows is needed.

- [ ] **Step 1: Provision.** `./lab --nethsm --pqc up`. Expected: six containers healthy including `nethsmq-hsm`.
- [ ] **Step 2: Run every check.** `tokens`, `test`. Expected: pass, with `pqc` reading keys through the proxy module. Known difference to handle: in shared mode the directory, CA and KRA must not set `KRYOPTIC_CONF` to a local token (there is none); `token-key.sh` and `directory-tls.sh` must use `LAB_PKCS11_MODULE` and the `hsm.module` remote exactly as the classical shared stack does.
- [ ] **Step 3: Restart the HSM.** `podman stop -t 20 nethsmq-hsm`, then `./lab --nethsm --pqc start --identity-stdin < identity`, then `tokens` and `test`. Expected: pass.
- [ ] **Step 4: Classical stacks untouched.** Repeat Task 1 Step 7's checksum comparison against the baseline; the only permitted difference is the one `entrypoint` line from Task 4.
- [ ] **Step 5: Commit** `feat(pqc): run the post-quantum stack on the shared HSM`.

### Task 10: CI and documentation

**Files:**
- Modify: `.github/workflows/ci.yml`, `docs/topologies.md`, `AGENTS.md`, `patches/README.md`, `README` section on state encryption if present

- [ ] **Step 1: CI.** Two more `stack` matrix entries: `kryoptic-pqc` (`--kryoptic --pqc`) and `nethsm-pqc` (`--nethsm --pqc`). Add a matrix field `pqc: true|false`. Steps that call `keygen` get `if: !matrix.pqc`; add a step `Post-quantum checks` with `./lab ${{ matrix.flag }} test` for `matrix.pqc`; the stop/unlock step runs `test` instead of `keygen` there. The HSM-restart step also covers `nethsm-pqc` with its own container name.
- [ ] **Step 2: `docs/topologies.md`.** Add the two columns from "Names fixed by this plan"; correct the existing statement about which keys are files on the classical HSM stacks (`seal.key`, `agent.key` and the admin PKCS #12 are files there); add a "Post-quantum stacks" section: what is ML-DSA and ML-KEM, hybrid key exchange and why, no `keygen` and the three reasons, and that `age` state encryption uses X25519 and is outside the check.
- [ ] **Step 3: `AGENTS.md`.** Topology table rows, the new container prefixes under "Things agents often get wrong", `pqc` and `enroll` in the commands list. `patches/README.md`: one paragraph saying the 11.10.1 images apply no patch and why.
- [ ] **Step 4: Verify.** Lint job commands pass locally. `grep -c 'pqc' .github/workflows/ci.yml` is non-zero and the YAML parses (`python3 -c 'import yaml,sys; yaml.safe_load(open(".github/workflows/ci.yml"))'`).
- [ ] **Step 5: Commit** `ci,docs: cover the post-quantum stacks`.
