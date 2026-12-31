# Lab topologies

The lab runs the same five-role PKI (directory, CA, KRA, EST, OCSP) in three
topologies. They differ only in where private keys live. All three can run at
the same time: each has its own pod, container names, volumes, host ports and
state directory.

| | Plain | Embedded HSM | Shared HSM |
|---|---|---|---|
| Command | `./lab <cmd>` | `./lab --kryoptic <cmd>` | `./lab --nethsm <cmd>` |
| Keys live in | NSS softoken in each container | A Kryoptic token inside each container | One Kryoptic container, five partitions |
| Pod | `kipuka-stack` | `kipuka-hsm` | `kipuka-nethsm` |
| Containers | `lab-<role>` | `hsm-<role>` | `nethsm-<role>`, plus `nethsm-hsm` |
| Volumes | `stack-*` | `hsmstack-*` | `nethsmstack-*` |
| State directory | `.state` | `.state-hsm` | `.state-nethsm` |
| CA / KRA / EST / OCSP ports | 18443 / 19443 / 9443 / 2560 | 28443 / 29443 / 29444 / 12560 | 38443 / 39443 / 39444 / 32560 |
| Image | `fedora45-11.9.1` | `kryoptic-11.9.1` | `nethsm-11.9.1` |

Roles are `ds`, `ca`, `kra`, `est` and `ocsp`. All ports bind to `127.0.0.1`.

Both HSM topologies also have a post-quantum form, selected by adding `--pqc`.
These are separate stacks again, with their own names:

| | Embedded HSM, post-quantum | Shared HSM, post-quantum |
|---|---|---|
| Command | `./lab --kryoptic --pqc <cmd>` | `./lab --nethsm --pqc <cmd>` |
| Pod | `kipuka-hsm-pqc` | `kipuka-nethsm-pqc` |
| Containers | `hsmq-<role>` | `nethsmq-<role>`, plus `nethsmq-hsm` |
| Volumes | `hsmqstack-*` | `nethsmqstack-*` |
| State directory | `.state-hsm-pqc` | `.state-nethsm-pqc` |
| CA / KRA / EST / OCSP ports | 48443 / 49443 / 49444 / 42560 | 58443 / 59443 / 59444 / 52560 |
| Image | `kryoptic-11.10.1` | `kryoptic-11.10.1`, HSM `nethsm-11.10.1` |

There is no post-quantum plain stack. See [Post-quantum stacks](#post-quantum-stacks).

The embedded HSM topology also has fixed-size RSA forms, selected by adding
`--rsa 2048`, `--rsa 3072` or `--rsa 4096`. Without the flag the installer's
default key sizes apply. With it, the CA signing, audit, TLS server, subsystem
and administrator keys, the KRA storage and transport keys, the DS and EST
server keys and the subscriber key that `revocation` enrolls are all RSA of
that size. The OCSP responder key stays P-256, as on the other classical
stacks. These stacks exist to compare key sizes, so each is separate again:

| | RSA 2048 | RSA 3072 | RSA 4096 |
|---|---|---|---|
| Command | `./lab --kryoptic --rsa 2048 <cmd>` | `./lab --kryoptic --rsa 3072 <cmd>` | `./lab --kryoptic --rsa 4096 <cmd>` |
| Pod | `kipuka-hsm-rsa2048` | `kipuka-hsm-rsa3072` | `kipuka-hsm-rsa4096` |
| Containers | `rsa2048-<role>` | `rsa3072-<role>` | `rsa4096-<role>` |
| Volumes | `rsa2048stack-*` | `rsa3072stack-*` | `rsa4096stack-*` |
| State directory | `.state-hsm-rsa2048` | `.state-hsm-rsa3072` | `.state-hsm-rsa4096` |
| CA / KRA / EST / OCSP ports | 20443 / 21443 / 21444 / 22560 | 23443 / 24443 / 24444 / 25560 | 26443 / 27443 / 27444 / 28560 |
| Image | `kryoptic-11.9.1` | `kryoptic-11.9.1` | `kryoptic-11.9.1` |

`--rsa` needs `--kryoptic` and cannot be combined with `--pqc`.

## Commands

Every topology takes the same commands:

```bash
./lab --nethsm up          # build images if needed, then provision or start
./lab --nethsm status      # health of each role plus HTTPS checks
./lab --nethsm keygen      # EST server-side key generation, end to end
./lab --nethsm revocation  # issue, revoke and check OCSP
./lab --nethsm tokens      # HSM stacks only: verify each role's keys
./lab --nethsm stop
./lab --nethsm logs kra
```

The post-quantum stacks have no `keygen`. They add `enroll` (EST enrollment of
an ML-DSA key) and `pqc` (key types on every token, every certificate, and what
each TLS listener accepts). `test` runs `status`, `enroll`, `revocation` and
`pqc` there.

The first `up` needs `AGE_RECIPIENT` set to your age public key. Secrets in the
state directory are encrypted to it. A later `up` or `start` reads the matching
private key from 1Password (`AGE_OP_REF`), or from standard input with
`start --identity-stdin`.

## EST admin API

Each EST server serves kipuka's admin API under `/admin` on its EST port, for
a monitoring client. It accepts one credential, a read-only auditor bearer
token; there is no operator token, so nothing can be changed through it.

```bash
./lab --kryoptic auditor-token    # print the stack's auditor token
./lab --kryoptic auditor-enable   # once, on an HSM stack provisioned before this
```

The token is made at provisioning and lives on tmpfs in the EST container
(`/run/lab/auditor.token`). The plain stack keeps it in `material.age`; an HSM
stack keeps it in the EST server's sealed vault. `auditor-token` writes it to
standard output and nowhere else. `test` checks that the API answers 401
without the token and 200 with it.

`auditor-enable` restarts the EST server with the PIN already on its tmpfs,
so it needs no age identity. `/admin/health` reports the server as unhealthy
because kipuka counts its local CA, which has no signing key here: Dogtag
signs.

## How the variants are produced

The scripts in `scripts/` and `lab` are written for the plain stack.
`scripts/render.py` copies them into `.build/kryoptic` or `.build/nethsm` and
rewrites container names, the pod, volume prefixes and ports. The wrapper then
runs the rendered copy with `LAB_HSM=1`, and for the shared stack also
`LAB_HSM_SHARED=1`. Edit the sources, never the rendered copies: every
`./lab --kryoptic` or `./lab --nethsm` call renders again.

HSM-only behavior in the scripts is guarded on those two variables, so the
plain stack is unaffected by it.

## Shared HSM

`nethsm-hsm` runs Kryoptic behind `p11-kit server` and exposes one unix socket,
`/run/hsm/hsm.sock`, on a volume mounted into every role container. Roles load
`/usr/lib64/p11-kit-proxy.so`, which forwards PKCS #11 calls to that socket.

Kryoptic holds one partition per role. The slot order is fixed:

| Slot | Token label | Role |
|---|---|---|
| 1 | `LAB-ds` | Directory |
| 2 | `LAB-ca` | CA |
| 3 | `LAB-kra` | KRA |
| 4 | `LAB-est` | EST (kipuka) |
| 5 | `LAB-ocsp` | OCSP (hoike) |

Each partition has its own user PIN. A role container holds only its own PIN,
so it can see the other tokens but cannot log in to them. The token databases
are on a named volume, so restarting `nethsm-hsm` keeps all keys. After an HSM restart, run
`./lab --nethsm start`: it restarts every role, because their open sessions
died with the old HSM process.

## Configuration on the HSM stacks

In both HSM stacks, CA and KRA configuration under `/etc/pki` and the directory
instance under `/etc/dirsrv` are on tmpfs. They are restored at each start from
a sealed per-role vault (`scripts/vault.py`) whose wrap key never leaves the
HSM. An edit made in a running container is lost on restart unless it is sealed
again. Make lasting changes in `scripts/finalize.sh`, before its snapshot step.

On the classical HSM stacks a few private keys are not on the HSM. The
directory server's LDAPS key stays in the instance's NSS softoken, which exists
on disk only inside the sealed vault; the `LAB-ds` partition holds only the
vault's wrap key. hoike's bundle seal key (`seal.key`), kipuka's Dogtag agent
key (`agent.key`) and the administrator's PKCS #12 are files on tmpfs, and on
disk only inside each role's sealed vault, which is on a podman volume. The
state directory does not hold them, so a copy of `.state-hsm` is not a backup
of these keys. On the post-quantum stacks all of these are on tokens.

## Post-quantum stacks

Every key the lab holds is post-quantum and on a token:

- Signing keys are ML-DSA-65: the CA, every TLS server and client certificate,
  OCSP responses, hoike's bundle seal, kipuka's Dogtag agent and the Dogtag
  administrator (`lab-admin` on `LAB-ca`).
- The KRA transport and storage keys are ML-KEM-768.
- TLS is 1.3 only with the hybrid group `X25519MLKEM768`. Classical groups,
  finite-field groups and TLS 1.2 are refused.

The key exchange is hybrid, not pure ML-KEM, because NSS does not offer pure
`MLKEM768` for TLS. The X25519 share is ephemeral; it is not a key the lab
holds. The `pqc` check reports the hybrid and does not fail on it.

There is no server-side key generation, so `./lab <variant> --pqc keygen` is
refused. Three things stand in the way:

1. Dogtag generates only RSA and EC keys on the server.
2. The KRA archives only ML-KEM keys, so a client's ML-DSA key cannot be
   archived either.
3. Kryoptic 1.5.5 cannot unwrap an ML-KEM private key, so the one case Dogtag
   supports fails on the HSM.

The KRA still installs and runs with its keys on the HSM. Clients generate
their own ML-DSA keys and enroll through EST.

Two things are outside the check. OCSP is served over plain HTTP, as OCSP
usually is; the responses are signed with ML-DSA-65. Lab state is encrypted
with `age` to an X25519 recipient, which is the operator's key, not the lab's.

The checks act as an outside client. `enroll` and `revocation` make a disposable
ML-DSA client key on tmpfs in the CA container and remove it when they exit.
Its certificate comes from `caMLDSAServerCert`, because kipuka accepts an ML-DSA
client certificate only with a subjectAltName and the client-auth usage.

kipuka and hoike are built from the commits pinned in `lab`
(`PQC_KIPUKA_COMMIT`, `PQC_HOIKE_COMMIT`) into `.build/kipuka-pqc` and
`.build/hoike-pqc`. After changing a pin, delete the matching binary so the
next `up` builds it again. A stack that is already provisioned keeps the binary
it was given: the binaries are copied into the containers only when a stack is
provisioned.

The Fedora release under the post-quantum image and the kipuka build is
`PQC_FEDORA` in `lab`. kipuka links OpenSSL dynamically, so both use the same
release; after changing it, delete `.build/kipuka-pqc`.

## Patches for Kryoptic

Both HSM images rebuild JSS and two Dogtag KRA classes with the patches in
`patches/`. Without them, EST server-side key generation fails on Kryoptic.
`patches/README.md` explains each change. `./lab` labels HSM images with a
checksum of the patches and rebuilds an image whose label does not match.

The post-quantum image applies no JSS or Dogtag patch. Dogtag 11.10.1 installs
with ML-DSA and ML-KEM keys on Kryoptic as shipped, and the patches serve
server-side key generation, which those stacks do not have. It does rebuild NSS
with one policy patch; see `patches/README.md`.

## Debugging PKCS #11 on the shared stack

To see every PKCS #11 call a role makes, with its return code:

```bash
podman exec nethsm-kra bash -c 'echo "log-calls: yes" >>/etc/pkcs11/modules/hsm.module'
```

Restart the stack, reproduce the problem, and read `podman logs nethsm-kra`.
The log includes key material arguments, so remove the line afterwards.
