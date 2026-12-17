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

The first `up` needs `AGE_RECIPIENT` set to your age public key. Secrets in the
state directory are encrypted to it. A later `up` or `start` reads the matching
private key from 1Password (`AGE_OP_REF`), or from standard input with
`start --identity-stdin`.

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

The directory server's LDAPS key is the one private key not on the HSM. 389-DS
fails to start TLS with its key on a Kryoptic token, so the key stays in the
instance's NSS softoken, which exists on disk only inside the sealed vault. The
`LAB-ds` partition holds only the vault's wrap key.

## Patches for Kryoptic

Both HSM images rebuild JSS and two Dogtag KRA classes with the patches in
`patches/`. Without them, EST server-side key generation fails on Kryoptic.
`patches/README.md` explains each change. `./lab` labels HSM images with a
checksum of the patches and rebuilds an image whose label does not match.

## Debugging PKCS #11 on the shared stack

To see every PKCS #11 call a role makes, with its return code:

```bash
podman exec nethsm-kra bash -c 'echo "log-calls: yes" >>/etc/pkcs11/modules/hsm.module'
```

Restart the stack, reproduce the problem, and read `podman logs nethsm-kra`.
The log includes key material arguments, so remove the line afterwards.
