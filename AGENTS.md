# AGENTS.md — Project context for AI assistants

## Project objective

A local, podman-based lab that stands up a working Dogtag PKI and exercises it
end to end: 389 Directory Server, a Dogtag CA and KRA, an EST server (kipuka)
and an OCSP responder (hoike).

- **Success looks like**: `./lab up` gives a healthy stack on one machine, and
  `./lab test` proves issuance, EST server-side key generation with KRA
  archival, and revocation through OCSP. The same holds with keys on an HSM.
- **Non-goals**: this is a lab, not a production deployment. It is not hardened
  for multi-user hosts and its HSM is a software token.

## How we work (agentic first)

- **Human role**: intent, architecture trade-offs, security-sensitive decisions,
  final review and merge.
- **Agent role**: implementation drafts, refactors, tests, docs. A human
  familiar with the area reviews everything.
- **Issues**: prefer Goal + Acceptance criteria. Designs and plans live in
  `docs/superpowers/`.

## Architecture (high level)

Five roles run as containers in one pod: `ds`, `ca`, `kra`, `est`, `ocsp`.
The lab has three topologies that differ only in where private keys live, and
a post-quantum form of the two HSM ones:

| Command | Topology | Keys |
|---|---|---|
| `./lab` | Plain | NSS softoken in each container |
| `./lab --kryoptic` | Embedded HSM | A Kryoptic token inside each container |
| `./lab --nethsm` | Shared HSM | One Kryoptic container (`nethsm-hsm`) serving five partitions over a p11-kit unix socket |
| `./lab --kryoptic --pqc` | Embedded HSM, post-quantum | As embedded, with ML-DSA and ML-KEM keys only (`hsmq-*`) |
| `./lab --nethsm --pqc` | Shared HSM, post-quantum | As shared, with ML-DSA and ML-KEM keys only (`nethsmq-*`) |
| `./lab --kryoptic --rsa BITS` | Embedded HSM, fixed RSA size | As embedded, with every RSA system key at 2048, 3072 or 4096 bits (`rsaBITS-*`) |

Each topology has its own pod, container names, volumes, ports and state
directory, so all of them can run together. See
[docs/topologies.md](docs/topologies.md) for names, ports, the slot layout and
debugging.

## Repository layout

| Path | Purpose |
|------|---------|
| `lab` | Entry point: `build`, `up`, `start`, `stop`, `status`, `keygen`, `enroll`, `revocation`, `pqc`, `tokens`, `auditor-enable`, `auditor-token`, `test`, `logs` |
| `scripts/` | Provisioning and check scripts, written for the plain stack |
| `scripts/render.py` | Renders the HSM variants into `.build/kryoptic`, `.build/nethsm` and their `-pqc` forms |
| `config/` | kipuka and hoike configuration |
| `Containerfile*` | Base image, plus the Kryoptic and shared-HSM images |
| `patches/` | JSS and Dogtag patches built into the HSM images |
| `build-kipuka/`, `build-hoike/` | Build the EST and OCSP binaries |
| `docs/` | Topology reference, designs and plans |
| `.state*`, `.build/` | Generated, git-ignored. Encrypted secrets and rendered scripts |

## Conventions

- **Checks**: `./lab <variant> test`, and `tokens` on the HSM stacks, must pass
  before merge. There is no unit-test suite; the lab commands are the tests.
- **Commits**: conventional commits, with `Assisted-by:` or `Generated-by:` per
  `REDHAT.md` when AI assisted.
- **Secrets**: never commit credentials. State is encrypted with `age` to
  `AGE_RECIPIENT`. PINs and keys must not reach disk unencrypted, logs or image
  layers.
- **Gating**: HSM-only behavior is guarded on `LAB_HSM` and `LAB_HSM_SHARED` so
  the plain stack keeps its behavior.

## Things agents often get wrong here

- Editing files under `.build/kryoptic`, `.build/nethsm` or their `-pqc` forms. They are rendered
  from `lab`, `scripts/` and `config/` on every HSM command and overwritten.
- Using `lab-<role>` names against an HSM stack. Sources say `lab-ca`; the
  running containers are `hsm-ca` or `nethsm-ca`, and `hsmq-ca` or `nethsmq-ca`
  on the post-quantum stacks.
- Expecting `keygen` on a post-quantum stack. It is refused; `enroll` and `pqc`
  are the checks there. HSM-only post-quantum behavior is guarded on `LAB_PQC`.
- Editing `CS.cfg` in a running HSM-stack CA or KRA and expecting it to last.
  `/etc/pki` is tmpfs there and is restored from a sealed vault on restart.
  Change `scripts/finalize.sh` before its snapshot step instead.
- Assuming softoken behavior on Kryoptic. It grants a key only the attributes
  its template asks for and lacks deprecated mechanisms (3DES,
  `CKM_AES_KEY_WRAP_PAD`). See `patches/README.md`.
- Tearing down or re-provisioning a stack without asking. That destroys its keys
  and replaces the encrypted state.
- Testing while provisioning is still running. Wait for the `up` command to
  exit before running checks.

## Key links

- Topologies: [docs/topologies.md](docs/topologies.md)
- HSM patches: [patches/README.md](patches/README.md)
- Shared-HSM design: [docs/superpowers/specs/2026-12-16-shared-hsm-variant-design.md](docs/superpowers/specs/2026-12-16-shared-hsm-variant-design.md)
- Policy: [REDHAT.md](REDHAT.md), [CONTRIBUTING.md](CONTRIBUTING.md)
