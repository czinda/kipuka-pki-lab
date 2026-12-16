# Shared HSM variant (`kryoptic-hsm`) — design

**Date:** 2026-12-16
**Status:** Draft, awaiting approval
**Author:** Chris Zinda (with Claude Code)

## Intent and why

The lab today runs two topologies of the same dogtag/389-ds PKI stack:

1. **Plain** (`./lab`) — keys in NSS softtokens, per-role state volumes.
2. **Embedded HSM** (`./lab --kryoptic`) — each role container loads
   `libkryoptic_pkcs11.so` in-process against its **own** kryoptic sqlite
   token db, with its own PIN. (Internally this variant already uses the
   `hsm-` name prefix, the `kipuka-hsm` pod, and `.state-hsm`.)

Neither models how a real deployment consumes an HSM: in production, many
hosts/services share **one** network-reachable HSM appliance, each using
its own partition and PIN. We want a third topology that teaches that
integration shape:

3. **Shared HSM** (new) — one `kryoptic-hsm` container is the HSM. It runs
   `p11-kit server` exposing a kryoptic token over a unix-domain socket on
   a shared volume. Every PKI role (ds, ca, kra, est, ocsp) reaches its own
   **partition** (slot) on that one HSM via `p11-kit-proxy.so` + a
   `remote:` module directive — no per-role token db, no kryoptic module
   loaded in the PKI containers.

**Why now:** the embedded variant works; the natural next layer is the
central-HSM model. The user explicitly chose a *shared variant* and, when
offered, Approach **B**: a distinct third rendered stack that can run
**concurrently** with plain and embedded for side-by-side teaching/demo.

**Success looks like:** `./lab --nethsm up` brings up the full stack with
all five roles signing/issuing against partitions on the single
`kryoptic-hsm` container; `./lab --nethsm status` and the existing
`keygen`/`revocation` tests pass; and it coexists with `./lab` and
`./lab --kryoptic` without port, pod, volume, or state collisions.

## Spike results (crux risks already retired)

Before committing to this design we proved the unknowns with throwaway
containers. **Every PKCS#11 operation the lab's provisioning actually
depends on was exercised remotely, through `p11-kit-proxy.so`, from a
client container holding no token db and not even the `p11-kit-server`
package. All passed.**

- **Signing** (`SHA256-RSA-PKCS`): signed on a remote key, verified. Private
  key reported `sensitive, always sensitive, never extractable` and never
  left the HSM container. No network between client and HSM — the socket is
  filesystem-only.
- **Key generation** (`--keypairgen rsa:2048`): generated on the remote HSM;
  key is `sensitive, always sensitive, never extractable, local`. → CA/KRA
  in-token generation (`pki_hsm_enable`) can stay client-side.
- **Private-key import** (`--write-object --type privkey`): landed a private
  key on the remote token as `sensitive`. → DS (`directory-tls.sh`) and
  EST/OCSP (`app-tokens.sh`) key import survives unchanged in shape.
- **AES-GCM encrypt→decrypt roundtrip**: succeeded over the socket; the GCM
  mechanism parameters marshalled correctly through p11-kit RPC. →
  `vault.py`'s wrap-key sealing of config snapshots works remotely.

**Consequence:** the builder-check's largest concern — that remote keygen,
import, or AES-GCM might fail over p11-kit and force provisioning to be
relocated **into** the HSM container — is disproven. Per-role provisioning
stays in the role containers, over the proxy. The scripts change only *which
module* they load (proxy + `remote:` instead of `libkryoptic_pkcs11.so`),
not *where the work runs*.

**Established mechanism (F45 / p11-kit 0.26.6):**
- `p11-kit-client.so` is **not shipped** on Fedora 45. The client side is
  `/usr/lib64/p11-kit-proxy.so` + a file `/etc/pkcs11/modules/<name>.module`
  whose sole content is `remote: unix:path=<socket>`. (The
  `P11_KIT_SERVER_ADDRESS` env var configures a *server*, not the proxy — it
  does **not** wire the client.)
- Server: `p11-kit server -f -n <ABSOLUTE socket path> -p <module.so>
  'pkcs11:token=<LABEL>'`. The `-n` name must be **absolute**, or the socket
  lands in the process CWD instead of the shared volume.
- **NSS already routes through the proxy.** `directory-tls.sh` relies on
  "Fedora NSS already registers Kryoptic through p11-kit-proxy", i.e. NSS
  loads `p11-kit-proxy.so` by default. So pointing the proxy's `.module` at a
  `remote:` socket means NSS/JSS (ds/ca/kra) see the remote token with no
  extra registration — the dogtag path becomes "swap the local kryoptic
  `.module` for a remote one."
- kryoptic enforces PIN min length 8; the lab's 32-hex-char PINs satisfy
  this.

### Risks still open (to validate during build, not blockers)

- **Long-lived, concurrent JSS/dogtag sessions over the socket.** The spikes
  were one-shot `pkcs11-tool` calls. dogtag's Tomcat opens the token once and
  signs for the life of the process, with CA/KRA/OCSP possibly active at
  once. Whether `p11-kit server` sustains long-lived authenticated sessions
  and concurrent clients is unproven and feeds the one-server-vs-five-
  processes and healthcheck decisions. Validate early with a real
  `pki-server` running, not just at provisioning time.
- **EST/OCSP custom binaries (`kipuka`/`hoike`) loading the proxy by path.**
  They take a PKCS#11 `library_path`/`module` string in their TOML
  (`app-tokens.sh`), which becomes `/usr/lib64/p11-kit-proxy.so`. The proxy
  presents a standard PKCS#11 interface (so low risk), but each binary's own
  loader enumerating the remote token is app-specific — confirm per binary.
- **Imported-key usage flags.** Remote import produced `Usage: none` (as the
  DER PKCS#8 import carries no usage attributes — same as the local path
  today). Confirm DS TLS still works, or add explicit `--usage-*` on import.

## Goals

- A third, independently runnable stack: `./lab --nethsm {build,up,start,stop,status,...}`.
- One `kryoptic-hsm` container is the only holder of key material.
- **Per-role partitions:** one kryoptic db, five slots, one token + PIN per
  role — preserving the existing per-role PIN isolation model.
- Reuse the existing render/variant machinery ([render.py](../../../scripts/render.py))
  so the new stack is generated, not hand-maintained.
- Coexist with plain and embedded: distinct pod, container-name prefix,
  published ports, state dir, and volume prefix.

## Non-goals

- Replacing or removing the plain or embedded variants (that was Approach C,
  rejected).
- A real network transport (TCP/TLS/vsock). The shared HSM is reached over a
  unix socket on a shared volume; "network HSM" realism is in the
  *topology* (one shared partitioned HSM), not the wire. A TCP/vsock
  transport is a possible later layer, explicitly out of scope here.
- Hardening the HSM container as if it were a real appliance (secure boot,
  tamper, rate-limiting). This is a lab.
- Changing how the plain/embedded variants work.

## Anti-goals (these would make it a failure even if it "runs")

- The PKI role containers still carrying their own key material or kryoptic
  token dbs — then it isn't really a shared HSM.
- Any role able to unlock another role's partition (shared/global PIN).
- Collisions that make the three stacks mutually exclusive at runtime.

## Constraints

- Fedora 45, dogtag-pki 11.9.1, 389-ds, podman 6.2 rootless, pod with
  `--share=net,ipc`.
- Client wiring must be `p11-kit-proxy.so` + `remote:` .module (no
  `p11-kit-client.so` on F45).
- dogtag/389-ds reach PKCS#11 through **NSS/JSS**, which must be pointed at
  the proxy module and must refer to the HSM token by label. This is the
  main remaining integration unknown (see Risks).
- age-encrypted PIN backup and the `op read`-based unlock flow
  ([kryoptic.sh](../../../scripts/kryoptic.sh)) should carry over in shape.
- Secrets stay out of git; `.state-nethsm/` is gitignored like the others.

## Approaches considered

- **A — shared as a sub-mode of `--kryoptic`.** Add `--shared` on top of the
  kryoptic stack. Least new surface, but overloads one stack and can't run
  embedded and shared at once. *Rejected:* user wants side-by-side (B).
- **B — distinct third rendered stack (chosen).** New prefix/pod/ports/state,
  generated by `render.py`, with a new `kryoptic-hsm` role container.
  Heaviest plumbing, but the three topologies coexist and demo side by side.
- **C — replace `--kryoptic` with shared-only.** Smallest surface; throws
  away the working embedded model. *Rejected:* contradicts "keep both."

## How it will be built (decided)

### Launcher / variant selection
- Add `--nethsm` to the [lab](../../../lab) launcher, parallel to
  `--kryoptic`. It sets `LAB_HSM=1` **and** a new `LAB_HSM_SHARED=1`,
  builds the shared image if absent, renders into `.build/nethsm`, and
  `exec`s the rendered launcher with `--rendered`.
- A third rename pass is added to [render.py](../../../scripts/render.py):
  when targeting nethsm, rewrite `lab-`/`stack-`/`kipuka-stack` to
  `nethsm-`/`nethsmstack-`/`kipuka-nethsm`, map ports to a **third** unused
  band (e.g. 38443/39443/39444/22560), and symlink `.state` →
  `../../.state-nethsm`. render.py is refactored to take the target
  prefix/ports/state as a parameter instead of hardcoding the kryoptic set.

### The `kryoptic-hsm` container
- New image `localhost/kipuka-lab:nethsm-11.9.1` = kryoptic image +
  `p11-kit-server` (the existing [Containerfile.p11](../../../.build/Containerfile.p11)
  becomes a tracked `Containerfile.nethsm`).
- New role `hsm` in `create.sh`'s creation list for the nethsm stack. It
  owns: a kryoptic config declaring **five slots** (ds, ca, kra, est, ocsp),
  each `dbtype=sqlite` at `/var/lib/token/<role>.sql`; a persistent token
  volume; and a shared socket volume mounted at `/run/hsm`.
- Its entrypoint/healthcheck runs `p11-kit server -f` per partition (or one
  server exposing all five slots — to be settled by the builder; see
  "left to the builder"), writing sockets under `/run/hsm/`.

### Token provisioning (nethsm variant of `kryoptic.sh`)
- `new_tokens()` still generates a per-role PIN/SO pair and age-seals them to
  `.state/pins.age`, but **init happens inside `lab-hsm`** against each slot,
  not inside each role container.
- `token_access`/`unlock`/`start_tokens` operate against `lab-hsm` slots; the
  per-role `token.sh init` path is replaced by per-slot init on the HSM.

### Client wiring (PKI role containers)
- Role containers in the nethsm stack do **not** mount a token db and do
  **not** use `libkryoptic_pkcs11.so`. Instead each gets
  `/etc/pkcs11/modules/hsm.module` → `remote: unix:path=/run/hsm/<role>.sock`
  and uses `/usr/lib64/p11-kit-proxy.so`.
- NSS/JSS for ds/ca/kra is pointed at the proxy module and references the
  per-role HSM token by label (`LAB-<role>`). Exact NSS registration
  (`modutil -add` into each instance's NSS DB vs. relying on proxy
  auto-discovery) is the one integration detail to validate first in build.

### Shared socket transport
- A podman volume (`nethsmstack-hsm-sock`) mounted at `/run/hsm` in the HSM
  container and every role container. Sockets are created with an absolute
  `-n /run/hsm/<role>.sock`. Socket file perms + `p11-kit server -u/-g`
  restrict which uid may connect, matching each role's service user
  (pkiuser/dirsrv/nobody) where practical.

## What's left to the builder

- **One server, five slots** vs **five `p11-kit server` processes, one slot
  each.** Five processes give clean per-socket uid restriction (each role's
  socket owned by that role's user) at the cost of five daemons; one server
  is simpler but socket-level uid isolation is coarser. Builder picks based
  on whether `p11-kit server -u` can adequately gate a single multi-slot
  socket; default to five processes if in doubt (stronger isolation, matches
  anti-goal).
- NSS/JSS proxy wiring per dogtag instance. De-risked by the finding that
  Fedora NSS already loads `p11-kit-proxy.so`, so this is expected to reduce
  to replacing each instance's local kryoptic `.module` with a `remote:` one
  — but prove it against a real `pki-server` CA signing op (and a long-lived
  session, per Risks) early in implementation.
- Startup ordering: HSM container healthy + all partitions unlocked before
  any PKI role boots; encode in create order + healthchecks.
- Whether `vault.py`/`seal`/snapshot semantics need any change when the token
  dbs are centralized in one container (likely: seal the HSM's dbs, not
  per-role).
- Port band final numbers (must not collide with plain 18443/19443/9443/2560
  or kryoptic's 28443/29443/29444/12560).

## Test / acceptance

- `./lab --nethsm build` builds both images; `./lab --nethsm up` provisions
  CA+KRA, EST, OCSP, DS with keys on `lab-hsm` partitions.
- `./lab --nethsm status` all green; CA/KRA/EST HTTPS endpoints return
  expected codes.
- `./lab --nethsm keygen` and `./lab --nethsm revocation` pass (real
  issuance + CRL against remote keys).
- `./lab --nethsm tokens` shows five partitions, each on the HSM.
- Plain and `--kryoptic` stacks still come up concurrently with nethsm
  (no collisions).
- Confirm (not just assert) a PKI private key object on the HSM is
  `never extractable` and that role containers hold no token db.
