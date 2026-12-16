# Shared HSM variant (`--nethsm`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a third, independently runnable lab topology — `./lab --nethsm` — in which one `nethsm-hsm` container is the sole key holder and all five PKI roles (ds, ca, kra, est, ocsp) reach their own partition on it over a p11-kit socket.

**Architecture:** Reuse the existing `LAB_HSM=1` provisioning flow unchanged in *where the work runs* (role containers still do their own keygen/import/sign/seal), changing only *which PKCS#11 module they load*: `p11-kit-proxy.so` with a `remote:` directive instead of the local `libkryoptic_pkcs11.so`. The `nethsm-hsm` container runs one `p11-kit server` exposing a five-slot kryoptic db on one unix socket on a shared volume; each role logs into `LAB-<role>` with its own PIN. A third `render.py` target generates the parallel stack (own pod, name prefix, ports, state dir) so it coexists with the plain and `--kryoptic` stacks.

**Tech Stack:** bash, podman (rootless, pod with `--share=net,ipc`), Fedora 45, dogtag-pki 11.9.1, 389-ds, kryoptic, p11-kit 0.26.6 (`p11-kit-server`, `p11-kit-proxy.so`), age, 1Password `op`.

**Spec:** [docs/superpowers/specs/2026-12-16-shared-hsm-variant-design.md](../specs/2026-12-16-shared-hsm-variant-design.md)

## Global Constraints

- The lab has **no unit-test framework**. A task's "test" is a concrete command whose output is checked. The lab's own gates are the acceptance oracle: `./lab --nethsm status`, `./lab --nethsm tokens`, `./lab --nethsm keygen`, `./lab --nethsm revocation`.
- Fedora 45 ships **no `p11-kit-client.so`**. Client wiring is `/usr/lib64/p11-kit-proxy.so` + `/etc/pkcs11/modules/<name>.module` containing only `remote: unix:path=<socket>`.
- `p11-kit server` socket name (`-n`) must be an **absolute path** or the socket lands in CWD.
- Private keys on the HSM must remain `sensitive, never extractable` (the existing `check-token.sh` enforces this and must keep passing).
- Secrets never enter git. `.state-nethsm/` and `.build/nethsm/` are gitignored.
- The plain (`LAB_HSM=0`) and embedded (`./lab --kryoptic`) stacks must keep working unchanged — every script edit defaults to today's behavior when the new env vars are unset.
- Port band for `--nethsm` must not collide with plain (18443/19443/9443/2560) or kryoptic (28443/29443/29444/12560). Use **38443/39443/39444/32560**.
- Container/pod/volume names for `--nethsm` use prefix `nethsm-`, pod `kipuka-nethsm`, volume prefix `nethsmstack-`, state dir `.state-nethsm`.

## Review Focus

Inputs/conditions the spec implies but no single task's happy-path oracle exercises, most likely to bite first:

1. **Long-lived, concurrent dogtag sessions over one socket.** Tomcat opens the token once and signs for process life; CA+KRA+OCSP may be active together. Covered by the Task 7 oracle (full `status` + `keygen` + `revocation` with all Tomcats running), and a concurrency probe added to Task 6.
2. **`nethsm-hsm` restart loses no key material.** Token db is on a named volume, not tmpfs. Task 5 adds a stop/start-of-`nethsm-hsm`-then-`tokens` check.
3. **A role cannot use another role's partition without its PIN.** The anti-goal. Task 6 adds a negative check: logging into `LAB-ca` with the `ds` PIN fails.
4. **EST/OCSP custom binaries (`kipuka`/`hoike`) enumerate the remote token.** They load a module by path from TOML. Task 7's `status` covers est/ocsp health; Task 6 adds an explicit `kipuka`/`hoike`-free `pkcs11-tool` enumeration over the proxy as the module-level precondition.
5. **Imported DS key usable for TLS despite `Usage: none` on bare import.** `directory-tls.sh` already passes `--usage-sign --usage-decrypt`; Task 7's `ds` health (LDAPS) is the oracle. If it fails, the fix lives in that task.

---

### Task 1: `nethsm` image — `Containerfile.nethsm` + five-slot kryoptic config + build wiring

**Files:**
- Create: `Containerfile.nethsm`
- Modify: `lab` (the `build()` function and the top-level `--nethsm` dispatch; dispatch detail in Task 2)

**Interfaces:**
- Produces: image `localhost/kipuka-lab:nethsm-11.9.1` containing `p11-kit-server`, `p11-kit-proxy.so`, `opensc`, `kryoptic`, and `/etc/kryoptic-lab.conf` declaring five sqlite slots.
- Consumes: `localhost/kipuka-lab:fedora45-11.9.1` (base) via the kryoptic layer.

- [ ] **Step 1: Write the test** — a build-and-inspect check.

```bash
# scratch check (not committed)
podman build -t localhost/kipuka-lab:nethsm-11.9.1 -f Containerfile.nethsm .
podman run --rm localhost/kipuka-lab:nethsm-11.9.1 bash -c '
  command -v p11-kit &&
  test -e /usr/libexec/p11-kit/p11-kit-server &&
  test -e /usr/lib64/p11-kit-proxy.so &&
  grep -c "\[\[slots\]\]" /etc/kryoptic-lab.conf'
```

- [ ] **Step 2: Run it to verify it fails** — image absent / Containerfile absent. Expected: build error or missing file.

- [ ] **Step 3: Write `Containerfile.nethsm`.** Base `FROM localhost/kipuka-lab:kryoptic-11.9.1`; `RUN dnf -y --setopt=install_weak_deps=False install p11-kit-server && dnf clean all` (promotes [.build/Containerfile.p11](../../../.build/Containerfile.p11)); then overwrite `/etc/kryoptic-lab.conf` with **five** `[[slots]]` blocks, `slot = 1..5`, each `dbtype = "sqlite"`, `dbargs = "/var/lib/token/<role>.sql"` for role in ds,ca,kra,est,ocsp (slot→role order fixed here and reused everywhere).

- [ ] **Step 4: Modify `lab` `build()`** so that when building the nethsm variant it also builds `localhost/kipuka-lab:nethsm-11.9.1` from `Containerfile.nethsm` if absent (mirror the existing kryoptic-image guard in the `--kryoptic` branch).

- [ ] **Step 5: Run the Step 1 check** — Expected: prints `5` and all `test` succeed.

- [ ] **Step 6: Commit** — `feat(nethsm): add p11-kit-server image with five-slot kryoptic config`

---

### Task 2: `render.py` third target + `lab --nethsm` dispatch

**Files:**
- Modify: `scripts/render.py`
- Modify: `lab` (top-of-file dispatch)
- Modify: `.gitignore`

**Interfaces:**
- Produces: `./lab --nethsm <cmd>` renders `.build/nethsm/` with names rewritten `lab-`→`nethsm-`, `kipuka-stack`→`kipuka-nethsm`, `stack-`→`nethsmstack-`, ports remapped to 38443/39443/39444/32560, `.state`→`../../.state-nethsm` symlink; then execs `.build/nethsm/lab --rendered-nethsm <cmd>` with `LAB_HSM=1` and `LAB_HSM_SHARED=1` exported.
- Consumes: Task 1 image.

- [ ] **Step 1: Write the test.**

```bash
./lab --nethsm build && ls .build/nethsm/scripts/create.sh &&
grep -q kipuka-nethsm .build/nethsm/scripts/create.sh &&
grep -q 38443 .build/nethsm/scripts/create.sh &&
grep -q 29443 .build/kryoptic/scripts/create.sh   # kryoptic stack untouched
```

- [ ] **Step 2: Run to verify it fails** — `.build/nethsm` absent. Expected: ls error.

- [ ] **Step 3: Refactor `render.py`** to take `(target_dir, prefix, pod, volprefix, ports, state_link)` as parameters instead of hardcoding the kryoptic set. Keep the existing kryoptic behavior as one call; add a nethsm call selected by an argument (e.g. `render.py nethsm`). The `lab-`→prefix rewrite regex and the script allow-list stay as today.

- [ ] **Step 4: Add the `--nethsm` branch to `lab`** parallel to `--kryoptic`: `mkdir -p .state-nethsm .build`; on `up`/`build` run `./lab build` + build the nethsm image; `python3 scripts/render.py nethsm`; `cd .build/nethsm`; `exec bash lab --rendered-nethsm "$@"`. Add a `--rendered-nethsm` branch that sets `export LAB_HSM=1 LAB_HSM_SHARED=1` and sources the shared-variant kryoptic logic (Task 5).

- [ ] **Step 5: Add `.state-nethsm/` and `.build/nethsm/` to `.gitignore`.**

- [ ] **Step 6: Run Step 1 check** — Expected: all greps succeed, kryoptic stack unchanged.

- [ ] **Step 7: Commit** — `feat(nethsm): parameterize render.py and add --nethsm dispatch`

---

### Task 3: Module-path indirection (`LAB_PKCS11_MODULE`) — no behavior change yet

**Files:**
- Modify: `scripts/vault.py`, `scripts/token.sh`, `scripts/directory-tls.sh`, `scripts/app-tokens.sh`, `scripts/check-token.sh`

**Interfaces:**
- Produces: every `pkcs11-tool`/vault PKCS#11 call reads the module path from `LAB_PKCS11_MODULE`, defaulting to `/usr/lib64/pkcs11/libkryoptic_pkcs11.so`. The literal `module=` in `app-tokens.sh` (used in TOML `library_path`) keeps pointing at the **real provider path** even under the proxy — see note.
- Consumes: nothing.

- [ ] **Step 1: Write the regression test** — the embedded stack must still pass end to end.

```bash
./lab --kryoptic up && ./lab --kryoptic tokens && ./lab --kryoptic test
```

- [ ] **Step 2: Run to verify current pass** — Expected: PASS today (establishes the baseline the refactor must preserve).

- [ ] **Step 3: Edit the five scripts** to replace the hardcoded `/usr/lib64/pkcs11/libkryoptic_pkcs11.so` with `${LAB_PKCS11_MODULE:-/usr/lib64/pkcs11/libkryoptic_pkcs11.so}` (bash) / `os.environ.get("LAB_PKCS11_MODULE", "/usr/lib64/pkcs11/libkryoptic_pkcs11.so")` (vault.py). **Note:** in `app-tokens.sh` the `module` value is also written into `kipuka.toml`/`hoike.toml` as the provider the app loads at runtime; those apps run in the role container and must load the **proxy** at runtime, so this value tracks `LAB_PKCS11_MODULE` too.

- [ ] **Step 4: Re-run Step 1** with the env var unset — Expected: PASS (identical behavior).

- [ ] **Step 5: Commit** — `refactor: read PKCS#11 module path from LAB_PKCS11_MODULE`

---

### Task 4: `nethsm-hsm` container — create, serve, health

**Files:**
- Create: `scripts/hsm.sh` (slot init + server start helpers)
- Modify: `scripts/create.sh` (add the `hsm` role + socket volume, shared-mode wiring)
- Modify: `scripts/entrypoint` (add `hsm` case)
- Modify: `scripts/health` (add `hsm` case)

**Interfaces:**
- Produces:
  - `hsm_init_slots()` in `hsm.sh`: given PIN/SO pairs on stdin (`role pin so` lines, as `kryoptic.sh` already formats), inits five tokens `LAB-<role>` on slots 1..5 via the **local** `libkryoptic_pkcs11.so`, each with its user PIN and a `fef0` AES-256 `--private --sensitive --usage-decrypt` wrap key (identical attributes to `token.sh`).
  - `hsm_serve()`: `exec p11-kit server -f -n /run/hsm/hsm.sock -p /usr/lib64/pkcs11/libkryoptic_pkcs11.so 'pkcs11:'`.
  - Socket at `/run/hsm/hsm.sock` on volume `nethsmstack-hsm-sock`, mounted in `nethsm-hsm` and every role container at `/run/hsm`.
  - `nethsm-hsm` hostname `hsm.kipuka.localhost`.
- Consumes: Task 1 image, Task 3 env var.

- [ ] **Step 1: Write the test** (after full wiring exists it is exercised by Task 5; here, a minimal bring-up).

```bash
# After create + init + serve wired:
podman exec nethsm-hsm ls -la /run/hsm/hsm.sock
podman healthcheck run nethsm-hsm
```

- [ ] **Step 2: Run to verify it fails** — `nethsm-hsm` does not exist yet. Expected: no such container.

- [ ] **Step 3: Add the `hsm` role in `create.sh`.** When `LAB_HSM_SHARED=1`: create `nethsm-hsm` (image `nethsm-11.9.1`, hostname `hsm`, pod, `--init`) with `-v nethsmstack-hsm-token:/var/lib/token -v nethsmstack-hsm-sock:/run/hsm`; it is created **first**, before ds/ca/kra/est/ocsp. For every other role in shared mode: drop the per-role `*-token`/`*-vault` volumes, add `-v nethsmstack-hsm-sock:/run/hsm`, set `-e LAB_PKCS11_MODULE=/usr/lib64/p11-kit-proxy.so`, and write `/etc/pkcs11/modules/hsm.module` = `remote: unix:path=/run/hsm/hsm.sock` (via `podman exec` after start, or a tmpfs seed). Keep the existing `--tmpfs /etc/pki|/root|/etc/dirsrv` lines from the `LAB_HSM==1` path.

- [ ] **Step 4: Add `hsm` to `entrypoint`:** wait until `/run/token/.slots-ready`, then `source /opt/scripts/hsm.sh; hsm_serve`. Add `hsm` to `health`: `p11-kit server`-independent check — `pkcs11-tool --module /usr/lib64/p11-kit-proxy.so --list-slots` over a locally-written `remote:` module, or `test -S /run/hsm/hsm.sock` plus a slot count ≥5.

- [ ] **Step 5: Write `scripts/hsm.sh`** with `hsm_init_slots` and `hsm_serve` per the Interfaces block. Reuse `token.sh`'s pin/so validation regex and key attributes.

- [ ] **Step 6:** deferred to Task 5 (init needs the PIN flow). Leave the Step 1 check to run at the end of Task 5.

- [ ] **Step 7: Commit** — `feat(nethsm): add nethsm-hsm container, server, and healthcheck`

---

### Task 5: Token provisioning against the shared HSM

**Files:**
- Modify: `scripts/kryoptic.sh` (shared-mode `new_tokens`, `unlock`, `start_tokens`, `token_access`)

**Interfaces:**
- Produces: shared-mode token lifecycle. `new_tokens()` still generates per-role `pin so` lines and `age`-seals them to `.state/pins.age`, but pipes all five lines into `nethsm-hsm`'s `hsm_init_slots` (one init pass), then `touch /run/token/.slots-ready` in `nethsm-hsm` so its entrypoint execs the server. `unlock <role>`/`start_tokens` ensure `nethsm-hsm` is up and each role has its PIN at `/run/token/pin` (owner per `token.sh`) and has run `vault.py open`.
- Consumes: Task 4 `hsm_init_slots`/`hsm_serve`; Task 3 env var; `AGE_RECIPIENT`, `op`/`--identity-stdin` unlock paths (unchanged in shape).

- [ ] **Step 1: Write the test.**

```bash
./lab --nethsm up          # provisions (Task 7 completes the PKI; here just tokens)
./lab --nethsm tokens      # five partitions verified on the HSM
```

- [ ] **Step 2: Run to verify it fails** — shared `new_tokens` not implemented. Expected: failure before token verification.

- [ ] **Step 3: Implement shared-mode `new_tokens`/`token_access`** gated on `LAB_HSM_SHARED`: init happens in `nethsm-hsm` (not per role), server started after. Keep the non-shared (`--kryoptic`) code path intact.

- [ ] **Step 4: Implement shared-mode `unlock`/`start_tokens`** — no per-container kryoptic open; push PIN into each role, `vault.py open`, `health`.

- [ ] **Step 5: Run the Task 4 Step 1 check + `./lab --nethsm tokens`** — Expected: `nethsm-hsm` healthy, socket present, five `LAB-<role>` partitions each reporting ≥ expected private keys, all `never extractable`.

- [ ] **Step 6: Review-Focus #2 check** — `podman stop nethsm-hsm && ./lab --nethsm start && ./lab --nethsm tokens`. Expected: PASS (key material survived restart from the token volume).

- [ ] **Step 7: Commit** — `feat(nethsm): initialize and unlock HSM partitions in nethsm-hsm`

---

### Task 6: Client wiring verification (module-level, before full PKI)

**Files:**
- Modify: `scripts/check-token.sh` (only if slot/label assertions need shared-mode tolerance)

**Interfaces:**
- Consumes: Tasks 3–5. No new production code expected; this task is a gate that proves the client path before the heavier Task 7, and captures Review-Focus #1/#3/#4.

- [ ] **Step 1: Write the tests** (run against the running `--nethsm` stack from Task 5).

```bash
# #4 module enumeration over proxy from a role container:
podman exec nethsm-ca pkcs11-tool --module /usr/lib64/p11-kit-proxy.so \
  --token-label LAB-ca --login --pin "$(podman exec nethsm-ca cat /run/token/pin)" --list-objects >/dev/null
# #3 negative: ca slot rejects ds PIN:
! podman exec nethsm-ca pkcs11-tool --module /usr/lib64/p11-kit-proxy.so \
  --token-label LAB-ca --login --pin "$(podman exec nethsm-ds cat /run/token/pin)" --list-objects
# #1 concurrency: two simultaneous signers against the one socket:
# (loop pkcs11-tool --sign on LAB-ca and LAB-kra in parallel; both succeed)
```

- [ ] **Step 2: Run** — Expected: enumeration passes, wrong-PIN fails (non-zero), concurrent signers both succeed.

- [ ] **Step 3:** If any assertion in `check-token.sh` hardcodes `/var/lib/token/token.sql` existence in the role container (it does — the shared role containers have no token db), guard those lines behind `LAB_HSM_SHARED != 1`.

- [ ] **Step 4: Re-run Step 1** — Expected: all pass.

- [ ] **Step 5: Commit** — `test(nethsm): prove remote partition isolation and concurrency`

---

### Task 7: Full PKI bring-up against the shared HSM

**Files:**
- Modify (only if a shared-mode seam breaks): `scripts/finalize.sh`, `scripts/directory-tls.sh`, `scripts/ca.sh`, `scripts/provision-ca.sh`, `scripts/provision-kra.sh`, `scripts/entrypoint`

**Interfaces:**
- Consumes: all prior tasks. Expectation from the spikes: because provisioning stays in the role containers and only the module path changes, these scripts work unmodified under `LAB_PKCS11_MODULE=proxy`. Each edit here is a fix for a seam that the oracle exposes, not speculative.

- [ ] **Step 1: Write the test** — the lab's own full acceptance.

```bash
./lab --nethsm up
./lab --nethsm status      # ds/ca/kra/est/ocsp healthy; CA/KRA/EST HTTPS codes OK
./lab --nethsm keygen      # real issuance against remote keys
./lab --nethsm revocation  # CRL/OCSP path
./lab --nethsm tokens      # still green
```

- [ ] **Step 2: Run to verify current state** — Expected: first failure point in the provisioning chain (CA pkispawn, DS TLS import, or EST/OCSP app wiring). Record where.

- [ ] **Step 3: Fix the exposed seam only.** Likely candidates, each with its oracle:
  - CA/KRA `pki_hsm_enable` token login over proxy → `status` CA/KRA running (Review-Focus #1).
  - DS `directory-tls.sh` key import + `nsSSLToken=LAB-ds` → `health ds` LDAPS (Review-Focus #5).
  - EST/OCSP `app-tokens.sh` TOML `library_path`/`module` now proxy; `kipuka`/`hoike` enumerate remote token → `health est`/`health ocsp` (Review-Focus #4).
  Make the smallest change that is still `LAB_HSM_SHARED`-gated and leaves `--kryoptic` behavior intact.

- [ ] **Step 4: Re-run Step 1 end to end** — Expected: all green.

- [ ] **Step 5: Commit** — `feat(nethsm): bring up full dogtag/389-ds PKI on the shared HSM`

---

### Task 8: Coexistence + docs

**Files:**
- Modify: `AGENTS.md` (document the three topologies and `--nethsm`), `README`-level note if one exists for the lab.

**Interfaces:**
- Consumes: Task 7. Proves the three stacks are non-colliding and records how to run them.

- [ ] **Step 1: Write the test.**

```bash
./lab up && ./lab --kryoptic up && ./lab --nethsm up
./lab status && ./lab --kryoptic status && ./lab --nethsm status
```

- [ ] **Step 2: Run to verify** — Expected: all three green concurrently; no pod/port/volume/state collisions.

- [ ] **Step 3: Document** the shared-HSM topology and `--nethsm` commands in `AGENTS.md` (how it differs from embedded; the one-socket/five-slot model; where state lives).

- [ ] **Step 4: Commit** — `docs(nethsm): document the shared-HSM topology`

---

## Notes for the executor

- Validate seams **early**: Task 7 Step 2 is expected to fail somewhere; that is the point — it localizes the one or two real integration fixes rather than pre-writing speculative ones.
- The spikes that justify "provisioning stays client-side" (remote keygen, import, sign, AES-GCM over the proxy) are in the spec's *Spike results* section; re-read it before Task 7 if a PKCS#11 op behaves unexpectedly.
- Every script edit is gated so unset env vars reproduce today's plain/embedded behavior; Task 3 Step 1 and Task 8 are the regression guards.
