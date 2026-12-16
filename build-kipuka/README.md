# Kipuka 0.3.0 lab build

Run `./build.sh` with Podman and Git. It archives commit
`1ea215340ece3d8c31836519cae3d286ffa1aa53`, applies `fix.patch`,
tests the nonce handling and builds the release binary in
`kipuka-builder-<pid>`. Output defaults to `.build/kipuka` in the lab repo.
Set `KIPUKA_REPO` or `KIPUKA_OUTPUT` to override the paths. The script removes its own temporary build container on exit.

The ARM64 builder is `quay.io/hummingbird/rust:latest-builder`, with lab
image digest `sha256:3bf2d9d7881dfdbbbcffc3a594eb6262eaba952f8187bc1f6963030fa032c2be`.
Native development packages and locked Cargo dependencies require network
access. Three Cargo jobs limit memory pressure.

The patch forwards the authenticated review nonce through the existing
cookie-enabled client, rejects invalid nonces, and omits response bodies
from approval errors. It skips local CRL refresh with a Dogtag backend.
Dogtag must publish its own CRLs and have a configured server-keygen
profile and KRA connector. The patch does not establish KRA archival.
