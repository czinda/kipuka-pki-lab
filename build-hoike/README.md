# Hoike v0.3.0 timestamp fix

The patch normalizes Dogtag revokedOn using the existing LDAP time parser.
GeneralizedTime is converted to Unix seconds once. Epoch milliseconds remain
supported. The regression covers both GeneralizedTime forms, milliseconds and
invalid input.

On an ARM64 host with Podman, GitHub CLI access to the repository, and network
access to container registries and package repositories, run

    ./build.sh /absolute/path/to/hoike-fixed

The destination directory must already exist. The script fetches the pinned
source commit, applies the patch, builds the locked web UI and Rust release
features, and runs the focused regression. It uses Debian Bookworm for the
Rust build and limits Cargo to three jobs. The output is a dynamically linked
Linux ARM64 executable. Check runtime library compatibility before deployment.

Source commit 97d6b508673d2cc9f9568b61aa20dfa29f152d4c.
The container build may retain image layers in Podman's build cache.
