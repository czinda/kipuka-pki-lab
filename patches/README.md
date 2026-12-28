# Patches applied to the HSM images

`Containerfile.kryoptic` rebuilds JSS and two Dogtag KRA classes with these
patches. The plain (softoken) image is stock.

## Why

Kryoptic is a strict PKCS #11 token: a key gets only the attributes its
template asks for. NSS softoken is lenient: keys default to extractable and to
every usage. Dogtag's KRA and JSS were written against the lenient behavior,
so EST server-side key generation (generate, archive, recover, return a
PKCS #12) fails on Kryoptic at each point below.

## What

`jss-strict-pkcs11-token.patch` (JSS 5.10.1)

| Change | Failure it fixes |
|---|---|
| `KeyGenerator.extractableKeys(boolean)`; the native generator passes `PK11_ATTR_EXTRACTABLE` / `PK11_ATTR_UNEXTRACTABLE` | JSS could not request an extractable symmetric key at all |
| `KeyWrapper.unwrapTemporaryPrivate(..., boolean extractable)` | A recovered private key was extractable only on SafeNet Luna (hard-coded) |
| PKCS #12 key export falls back to deriving the PBE key in the internal slot, then imports it into the token as a key of the cipher's type | Kryoptic rejects NSS's PBKDF2 template (no `CKA_CLASS`), and will not wrap with a generic secret |

`pki-kra-strict-pkcs11-token.patch` (Dogtag PKI 11.9.1)

| Change | Failure it fixes |
|---|---|
| `StorageKeyUnit._wrap` requests an extractable session key | `CKR_KEY_UNEXTRACTABLE` wrapping the session key with the storage key |
| `StorageKeyUnit.unwrap` requests an extractable temporary private key | The recovered key could not be wrapped into the PKCS #12 |
| `RecoveryService` unwraps the passphrase session key for decrypt, not unwrap | `CKR_KEY_FUNCTION_NOT_PERMITTED` decrypting the PKCS #12 passphrase |

## What stays on the HSM

The storage and transport keys are untouched and stay unextractable. Archived
and recovered private keys are sensitive: they can be wrapped out, never read.
The only key derived in software is the PKCS #12 encryption key, which comes
from a passphrase the KRA already holds in memory.

## Related settings

`scripts/finalize.sh` changes three things in the KRA's `CS.cfg` on the HSM
stacks:

- the KWP payload wrap (`kra.storageUnit.wrapping.1.payloadWrapAlgorithm`)
- generated key pairs that are temporary, sensitive and extractable
  (`kra.keygen.temporaryPairs`, `sensitivePairs`, `extractablePairs`)
- the PBES2 PKCS #12 path (`kra.legacyPKCS12=false`)

## Known limits

- Only RSA server-side key generation is tested. The JSS unwrap option sets
  `CKA_EXTRACTABLE` for RSA, EC and the ML key types, not for DSA, so DSA key
  recovery on Kryoptic would still fail.
- The PBE fallback applies to any token whose PBE key generation fails. An
  upstream version should make it opt-in or log it.

## Upstream

Both patches are candidates for dogtagpki/jss and dogtagpki/pki. Check each
project's AI contribution policy before submitting.

## The post-quantum images

The 11.10.1 images apply neither the JSS nor the Dogtag patch. Both serve EST
server-side key generation, and the post-quantum stacks have none: Dogtag
11.10.1 installs a CA and KRA with ML-DSA and ML-KEM keys on Kryoptic as
shipped. See "Post-quantum stacks" in `docs/topologies.md`.

## NSS, in the post-quantum image only

`nss-ffdhe-policy.patch` (NSS 3.135), built by `Containerfile.pqc`.

| Change | Failure it fixes |
|---|---|
| Policy names `FFDHE2048` to `FFDHE8192` for the TLS finite-field groups | Stock NSS has no policy name for these groups, so `disallow=ALL` leaves them on. A client offering only `ffdhe2048` completed a classical TLS 1.3 key exchange with the CA, KRA and directory server |

NSS already drops a named group whose OID is not allowed for TLS key exchange
(`ssl_FilterSupportedGroups`). The patch only adds the five names to the
policy table, so the image's existing `disallow=ALL allow=...` line covers
them. Only the `nss` package (libnss3) is replaced, at the same version as
Fedora's; the build fails if the versions differ. The classical images use
stock NSS.
