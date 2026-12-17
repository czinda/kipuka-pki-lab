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

`scripts/finalize.sh` sets three KRA options for the HSM stacks: the KWP
payload wrap, `kra.keygen.extractablePairs`, and `kra.legacyPKCS12=false`.

## Upstream

Both patches are candidates for dogtagpki/jss and dogtagpki/pki. Check each
project's AI contribution policy before submitting.
