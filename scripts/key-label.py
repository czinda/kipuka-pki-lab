"""Give a token private key the label of its certificate.

Usage: key-label.py TOKEN LABEL, with LAB_PIN and LAB_PKCS11_MODULE set.
A key made by "pki nss-cert-request" has no CKA_LABEL on Kryoptic; only the
certificate does. Services that find their key by label need it on the key.
"""
import os, sys
import PyKCS11 as P
token, label = sys.argv[1], sys.argv[2]
lib = P.PyKCS11Lib(); lib.load(os.environ["LAB_PKCS11_MODULE"])
slot = next(s for s in lib.getSlotList(tokenPresent=True) if lib.getTokenInfo(s).label.strip() == token)
session = lib.openSession(slot, P.CKF_SERIAL_SESSION | P.CKF_RW_SESSION)
session.login(os.environ["LAB_PIN"])
certs = session.findObjects([(P.CKA_CLASS, P.CKO_CERTIFICATE), (P.CKA_LABEL, label)])
assert len(certs) == 1, f"{len(certs)} certificates labelled {label}"
key_id = session.getAttributeValue(certs[0], [P.CKA_ID])[0]
keys = session.findObjects([(P.CKA_CLASS, P.CKO_PRIVATE_KEY), (P.CKA_ID, bytes(key_id))])
assert len(keys) == 1, f"{len(keys)} private keys for {label}"
session.setAttributeValue(keys[0], [(P.CKA_LABEL, label)])
found = session.findObjects([(P.CKA_CLASS, P.CKO_PRIVATE_KEY), (P.CKA_LABEL, label)])
assert len(found) == 1 and session.getAttributeValue(found[0], [P.CKA_ID])[0] == key_id, "label not set"
session.logout()
