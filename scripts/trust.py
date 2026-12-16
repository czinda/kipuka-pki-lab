"""Set Dogtag 11.9.1 trust flags at import time for Kryoptic (issue 450)."""
from pathlib import Path
from pki.server import deployment

path = Path(deployment.__file__)
text = path.read_text()
start = text.index("    def setup_system_cert(")
end = text.index("    def setup_system_certs(", start)
body = text[start:end]
needle = "cert_format='base64',\n                token=request.systemCert.token)"
if body.count(needle) != 2:
    raise SystemExit("Unexpected Dogtag installer version")
body = body.replace(needle, """cert_format='base64',
                token=request.systemCert.token,
                trust_attributes={'signing': 'CTu,Cu,Cu', 'audit_signing': 'u,u,Pu'}.get(tag))""")
path.write_text(text[:start] + body + text[end:])
