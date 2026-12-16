"""Give the optional instance its own Podman names, ports, and state."""
from pathlib import Path
import re
import shutil

target = Path(".build/kryoptic")
target.mkdir(parents=True, exist_ok=True, mode=0o700)
ports = {"18443": "28443", "19443": "29443", "9443": "29444", "2560": "12560"}
for source in [Path("lab"), Path("test-keygen.py"), *Path("scripts").glob("*"), *Path("config").glob("*")]:
    if not source.is_file() or source.name == "render.py":
        continue
    output = target / source
    output.parent.mkdir(exist_ok=True)
    text = source.read_text()
    text = re.sub(r"\b(18443|19443|9443|2560)\b", lambda m: ports[m[0]], text)
    if source.name in {"lab", "create.sh", "lib.sh", "kryoptic.sh", "finalize.sh",
                        "keygen.sh", "provision-ca.sh", "provision-kra.sh"}:
        text = re.sub(r'(?<![/\w-])lab-(?=\$|ca\b|ds\b|kra\b|est\b|ocsp\b)', "hsm-", text)
        text = text.replace("kipuka-stack", "kipuka-hsm").replace("stack-", "hsmstack-")
    output.write_text(text)
    shutil.copymode(source, output)
for name, location in [(".state", "../../.state-hsm"), (".build", "..")]:
    link = target / name
    if not link.is_symlink():
        link.symlink_to(location, target_is_directory=True)
