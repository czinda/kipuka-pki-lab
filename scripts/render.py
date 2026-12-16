"""Give an optional instance its own Podman names, ports, and state.

Called with no argument it renders the kryoptic (embedded-HSM) stack, as
before. Called with "nethsm" it renders the shared-HSM stack into its own
directory with a distinct name prefix, pod, volume prefix, port band, and
state directory, so all three topologies coexist.
"""
from pathlib import Path
import re
import shutil
import sys

VARIANTS = {
    # key: (target_dir, prefix, pod, volprefix, ports, state_link)
    "kryoptic": (
        ".build/kryoptic", "hsm-", "kipuka-hsm", "hsmstack-",
        {"18443": "28443", "19443": "29443", "9443": "29444", "2560": "12560"},
        "../../.state-hsm",
    ),
    "nethsm": (
        ".build/nethsm", "nethsm-", "kipuka-nethsm", "nethsmstack-",
        {"18443": "38443", "19443": "39443", "9443": "39444", "2560": "32560"},
        "../../.state-nethsm",
    ),
}

REWRITE_SCRIPTS = {"lab", "create.sh", "lib.sh", "kryoptic.sh", "finalize.sh",
                   "keygen.sh", "provision-ca.sh", "provision-kra.sh", "hsm.sh"}


def render(target_dir, prefix, pod, volprefix, ports, state_link):
    target = Path(target_dir)
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    for source in [Path("lab"), Path("test-keygen.py"),
                   *Path("scripts").glob("*"), *Path("config").glob("*")]:
        if not source.is_file() or source.name == "render.py":
            continue
        output = target / source
        output.parent.mkdir(exist_ok=True)
        text = source.read_text()
        text = re.sub(r"\b(18443|19443|9443|2560)\b", lambda m: ports[m[0]], text)
        if source.name in REWRITE_SCRIPTS:
            text = re.sub(r'(?<![/\w-])lab-(?=\$|ca\b|ds\b|kra\b|est\b|ocsp\b|hsm\b)',
                          prefix, text)
            text = text.replace("kipuka-stack", pod).replace("stack-", volprefix)
        output.write_text(text)
        shutil.copymode(source, output)
    for name, location in [(".state", state_link), (".build", "..")]:
        link = target / name
        if not link.is_symlink():
            link.symlink_to(location, target_is_directory=True)


variant = sys.argv[1] if len(sys.argv) > 1 else "kryoptic"
render(*VARIANTS[variant])
