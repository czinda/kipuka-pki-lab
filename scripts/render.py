"""Give an optional instance its own Podman names, ports, and state.

Called with no argument it renders the kryoptic (embedded-HSM) stack, as
before. Called with "nethsm" it renders the shared-HSM stack into its own
directory with a distinct name prefix, pod, volume prefix, port band, and
state directory, so all three topologies coexist. "kryoptic-pqc" and
"nethsm-pqc" render the post-quantum stacks the same way, on the Dogtag
11.10.1 images.
"""
from pathlib import Path
import re
import shutil
import sys

VARIANTS = {
    # key: (target_dir, prefix, pod, volprefix, ports, state_link, version)
    "kryoptic": (
        ".build/kryoptic", "hsm-", "kipuka-hsm", "hsmstack-",
        {"18443": "28443", "19443": "29443", "9443": "29444", "2560": "12560"},
        "../../.state-hsm", "11.9.1",
    ),
    "nethsm": (
        ".build/nethsm", "nethsm-", "kipuka-nethsm", "nethsmstack-",
        {"18443": "38443", "19443": "39443", "9443": "39444", "2560": "32560"},
        "../../.state-nethsm", "11.9.1",
    ),
    "kryoptic-pqc": (
        ".build/kryoptic-pqc", "hsmq-", "kipuka-hsm-pqc", "hsmqstack-",
        {"18443": "48443", "19443": "49443", "9443": "49444", "2560": "42560"},
        "../../.state-hsm-pqc", "11.10.1",
    ),
    "nethsm-pqc": (
        ".build/nethsm-pqc", "nethsmq-", "kipuka-nethsm-pqc", "nethsmqstack-",
        {"18443": "58443", "19443": "59443", "9443": "59444", "2560": "52560"},
        "../../.state-nethsm-pqc", "11.10.1",
    ),
}
# Embedded-HSM stacks with every system key at one RSA size (./lab --kryoptic --rsa BITS).
for _bits, _band in (("2048", "20"), ("3072", "23"), ("4096", "26")):
    _b = int(_band)
    VARIANTS[f"kryoptic-rsa{_bits}"] = (
        f".build/kryoptic-rsa{_bits}", f"rsa{_bits}-", f"kipuka-hsm-rsa{_bits}", f"rsa{_bits}stack-",
        {"18443": f"{_b}443", "19443": f"{_b + 1}443", "9443": f"{_b + 1}444", "2560": f"{_b + 2}560"},
        f"../../.state-hsm-rsa{_bits}", "11.9.1",
    )

REWRITE_SCRIPTS = {"lab", "create.sh", "lib.sh", "kryoptic.sh", "finalize.sh",
                   "keygen.sh", "provision-ca.sh", "provision-kra.sh", "hsm.sh",
                   "pqc.sh", "enroll.sh", "finalize-pqc.sh"}


def render(target_dir, prefix, pod, volprefix, ports, state_link, version):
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
        # Image tags carry the Dogtag version; the post-quantum stacks use 11.10.1.
        text = text.replace("11.9.1", version)
        if source.name in REWRITE_SCRIPTS:
            text = re.sub(r'(?<![/\w-])lab-(?=\$|ca\b|ds\b|kra\b|est\b|ocsp\b|hsm\b)',
                          prefix, text)
            text = text.replace("kipuka-stack", pod).replace("stack-", volprefix)
        elif re.search(r'podman[^|;\n]*[" ]lab-(\$|ca\b|ds\b|kra\b|est\b|ocsp\b|hsm\b)', text):
            # Unrewritten, this script would act on the plain stack's containers.
            sys.exit(f"render: {source} runs podman on lab-* containers but is not in REWRITE_SCRIPTS")
        output.write_text(text)
        shutil.copymode(source, output)
    for name, location in [(".state", state_link), (".build", "..")]:
        link = target / name
        if not link.is_symlink():
            link.symlink_to(location, target_is_directory=True)


variant = sys.argv[1] if len(sys.argv) > 1 else "kryoptic"
render(*VARIANTS[variant])
