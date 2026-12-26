"""Build the Polyscribe reader from this folder, check it and run one command.

python3 -IB polyscribe.py COMMAND
Commands that take input read it from stdin. AGENTS.md has the setup and PROTOCOL.md the commands.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
# In archive order. The relay packages the same files the same way, so both get the same SHA-256.
FILES = ("__main__.py", "openagent.py", "openagent_pairing.py", "openagent_mcp.py", "dot.py", "capture.py",
         "agent_delivery.py", "updates.py", "LICENSE", "NOTICE")
OPS = ("doctor", "config", "pair", "resume", "wait", "status", "sync", "notifications", "notified", "read", "reply",
       "receipt", "cancel", "mcp", "disconnect")


class Refused(Exception):
    """One plain reason, safe to print."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    """Stored files with fixed times, so any computer makes the same bytes."""
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name in FILES:
            archive.writestr(zipfile.ZipInfo(name), (HERE/"reader"/name).read_bytes(), compress_type=zipfile.ZIP_STORED)
    return output.getvalue()


def listed():
    """The checksums in the manifest. Only verified() makes them trustworthy."""
    return dict(reversed(line.split("  ", 1)) for line in (HERE/"SHA256SUMS").read_text("ascii").splitlines())


def verified():
    """This folder's release record, once both of Polyscribe's signatures, this program and the reader all match."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    both = (("keys/release-ed25519.pub.pem", Ed25519PublicKey, "SHA256SUMS.sig"),
            ("keys/release-mldsa87.pub.pem", MLDSA87PublicKey, "SHA256SUMS.mldsa87.sig"))
    if not all((HERE/name).is_file() for item in both for name in (item[0], item[2])):
        raise Refused("this copy is not signed")
    try:
        for name, kind, signature in both:
            key = serialization.load_pem_public_key((HERE/name).read_bytes())
            if not isinstance(key, kind):
                raise InvalidSignature()
            key.verify((HERE/signature).read_bytes(), (HERE/"SHA256SUMS").read_bytes())
    except InvalidSignature:
        raise Refused("a signature does not match") from None
    sums = listed()
    for name in ("RELEASE.json", "polyscribe.py", *("reader/"+name for name in FILES)):
        if sha((HERE/name).read_bytes()) != sums.get(name):
            raise Refused("changed since it was signed: "+name)
    return json.loads((HERE/"RELEASE.json").read_text())


def launch():
    os.umask(0o077)
    if len(sys.argv) != 2 or sys.argv[1] not in OPS:
        print("Usage: python3 -IB polyscribe.py ("+"|".join(OPS)+")", file=sys.stderr)
        return 2
    op = sys.argv[1]
    if not sys.flags.isolated or os.name != "posix" or sys.version_info < (3, 12):
        raise Refused("use python3 -IB, version 3.12 or newer, on macOS or Linux")
    try:
        import cryptography
        from cryptography.hazmat.primitives import hpke
        from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519
        ready = cryptography.__version__ == "50.0.2"
    except ImportError:
        ready = False
    if not ready:
        if op == "doctor":
            print(json.dumps(dict(state="install_requirements")))
            return 1
        raise Refused("install requirements.txt in a private environment first")
    release = verified()
    data = build()
    digest = sha(data)
    if digest != release["reader_sha256"]:
        raise Refused("the reader does not match this release")
    if op == "doctor":
        print(json.dumps(dict(state="ready_to_pair", version=release["version"], environment=release["environment"],
                              reader_sha256=digest, connected_check=False)))
        return 0
    if op == "config":
        print(json.dumps({"mcpServers": {"polyscribe": {"command": sys.executable,
              "args": ["-IB", str(HERE/"polyscribe.py"), "mcp"]}}}, indent=2))
        return 0
    secret = None
    if op == "pair":
        if sys.stdin.isatty():
            from getpass import getpass
            message = getpass("Message from Polyscribe: ")
        else:
            message = sys.stdin.read(4096)
        # The app may change the words around it, but there is exactly one invitation.
        found = re.findall(r"(?<!\S)PSOPEN1\.([a-f0-9]{48})\.([a-f0-9]{64})(?!\S)", message)
        if len(found) != 1:
            print('{"error": "no_invitation"}')
            return 2
        if found[0][1] != digest:
            print('{"error": "wrong_reader_version"}')
            return 2
        secret = found[0][0].encode()+b"\n"
    with tempfile.TemporaryDirectory(prefix="polyscribe-") as folder:
        path = Path(folder)/"reader.pyz"
        path.write_bytes(data)
        return subprocess.run([sys.executable, "-IB", str(path), op], input=secret).returncode


if __name__ == "__main__":
    try:
        sys.exit(launch())
    except Refused as exc:
        print("Not started: "+str(exc)+".", file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError, KeyError):
        print("Not started: a file of this release is missing or damaged.", file=sys.stderr)
        sys.exit(2)
