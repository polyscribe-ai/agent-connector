"""Check every file of this release against both of Polyscribe's signatures.

python3 -IB verify.py --fingerprint SHA256
Take the fingerprint from the place RELEASES.md names, never from this folder. Without it this only shows
that the files belong together.
"""
import sys
if not sys.flags.isolated:                              # or Python would load modules from this folder first
    sys.exit("Verification failed: use python3 -IB")
import argparse
import hashlib
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent
OWN = {"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.mldsa87.sig"}


def check(value, where):
    if not value:
        raise ValueError(where)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def lock(text):
    """requirements.txt pins every package to exact versions and files."""
    packages = {}
    for row in text.replace("\\\n", " ").splitlines():
        if not row.strip() or row.startswith("#"):
            continue
        requirement, *pins = row.split()
        check(re.fullmatch(r"[a-z]+==\d+(?:\.\d+)+", requirement) and pins, "unpinned dependency")
        check(all(re.fullmatch(r"--hash=sha256:[a-f0-9]{64}", pin) for pin in pins), "dependency hash")
        packages[requirement.split("==")[0]] = pins
    check(set(packages) == {"cryptography", "cffi", "pycparser"}, "dependency list")


def release(fingerprint=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    keys = [serialization.load_pem_public_key((BASE/"keys"/name).read_bytes()) for name in ("release-ed25519.pub.pem", "release-mldsa87.pub.pem")]
    check(isinstance(keys[0], Ed25519PublicKey) and isinstance(keys[1], MLDSA87PublicKey), "release keys")
    local = sha(b"".join(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) for key in keys))
    check(fingerprint is None or local == fingerprint.lower(), "the keys are not the ones with this fingerprint")
    manifest = (BASE/"SHA256SUMS").read_bytes()
    for key, name in zip(keys, ("SHA256SUMS.sig", "SHA256SUMS.mldsa87.sig")):
        key.verify((BASE/name).read_bytes(), manifest)
    sums = dict(reversed(line.split("  ", 1)) for line in manifest.decode("ascii").splitlines())
    found = set()
    for path in BASE.rglob("*"):
        name = path.relative_to(BASE)
        if path.is_dir() and not path.is_symlink() or str(name) in OWN:
            continue
        check(not path.is_symlink() and str(name) in sums, "not part of this release: "+str(name))
        check(sha(path.read_bytes()) == sums[str(name)], "changed: "+str(name))
        found.add(str(name))
    check(found == set(sums), "missing: "+", ".join(sorted(set(sums)-found)))
    # Only now is every file here ours, so this folder may be imported from.
    sys.path.insert(0, str(BASE))
    import polyscribe
    record = polyscribe.verified()
    check(record["public_keys_sha256"] == local, "release keys")
    check(sha(polyscribe.build()) == record["reader_sha256"], "reader")
    check((BASE/"VERSION").read_text().strip() == record["version"], "version")
    lock((BASE/"requirements.txt").read_text())
    return record, local


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fingerprint")
    wanted = parser.parse_args().fingerprint
    record, local = release(wanted)
    print("Verified release", record["version"], "for", record["environment"])
    print("Keys", local, "(matches the fingerprint you gave)" if wanted else "(NOT compared with a published fingerprint)")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Verification failed: "+(str(exc) or type(exc).__name__), file=sys.stderr)
        sys.exit(1)
