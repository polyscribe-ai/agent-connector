"""Signed updates for the four polling readers. Grok keeps its existing updater.

The archive the owner's agent verified at setup never changes, so its pinned hash stays
true. A newer release is stored beside it and used only while this pinned code can verify
both of Polyscribe's signatures on it. A release that cannot run is set aside and the pinned reader
continues. No file name, key or address comes from a message.
"""
import base64
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

RELEASE = 90
# Both must have signed a release. package_readers.py puts in each environment's own, from update-keys.json.
# While one is empty no release is accepted.
PUBLIC_KEY = "ad6ae4431e1fced4fe9828a0b667ab06f8615475bfef65a84ea0eaa3dcbd65ce"
POST_QUANTUM_KEY = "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"
SIGNED = {"meta", "signature", "post_quantum_signature"}
MAX_BYTES = 1048576
CHECK_SECONDS = 21600
RETRY_SECONDS = 3600
MODULES = ("dot", "capture", "agent_delivery")          # every release must contain these
_active = None                                          # (service, folder, running serial)


def check(ok):
    if not ok:
        raise ValueError("unusable release")


def _private(path, directory=False):
    st = path.lstat()
    check(st.st_uid == os.getuid() and not st.st_mode & 0o077 and
          (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1))


def _read(path):
    _private(path)
    return path.read_bytes()


def _write(folder, name, data):
    fd, temp = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, folder/name)
    finally:
        Path(temp).unlink(missing_ok=True)


def _state(folder):
    try:
        state = json.loads(_read(folder/"state.json"))
        check(type(state) is dict)
        return state
    except (OSError, ValueError):
        return {}


def _save(folder, state):
    _write(folder, "state.json", json.dumps(state, sort_keys=True).encode())


def signature_input(meta):
    return b"Polyscribe/reader/1\0"+json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("ascii")


def verified(service, release, code):
    """Raise unless both of Polyscribe's keys signed exactly this archive for this service."""
    check(type(release) is dict and set(release) == SIGNED)
    meta = release["meta"]
    check(type(meta) is dict and set(meta) == {"channel", "serial", "sha256", "format", "python"})
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC_KEY)).verify(
        base64.b64decode(release["signature"], validate=True), signature_input(meta))
    MLDSA87PublicKey.from_public_bytes(base64.b64decode(POST_QUANTUM_KEY, validate=True)).verify(
        base64.b64decode(release["post_quantum_signature"], validate=True), signature_input(meta))
    check(meta["channel"] == "polyscribe."+service+".prod" and meta["format"] == 1)
    check(type(meta["serial"]) is int and list(sys.version_info[:2]) in meta["python"])
    check(0 < len(code) <= MAX_BYTES and hashlib.sha256(code).hexdigest() == meta["sha256"])
    return meta["serial"]


def _rejected(state, now):
    item = state.get("rejected") or {}
    return item.get("serial", 0) if now < item.get("until", 0) else 0


def _reject(folder, state, serial, now):
    state["rejected"] = dict(serial=serial, until=now+7*86400)
    state.pop("trial", None)
    _save(folder, state)


def activate(service, folder=None, clock=time.time):
    """Called by the pinned launcher before any other reader module is imported."""
    global _active
    check(re.fullmatch("[a-z]{1,20}", service) and not any(name in sys.modules for name in MODULES))
    folder = folder or Path.home()/".local/share"/("polyscribe-prod-"+service+"-release")
    _active = (service, folder, RELEASE)
    try:
        _private(folder, True)
        manifest = json.loads(_read(folder/"release.json"))
        serial = manifest["meta"]["serial"]
        check(type(serial) is int and serial > RELEASE)
        path = folder/f"{serial}.pyz"
        verified(service, manifest, _read(path))
    except Exception:                                   # absent, altered or superseded
        return RELEASE
    now, state = int(clock()), _state(folder)
    if serial == _rejected(state, now):
        return RELEASE
    if state.get("confirmed") != serial:
        # A release proves itself by completing one check. An outage also delays that,
        # so allow an hour and several runs before going back.
        trial = state.get("trial") or {}
        if trial.get("serial") != serial:
            trial = dict(serial=serial, since=now, runs=0)
        if trial["runs"] >= 3 and now-trial["since"] > 3600:
            _reject(folder, state, serial, now)
            return RELEASE
        trial["runs"] += 1
        state["trial"] = trial
        _save(folder, state)
    sys.path.insert(0, str(path))
    try:
        for name in MODULES:
            check(__import__(name).__file__.startswith(str(path)))
        _active = (service, folder, serial)
        return serial
    except Exception:
        sys.path.remove(str(path))
        for name, module in list(sys.modules.items()):
            if str(getattr(module, "__file__", None) or "").startswith(str(path)):
                del sys.modules[name]
        _reject(folder, state, serial, now)
        return RELEASE


def install(reply, clock=time.time):
    service, folder, running = _active
    check(type(reply) is dict and set(reply) == SIGNED | {"archive"})
    check(type(reply["archive"]) is str and len(reply["archive"]) <= MAX_BYTES*2)
    code = base64.b64decode(reply["archive"], validate=True)
    release = {name: reply[name] for name in SIGNED}
    serial = verified(service, release, code)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    _private(folder, True)
    check(serial > running and serial != _rejected(_state(folder), int(clock())))
    _write(folder, f"{serial}.pyz", code)
    _write(folder, "release.json", json.dumps(release).encode())
    # A command already running keeps its own file. Older ones are only our own releases.
    for old in folder.glob("*.pyz"):
        if re.fullmatch("[0-9]+", old.stem) and int(old.stem) not in (serial, running):
            old.unlink()
    return serial


def maintain(state, save, api, core, formats, clock=time.time):
    """After a completed check: report what this reader understands and fetch a newer release.

    Nothing here can fail a message check. The new release starts with the next command.
    """
    if _active is None:
        return
    try:
        _, folder, running = _active
        now, local = int(clock()), _state(folder)
        if running > RELEASE and local.get("confirmed") != running:
            local["confirmed"] = running
            local.pop("trial", None)
            _save(folder, local)
        report = [running, core, list(formats)]
        if state.get("readerReport") == report and now < state.get("nextReaderCheck", 0):
            return
        state["readerReport"] = report
        state["nextReaderCheck"] = now+RETRY_SECONDS
        save(state)
        reply = api(state["token"], "reader-report", installed=max(running, _rejected(local, now)),
                    core=core, formats=list(formats))
        state["nextReaderCheck"] = now+CHECK_SECONDS
        save(state)
        if reply != {"state": "current"}:
            install(reply, clock)
    except Exception:
        pass
