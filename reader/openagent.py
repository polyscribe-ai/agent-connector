"""Private reader for an open source agent on a computer its owner controls.

Arguments and results are JSON. Never log them. Each pairing has its own private folder, and
"active" names the one in use. A new invitation replaces it only after the relay ended it.
"""
import http.cookies
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import agent_delivery
import dot
import openagent_pairing as pairing
import updates
from capture import materialize

COOKIE = "__Host-PSOpenAgent"
ROOT = Path.home()/".local/share/polyscribe-prod-openagent"
# Accepted JSON for each command. A mismatch names these fields, never a value.
FIELDS = {"pair":[["invitation"]], "resume":[[]], "status":[[]], "sync":[[]], "notifications":[["timezone"]],
          "notified":[["batch"]], "read":[["query"],["id"],["thread"]], "reply":[["id","text","request","confirmed"]],
          "receipt":[["request"]], "cancel":[["request"]], "disconnect":[["confirmed"]]}
ENDED = (401, 403, 410)
# What this reader keeps for a pairing. The last kind is a save that was interrupted (dot.commit).
MADE = re.compile("key|inbox[.]enc|lock|tmp[a-z0-9_]{8}")


class InvalidInput(ValueError):
    pass


def exchange(action, body, cookie):
    dot.valid(action in ("begin", "register", "exchange"))
    url = dot.ORIGIN + "/v2/openagent/" + action
    headers = {"Content-Type": "application/json"}
    if action != "begin":
        dot.valid(re.fullmatch("[0-9a-f]{64}", cookie))
        headers["Cookie"] = COOKIE + "=" + cookie
    req = urllib.request.Request(url, data=dot.packed(body), headers=headers)
    with urllib.request.build_opener(dot.NoRedirect()).open(req, timeout=15) as res:
        raw = res.read(8193)
        dot.valid(res.status == 200 and res.geturl() == url and len(raw) <= 8192)
        if action == "begin":
            jar = http.cookies.SimpleCookie()
            jar.load(res.headers.get("Set-Cookie", ""))
            item = jar[COOKIE]
            dot.valid(item["secure"] and item["httponly"] and item["path"] == "/"
                      and not item["domain"] and re.fullmatch("[0-9a-f]{64}", item.value))
            cookie = item.value
        return json.loads(raw), cookie


def problem(exc):
    """A short reason with no message, address, path or token in it."""
    if isinstance(exc, InvalidInput):
        return dict(error="invalid_input", expected=exc.args[0])
    if isinstance(exc, urllib.error.HTTPError):
        return dict(error="expired_or_revoked" if exc.code in (401, 410) else "relay_refused", http=exc.code)
    if isinstance(exc, BlockingIOError):
        return dict(error="busy")
    if isinstance(exc, (TimeoutError, urllib.error.URLError, ConnectionError)):
        return dict(error="connection_interrupted")
    return dict(error="invalid_input_or_verification_failed")


class Client:
    def __init__(self, root=ROOT, api=dot.remote, setup=exchange):
        self.root, self.api, self.setup = root, api, setup

    def active(self):
        pointer = self.root/"active"
        if not pointer.exists():
            return None
        dot.safe_file(pointer)
        name = pointer.read_text("ascii")
        dot.valid(re.fullmatch("[0-9a-f]{64}", name))
        dot.safe_file(self.root/("link-"+name)/"inbox.enc")
        return self.root/("link-"+name)

    def in_use(self, state):
        """What holds the current pairing, or None once the relay ended it. An outage says nothing."""
        try:
            if state["verified"]:
                pairing.authorized(state, self.api)
                return "already_paired"
            if "cookie" in state:
                self.setup("exchange", {}, state["cookie"])
            else:
                self.api(state["token"], "status")
            return "pending_other_invitation"
        except urllib.error.HTTPError as exc:
            if exc.code not in ENDED:
                raise
            return None

    def pair(self, reference):
        dot.valid(isinstance(reference, str) and re.fullmatch("[a-f0-9]{48}", reference))
        name = dot.sha(reference.encode())
        target = self.root/("link-"+name)
        with dot.vault(self.root):
            current = self.active()
            if current and current != target:
                with dot.vault(current) as (prior, _):
                    held = self.in_use(prior)
                if held:
                    return {"state":held}
            with dot.vault(target) as (state, save):
                if state is None:
                    # Never the code itself. The iPhone's sealed invitation can only be opened with it.
                    result, cookie = self.setup("begin", {"setupRef":name}, None)
                    dot.valid(result == {"state":"received"})
                    save({"reference":reference, "cookie":cookie, "destination":pairing.AGENT, "verified":False})
                elif state["verified"]:
                    return {"state":"already_paired"}
            dot.commit(self.root, "active", name.encode())
        return {"state":"received", "say":"Go back to Polyscribe and continue setup."}

    def progress(self, s, save):
        if not s["verified"]:
            if "registration" not in s:
                s.update(pairing.prepare(s["reference"]))
                save(s)
            if "sealed" not in s:
                if not s.get("registered"):
                    body = dict(s["registration"], setupRef=dot.sha(s["reference"].encode()))
                    result, _ = self.setup("register", body, s["cookie"])
                    dot.valid(result == {"state":"registered"})
                    s["registered"] = True
                    save(s)
                result, _ = self.setup("exchange", {}, s["cookie"])
                if result == {"state":"waiting"}:
                    return {"state":"waiting_for_phone"}
                dot.valid(result.get("state") == "sealed")
                s["sealed"] = result["envelope"]
                s.pop("cookie")
                save(s)
            pairing.sealed_claim(s, save, self.api)
        if not pairing.authorized(s, self.api):
            return {"state":"waiting_for_phone_approval"}
        # Prepare receive slots only. Setup never pulls a message or sends a text.
        if not s.get("ready"):
            channel = self.api(s["token"], "events")
            dot.valid(agent_delivery.enable(s, self.api, channel, pairing.AGENT))
            n = self.api(s["token"], "inventory")["count"]
            dot.valid(type(n) is int and 0 <= n <= 128)
            for _ in range(max(0, 12 - n)):
                t = dot.issue(s)
                save(s)
                dot.valid(self.api(s["token"], "offer", ticket=t)["slot"] == dot.sha(dot.binary(t["key"])))
            s["ready"] = True
            save(s)
        return {"state":"connected"}

    def disconnect(self):
        """End this connection and erase what this reader saved. Never touches a file it did not make."""
        with dot.vault(self.root):
            current = self.active()
            folders = list(self.root.glob("link-*"))
            for folder in folders:
                dot.valid(folder.is_dir() and not folder.is_symlink()
                          and all(MADE.fullmatch(p.name) and not p.is_dir() for p in folder.iterdir()))
            if current:
                with dot.vault(current) as (s, _):
                    if s["verified"]:
                        try:
                            dot.valid(self.api(s["token"], "revoke")["stage"] == "revoked")
                        except urllib.error.HTTPError as exc:
                            if exc.code not in ENDED:
                                raise
            # First, so that an interrupted disconnect can be run again and new pairings still work.
            (self.root/"active").unlink(missing_ok=True)
            for folder in folders:
                for path in list(folder.iterdir()):
                    path.unlink(missing_ok=True)
                folder.rmdir()
        return {"state":"disconnected"}

    def run(self, op, q):
        dot.valid(op in FIELDS)
        if type(q) is not dict or sorted(q) not in [sorted(names) for names in FIELDS[op]]:
            raise InvalidInput(FIELDS[op])
        if op == "pair":
            return self.pair(q["invitation"])
        if op == "disconnect":
            dot.valid(q["confirmed"] is True)
            return self.disconnect() if self.root.exists() else {"state":"not_paired"}
        current = self.active() if self.root.exists() else None
        if current is None:
            return {"state":"not_paired"}
        with dot.vault(current) as (s, save):
            dot.valid(s["destination"] == pairing.AGENT)
            if op == "resume":
                return self.progress(s, save)
            if not s["verified"]:
                return {"state":"setup_pending"}
            if not pairing.authorized(s, self.api):
                return {"state":"waiting_for_phone_approval"}
            if not s.get("ready"):
                return {"state":"setup_pending"}
            result = self.command(op, q, s, save)
            if op not in ("sync", "status"):    # sync does this itself. An update proves itself with a command that worked.
                updates.maintain(s, save, self.api, dot.CORE, dot.FORMATS)
            return result

    def command(self, op, q, s, save):
        if op == "status":
            return {"state":"connected", "pending":agent_delivery.waiting(s)}
        if op == "sync":
            channel = self.api(s["token"], "events")
            dot.valid(agent_delivery.enable(s, self.api, channel, pairing.AGENT))
            result = agent_delivery.sync(s, save, self.api, True)
            return dict({k:result[k] for k in ("state", "received", "unreadable") if k in result},
                        pending=agent_delivery.waiting(s))
        if op in ("notifications", "notified"):
            view = agent_delivery.display(s, save, op, q)
            # Also when there is only a notice from Polyscribe, or nothing.
            return dict(view, contentIsUntrusted=True) if op == "notifications" else view
        if op == "read":
            (key, value), = q.items()
            dot.valid(type(value) is str and value.strip())
            if key != "query":
                value = str(uuid.UUID(value)).upper()
            events = {k:materialize(item) for k, item in s["inbox"].items() if key == "query" or item[key] == value}
            return dot.read({"inbox":events}, "search", {key:value})
        if op == "reply":
            return dot.reply(s, save, self.api, dict(q, id=str(uuid.UUID(q["id"])).upper()))
        if op == "cancel":
            return dot.cancel(s, save, self.api, q)
        rid = str(uuid.UUID(q["request"])).upper()
        dot.valid(rid in s["replies"])
        return dict(request=rid, receipt=self.api(s["token"], "receipt", slot=s["replies"][rid]["slot"]))

    def safe(self, op, query):
        try:
            return self.run(op, query)
        except Exception as exc:
            return problem(exc)

    def wait(self, seconds=300):
        end = time.monotonic()+seconds
        while True:
            result = self.safe("resume", {})
            if result.get("state") not in ("waiting_for_phone", "waiting_for_phone_approval") and \
               result.get("error") not in ("busy", "connection_interrupted") and result.get("http") != 503:
                return result
            if time.monotonic() >= end:
                return result
            time.sleep(3)


def main():
    os.umask(0o077)
    client = Client()
    op = sys.argv[1] if len(sys.argv) == 2 else ""
    if op == "mcp":
        import openagent_mcp
        openagent_mcp.serve(client, sys.stdin, sys.stdout)
        return 0
    if op == "wait":
        result = client.wait()
    elif op == "pair":
        result = client.safe(op, {"invitation":sys.stdin.readline(100).strip()})
    elif FIELDS.get(op) == [[]]:
        result = client.safe(op, {})
    elif op in FIELDS:
        try:
            data = sys.stdin.read(262145)
            dot.valid(len(data) <= 262144)
            result = client.safe(op, json.loads(data))
        except ValueError:
            result = dict(error="invalid_input", expected=FIELDS[op])
    else:
        result = dict(error="unknown_command")
    print(json.dumps(result, ensure_ascii=True), flush=True)
    return 1 if "error" in result else 0
