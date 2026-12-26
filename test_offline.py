"""Run after verify.py, with python3 -IB. No account, phone, network or saved connection is used."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BASE = Path(__file__).resolve().parent
PY = [sys.executable, "-IB", str(BASE/"polyscribe.py")]


class Offline(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()

    def invoke(self, op, body="", code=0):
        done = subprocess.run([*PY, op], cwd=self.home, input=body, capture_output=True, text=True,
                              env=dict(os.environ, HOME=str(self.home)), timeout=60)
        self.assertEqual(done.returncode, code, done.stdout+done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        return done.stdout

    def test_starts_unpaired_and_saves_nothing(self):
        self.assertEqual(json.loads(self.invoke("doctor"))["state"], "ready_to_pair")
        self.assertEqual(json.loads(self.invoke("status")), {"state": "not_paired"})
        self.assertEqual(json.loads(self.invoke("disconnect", '{"confirmed": true}')), {"state": "not_paired"})
        config = json.loads(self.invoke("config"))["mcpServers"]["polyscribe"]
        self.assertEqual([config["command"], *config["args"]], PY+["mcp"])
        self.assertEqual(list(self.home.iterdir()), [])

    def test_refuses_another_invitation_before_any_request(self):
        digest = json.loads(self.invoke("doctor"))["reader_sha256"]
        good = "PSOPEN1."+"f"*48+"."+digest
        for line, error in (("PS2.invalid", "no_invitation"), (good+" "+good, "no_invitation"), (good+"x", "no_invitation"),
                            ("PSOPEN1."+"f"*48+"."+"0"*64, "wrong_reader_version")):
            output = self.invoke("pair", line+"\n", 2)
            self.assertEqual(json.loads(output), {"error": error})

    def test_wrong_input_names_the_right_fields(self):
        for text in ("", "[]", "{", '{"message_id": "x"}'):
            answer = json.loads(self.invoke("reply", text, 1))
            self.assertEqual(answer, {"error": "invalid_input", "expected": [["id", "text", "request", "confirmed"]]})

    def test_mcp_lifecycle(self):
        packets = [
            {"id": 0, "method": "tools/list"},
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                         "clientInfo": {"name": "offline", "version": "1"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call", "params": {"name": "polyscribe_status", "arguments": {}}},
            {"id": 4, "method": "tools/call", "params": {"name": "polyscribe_reply", "arguments": {}}},
            {"id": 5, "method": "tools/call", "params": {"name": "polyscribe_read", "arguments": {"id": "x", "query": "y"}}},
            {"id": 6, "method": "tools/call", "params": {"name": "polyscribe_pair", "arguments": {}}},
            {"id": 7, "method": "tools/call", "params": {"name": "polyscribe_disconnect", "arguments": {"confirmed": True}}},
        ]
        lines = "".join(json.dumps(dict(jsonrpc="2.0", **x))+"\n" for x in packets)
        results = list(map(json.loads, self.invoke("mcp", lines).splitlines()))
        self.assertEqual([x["id"] for x in results], list(range(8)))
        self.assertEqual(results[0]["error"]["code"], -32002)
        self.assertEqual(results[1]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual({x["name"] for x in results[2]["result"]["tools"]}, {"polyscribe_"+x for x in (
            "status", "sync", "read", "notifications", "notified", "reply", "receipt", "cancel")})
        self.assertEqual(results[3]["result"]["structuredContent"], {"state": "not_paired"})
        for item in results[4:]:
            self.assertEqual(item["error"]["code"], -32602)

    def test_encryption_round_trip_and_changed_packet(self):
        from cryptography.exceptions import InvalidSignature
        sys.path.insert(0, str(BASE/"reader"))
        import dot
        phone, agent = dot.new_state(), dot.new_state()
        agent["peer"], phone["peer"] = phone["public"], agent["public"]
        for sender, recipient in ((phone, agent), (agent, phone)):
            event = {"body": "made up"}
            wire = dot.seal(sender, dot.issue(recipient), event)
            self.assertEqual(dot.opened(recipient, wire), event)
            changed = bytearray(dot.binary(wire["ciphertext"]))
            changed[-1] ^= 1
            with self.assertRaises(InvalidSignature):
                dot.opened(recipient, dict(wire, ciphertext=dot.b64(changed)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
