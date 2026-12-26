"""Device binding and sealed invitation exchange for an open source agent."""
import hmac
import re
import urllib.error
import dot

AGENT = "openagent"
CONTEXT = "Polyscribe/Openagent/PS2/1/"

def prepare(reference):
    state=dot.new_state()
    kem=dot.mlkem.MLKEM768PrivateKey.generate()
    curve=dot.x25519.X25519PrivateKey.generate()
    recipient=kem.public_key().public_bytes_raw()+curve.public_key().public_bytes_raw()
    state.update(destination=AGENT,verified=False,reference=reference,
        registration=dict(recipient=dot.b64(recipient),identity=dot.sha(state["public"].encode())),
        wrapping=[dot.b64(kem.private_bytes_raw()),dot.b64(curve.private_bytes_raw())])
    return state

def sealed_claim(state,save,api):
    seed,curve=state["wrapping"]
    key=dot.hpke.MLKEM768X25519PrivateKey(
        dot.mlkem.MLKEM768PrivateKey.from_seed_bytes(dot.binary(seed,64)),
        dot.x25519.X25519PrivateKey.from_private_bytes(dot.binary(curve,32)))
    context=CONTEXT+state["reference"]+"/"+state["registration"]["identity"]
    invitation=dot.SUITE.decrypt(dot.binary(state["sealed"],1269),key,context.encode()).decode("ascii")
    dot.valid(re.fullmatch(r"PS2\.[a-f0-9]{64}\.[a-f0-9]{64}",invitation))
    _,link,secret=invitation.split(".")
    reply=None
    if state.get("link"):
        dot.valid(state["link"]==link)
        try:
            reply=api(state["token"],"status")
        except urllib.error.HTTPError as exc:
            if exc.code!=401:raise
    if reply is None:
        state["link"]=link
        save(state)
        identity=state["public"]
        public=dict(identity=identity,proof=dot.mac(secret,"agent/"+link+"/"+identity))
        reply=api(dot.mac(secret,"claim"),"claim",link=link,destination=AGENT,
                  agentHash=dot.sha(state["token"].encode()),public=public)
    dot.valid(reply["destination"]==AGENT)
    phone=reply["public"]
    dot.valid(phone["identity"]!=state["public"] and
              hmac.compare_digest(phone["proof"],dot.mac(secret,"phone/"+phone["identity"])))
    state["peer"]=phone["identity"]
    dot.peer(state)
    for field in ("sealed","registration","wrapping","reference"):
        del state[field]
    state["verified"]=True
    save(state)

def authorized(state,api):
    dot.valid(state and state.get("verified") is True and state.get("destination")==AGENT)
    status=api(state["token"],"status")
    dot.valid(status.get("destination")==AGENT and state["peer"]==status["public"]["identity"])
    return status["approved"] is True
