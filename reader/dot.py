"""The one shared core of every encrypted Polyscribe reader. No background service.

The module keeps its original name because installed readers import it. Each service
adds only its own setup, schedule and commands. Never copy this file to change it.
"""
import base64, contextlib, datetime, fcntl, functools, hashlib, hmac, json, os, platform
import re, secrets, shutil, stat, sys, tempfile, time, unicodedata, urllib.error, urllib.request, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, mldsa
from cryptography.hazmat.primitives import hpke
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from capture import materialize

# Raise this when the core learns to read something it previously set aside.
CORE = 1
# Reported to the relay, so the phone never sends what this reader cannot show.
FORMATS = ("attachments","group","message","reaction","lastingTickets")

ORIGIN = "https://api.polyscribe.ai"
DOMAIN = b"Polyscribe/2/XWing-AES256GCM-MLDSA87/"
SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
ROOT = Path.home()/".local/share/polyscribe-prod-dot"
# The end of a reply ticket the phone keeps until it is used.
LASTING = 253402300799
def now(): return int(time.time())
def b64(b): return base64.b64encode(b).decode()
def sha(b): return hashlib.sha256(b).hexdigest()
def binary(s, n=None):
    b = base64.b64decode(s, validate=True)
    if n is not None and len(b) != n: raise ValueError()
    return b
def mac(secret, msg):
    return hmac.digest(secret.encode(), ("Polyscribe/2/"+msg).encode(), "sha256").hex()
def packed(v): return json.dumps(v, separators=(",",":"), allow_nan=False).encode()
# UTF-8 bytes in one outgoing text. The sealed packet has its own fixed ceiling.
MAX_TEXT = 32768
NOTICE = "Sent via Polyscribe.ai"                # ends every reply, for disclosure
NOTICE_INFO = f'Polyscribe adds "{NOTICE}" to every reply. Show it with any draft. The disclosure can be customized on enterprise plans.'
MAX_SEALED = 65536-16
def valid(ok):
    if not ok: raise ValueError()

class Unreadable(Exception):
    """The paired phone signed this, but this reader cannot use it."""

@contextlib.contextmanager
def authenticated():
    """Only for content whose signature and encryption were already verified.

    A failure here is a format problem, so one message can be set aside safely.
    Never wrap a network call, signature check or decryption in this.
    """
    try:
        yield
    except (ValueError,LookupError,TypeError,AttributeError,ArithmeticError,OSError,RecursionError) as problem:
        raise Unreadable("unsupported") from problem

def signkey(s): return mldsa.MLDSA87PrivateKey.from_seed_bytes(binary(s['signing'],32))
def peer(s): return mldsa.MLDSA87PublicKey.from_public_bytes(binary(s['peer'],2592))
def context(s, purpose, outgoing):
    src, dst = sha(binary(s['public'])), sha(binary(s['peer']))
    if not outgoing: src, dst = dst, src
    return DOMAIN + f"{purpose}/{src}/{dst}/".encode()

def new_state():
    key = mldsa.MLDSA87PrivateKey.generate()
    return dict(signing=b64(key.private_bytes_raw()), public=b64(key.public_key().public_bytes_raw()),
                token=secrets.token_hex(32), tickets={}, inbox={}, processed={}, replies={})

def issue(s):
    m = mlkem.MLKEM768PrivateKey.generate()
    x = x25519.X25519PrivateKey.generate()
    raw = m.public_key().public_bytes_raw()+x.public_key().public_bytes_raw()
    expiry = now()+600000
    msg = context(s,"ticket",False)+str(expiry).encode()+b"/"+raw
    s['tickets'][sha(raw)] = [expiry,b64(m.private_bytes_raw()),b64(x.private_bytes_raw())]
    return dict(key=b64(raw), until=expiry, proof=b64(signkey(s).sign(msg)))

def seal(s, t, event):
    raw = binary(t['key'],1216)
    valid(type(t['until']) is int and (now()<t['until']<=now()+604800 or t['until']==LASTING))
    peer(s).verify(binary(t['proof'],4627),context(s,"ticket",True)+str(t['until']).encode()+b"/"+raw)
    recipient = hpke.MLKEM768X25519PublicKey(mlkem.MLKEM768PublicKey.from_public_bytes(raw[:1184]),
                                          x25519.X25519PublicKey.from_public_bytes(raw[1184:]))
    slot = sha(raw)
    info = context(s,"packet",True)+slot.encode()
    # Raw UTF-8 keeps emoji and non-Latin text near its real size. Escaping can triple it.
    clear = json.dumps(event,separators=(",",":"),allow_nan=False,ensure_ascii=False).encode()
    valid(len(clear)<=MAX_SEALED)
    wire = SUITE.encrypt(clear,recipient,info)
    return dict(slot=slot,enc=b64(wire[:1120]),ciphertext=b64(wire[1120:]),signature=b64(signkey(s).sign(info+wire)))

def unsealed(s, w):
    """Verified plaintext bytes. Any failure is a security failure and is never acknowledged."""
    slot = w['slot']
    expires, m, x = s['tickets'][slot]
    valid(now() < expires)
    packet = binary(w['enc'],1120)+binary(w['ciphertext'])
    valid(1136<=len(packet)<=66656)
    info = context(s,"packet",False)+slot.encode()
    peer(s).verify(binary(w['signature'],4627),info+packet)
    key = hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.from_seed_bytes(binary(m,64)),
                                      x25519.X25519PrivateKey.from_private_bytes(binary(x,32)))
    return SUITE.decrypt(packet,key,info)

def opened(s, w):
    return json.loads(unsealed(s,w))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None

def remote(token, op, *, wait_seconds=15, **fields):
    req=urllib.request.Request(ORIGIN+"/v2/"+op, data=packed(fields),
        headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    if op in ("grok-hook","pull","grok-media"):
        req.add_header("X-Polyscribe-Media","parts-v1")
        req.add_header("X-Polyscribe-Notices","v1")
    if op=="grok-hook":req.add_header("X-Polyscribe-Upkeep","v1")
    limit=2*1024*1024 if op in ("media-get","grok-update","reader-report") else 150000
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=wait_seconds) as resp:
        data=resp.read(limit+1)
        valid(len(data)<=limit and resp.status==200)
        return json.loads(data)

# The host app may hold a request while it asks its user to allow it. Only for a
# command someone is waiting on, and never while the vault is locked.
patient = functools.partial(remote, wait_seconds=240)

def safe_file(p):
    st=p.lstat()
    valid(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077)

def commit(folder, target, data):
    fd, tmp=tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,folder/target)
        fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)

@contextlib.contextmanager
def vault(root, wait=0):
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=root.lstat()
    valid(root==root.resolve() and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077)
    with os.fdopen(os.open(root/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),"rb+") as lock:
        deadline=time.monotonic()+wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=deadline:raise
                time.sleep(0.1)
        file=root/"inbox.enc"
        key=root/"key"
        if not key.exists():
            valid(not file.exists())
            commit(root,"key",secrets.token_bytes(32))
        safe_file(key)
        cipher=AESGCM(key.read_bytes())
        def save(s):
            nonce=secrets.token_bytes(12)
            commit(root,"inbox.enc",nonce+cipher.encrypt(nonce,packed(s),DOMAIN))
        state=None
        if file.exists():
            safe_file(file)
            raw=file.read_bytes()
            state=json.loads(cipher.decrypt(raw[:12],raw[12:],DOMAIN))
        yield state,save

def join(invite,save,api):
    valid(re.fullmatch(r'PS2\.[a-f0-9]{64}\.[a-f0-9]{64}',invite))
    _,link,secret=invite.split('.')
    s=new_state()
    pub=s['public']
    body=dict(identity=pub,proof=mac(secret,"agent/"+link+"/"+pub))
    # Persist the private identity before consuming the single-use invitation.
    s['verified']=False
    save(s)
    result=api(mac(secret,'claim'),'claim',link=link,agentHash=sha(s['token'].encode()),public=body)
    phone=result['public']
    valid(hmac.compare_digest(phone['proof'],mac(secret,'phone/'+phone['identity'])))
    s['peer']=phone['identity']
    valid(s['peer']!=pub)
    peer(s)
    s['verified']=True
    save(s)
    return dict(state="waiting_for_phone")


def receive_media(e,slot,call):
    """Only commit an entire verified message. A failed part leaves the ticket usable."""
    if 'media' not in e:return
    with authenticated():
        desc=e.pop('media')
        valid('attachments' not in e and type(desc) is dict)
        count,parts=desc['files'],desc['parts']
        valid(type(count) is int and type(parts) is int and 0<count<=parts)
        key=AESGCM(binary(desc['key'],32))
        fingerprint=binary(desc['fingerprint'],32)
    files=[]
    check=hashlib.sha256()
    payload=bytearray()
    block=1024*1024
    for index in range(parts):
        packet=binary(call("media-get",slot=slot,index=index)["data"])
        valid(28<len(packet)<=block+8192)
        aad=f"Polyscribe/media/1/{slot}/{index}".encode()
        raw=key.decrypt(packet[:12],packet[12:],aad)
        with authenticated():
            header,chunk=raw.split(b"\n",1)
            h=json.loads(header)
            valid(all(type(h[k]) is int for k in ('file','size','offset')))
            valid(h['file']==len(files)<count and h['offset']==len(payload)<h['size'])
            valid(len(chunk)==min(block,h['size']-len(payload)))
            if not payload:
                name,mime,size=h['name'],h['mime'],h['size']
                valid(type(name) is str and type(mime) is str and name and mime)
            valid((name,mime,size)==(h['name'],h['mime'],h['size']))
            payload.extend(chunk)
            if len(payload)==size:
                for value in (name.encode(),mime.encode(),payload):
                    check.update(hashlib.sha256(value).digest())
                files.append(dict(name=name,mime=mime,base64=b64(payload)))
                payload.clear()
    with authenticated():
        valid(not payload and len(files)==count and hmac.compare_digest(check.digest(),fingerprint))
    e['attachments']=files

NOTICE_COPY = {
    "connection_active":"The iPhone connection is active.",
    "replies_off":"Replies are off.",
    "replies_with_review":"Replies require review on the iPhone.",
    "replies_without_review":"Requested replies do not require review on the iPhone.",
}

def plain(text):
    return (type(text) is str and 0<len(text)<=1000 and text.strip()==text and
            not any(unicodedata.category(c) in ("Cc","Cf","Cs","Zl","Zp") for c in text))

def receive_notices(s,save,call,items):
    # Only the service's separate response field can supply these. Do not
    # interpret any part of a captured message as a notice or permission.
    valid(type(items) is list and len(items)<=2)
    for item in items:
        code=item["code"]
        # A newer relay may have more notices. Never show unknown text or stop on it.
        if code not in NOTICE_COPY and code!="message":continue
        text=item["text"]
        # Polyscribe's own words, signed by its operator inside the relay. Shown, never obeyed.
        valid(plain(text) if code=="message" else text==NOTICE_COPY[code])
        mid=item["id"]
        valid(str(uuid.UUID(mid))==mid and type(item["created_at"]) is int)
        topic={"connection_active":"connection","message":"message"}.get(code,"replies")
        clean=dict(id=mid,code=code,text=text,created_at=item["created_at"])
        if topic=="replies":
            valid(type(item.get("revision")) is int and 0<item["revision"]<2**63)
            clean["revision"]=item["revision"]
        previous=s.setdefault("service",{}).get(topic)
        if (previous is None or clean.get("revision",0)>previous.get("revision",0)
                or topic=="message" and mid!=previous["id"]):
            s["service"][topic]=clean
            s.setdefault("pendingNotices",{})[topic]=clean
            save(s)
        valid(call("grok-notice-ack",notice=mid)==dict(id=mid,state="acknowledged"))

def understand(raw,allow_outbound,*,late=False):
    """Check the shape of one verified capture. Nothing here comes from the relay."""
    with authenticated():
        e=json.loads(raw)
        valid(e['kind']=='capture' and type(e['body']) is str and type(e['expiresAt']) is int)
        valid(str(uuid.UUID(e['thread'])).upper()==e['thread'] and str(uuid.UUID(e['id'])).upper()==e['id'])
        people=e['people']
        members=people["participants"]
        ids={p["id"] for p in members}
        valid(type(people["fromMe"]) is bool and len(ids)==len(members)>0)
        valid(all(str(uuid.UUID(key)).upper()==key for key in ids))
        valid((e["thread"] in ids)==(len(members)==1))
        if people['fromMe']:
            valid(allow_outbound and people.get('senderID') is None)
        else:
            valid(people.get('senderID') in ids)
        valid(late or e['expiresAt']<=now()+86500)
    if not late and e['expiresAt']<=now():raise Unreadable("expired")
    return e

def keep(s,e):
    """Add one capture to the inbox, only if it can also be stored and displayed later."""
    with authenticated():
        packed(e)
        shown=materialize(e)
        present([shown],datetime.timezone.utc)
        read(dict(inbox={e['id']:shown}),'search',{})
    existing=s['inbox'].get(e['id'])
    if existing:
        # Never replace a saved message with different content under the same ID.
        if (any(existing[k]!=e[k] for k in ('thread','body','createdAt'))
                or existing.get('attachments')!=e.get('attachments')):raise Unreadable("conflict")
        return 0
    s['inbox'][e['id']]=e
    # A relay ACK means saved. Only a separate display receipt
    # can retire a notification. Never replay a pre-upgrade inbox.
    s.setdefault("unannounced",[]).append(e["id"])
    return 1

MAX_SET_ASIDE = 32
def set_aside(s,slot,reason,raw):
    """Keep one unusable message privately, tell the owner, and let later messages through."""
    held=s.setdefault("setAside",{})
    # An unsupported message is kept for a newer reader. The rest can never be used.
    held[slot]=dict(reason=reason,at=now(),core=CORE,**(dict(raw=b64(raw)) if reason=="unsupported" else {}))
    while len(held)>MAX_SET_ASIDE:del held[min(held,key=lambda key:held[key]["at"])]
    pending=s.setdefault("pendingNotices",{})
    count=pending.get("unreadable",{}).get("count",0)+1
    pending["unreadable"]=dict(id=str(uuid.uuid4()),code="message_unreadable",count=count,
                               text=unreadable_text(count),created_at=now())

def unreadable_text(count):
    what="1 message" if count==1 else f"{count} messages"
    return f"Polyscribe couldn’t show {what} here. Check Messages on your iPhone."

MEDIA_PATIENCE = 3600
def fetch_media(s,save,e,slot,call):
    """Retry a refused or damaged attachment for an hour, then stop blocking later messages."""
    try:
        receive_media(e,slot,call)
    except (urllib.error.HTTPError,InvalidTag) as problem:
        # An outage, rate limit or lost authorization says nothing about this attachment.
        if isinstance(problem,urllib.error.HTTPError) and problem.code not in (400,404,410):raise
        first=s.setdefault("mediaFailures",{}).setdefault(slot,now())
        save(s)
        if now()-first<MEDIA_PATIENCE:raise
        raise Unreadable("attachment") from problem

def retry_due(s):
    return any("raw" in item and item["core"]<CORE for item in s.get("setAside",{}).values())

def retry_set_aside(s,save,allow_outbound):
    """After an update, read what an older core could not. Attachments are no longer on the relay."""
    received=0
    held=s.get("setAside",{})
    for slot,item in list(held.items()):
        if "raw" not in item or item["core"]>=CORE:continue
        item["core"]=CORE
        try:
            e=understand(binary(item["raw"]),allow_outbound,late=True)
            if "media" in e:raise Unreadable("unsupported")
            received+=keep(s,e)
            del held[slot]
        except Unreadable:pass
        save(s)
    return received

def sync(s,save,api,*,allow_outbound=False,receive_system=True):
    received=retry_set_aside(s,save,allow_outbound)
    skipped=0
    notices=[]
    call=lambda op,**kw:api(s['token'],op,**kw)
    for _ in range(128):
        packet=call("pull")
        # Keep notices separate from captures. A notice ACK error must never
        # block the inbox, and each pull carries the current pending notices.
        if receive_system and "system_messages" in packet:
            notices=packet["system_messages"]
        w=packet.get("wire")
        if not w: break
        slot=w['slot']
        if slot not in s['processed']:
            raw=unsealed(s,w)
            try:
                e=understand(raw,allow_outbound)
                fetch_media(s,save,e,slot,call)
                received+=keep(s,e)
            except Unreadable as problem:
                set_aside(s,slot,str(problem),raw)
                skipped+=1
            s.get("mediaFailures",{}).pop(slot,None)
            del s['tickets'][slot]
            s['processed'][slot]=now()+86400
            save(s)
        valid(call('ack',slot=slot)['state']=='ack')
    s['processed']={k:v for k,v in s['processed'].items() if v>now()}
    s['tickets']={k:v for k,v in s['tickets'].items() if v[0]>now()}
    if "mediaFailures" in s:s["mediaFailures"]={k:v for k,v in s["mediaFailures"].items() if k in s['tickets']}
    count=call("inventory")["count"]
    valid(type(count) is int and 0<=count<=128)
    for _ in range(max(0,12-count)):
        ticket=issue(s)
        save(s)
        valid(call("offer",ticket=ticket)["slot"]==sha(binary(ticket['key'])))
    result=dict(state="connected",received=received,messages=len(s['inbox']))
    if skipped:result["unreadable"]=skipped
    if receive_system and (notices or s.get("pendingNotices")):
        receive_notices(s,save,call,notices)
    if receive_system and ("system_messages" in packet or s.get("pendingNotices")):
        result["system_messages"]=list(s.pop("pendingNotices",{}).values())
        if result["system_messages"]:save(s)
    return result

def present(events,zone):
    """Group and format materialized captures. Also run on arrival, so display cannot fail later."""
    groups={}
    items=[]
    for event in events:
        valid(not event.get("extendedCapture"))
        ts=(event.get("messageContext") or {}).get("sourceUnixTime",event["createdAt"]+978307200)
        items.append((ts,event))
    # Stable sort preserves acquisition order for exact timestamp ties.
    for ts,event in sorted(items,key=lambda item:item[0]):
        people=event["people"]
        members=people["participants"]
        person=members[0]
        name=(person.get("name") or "").strip()
        handle=person.get("handle") or person.get("phone") or ""
        label=name or handle or "Unknown contact"
        if len(members)>1:
            names={p["id"]:((p.get("name") or "").strip() or p.get("handle") or p.get("phone") or f"Member {i}")
                   for i,p in enumerate(members,1)}
            for i,p in enumerate(members,1):
                if sum(x.get("name")==p.get("name") for x in members)>1 and p.get("name"):
                    names[p["id"]]+=" · "+(p.get("handle") or f"Member {i}")
            title=", ".join(names.values())
            thread=groups.setdefault(event["thread"],dict(withName=title,handle="",lines=[],
                thread=event["thread"],participants=members,isGroup=True))
            who="You" if people["fromMe"] else names[people["senderID"]]
        else:
            thread=groups.setdefault(event["thread"],dict(withName=label,handle=handle,lines=[]))
            if name:thread["withName"]=name
            who="You" if people["fromMe"] else label
        stamp=datetime.datetime.fromtimestamp(ts,zone)
        parts=[]
        context=event.get("messageContext") or {}
        if context.get("reaction"):parts.append("[Reaction "+context["reaction"]+"]")
        if event["body"]:parts.append("“"+event["body"]+"”")
        for file in event.get("attachments",[]):
            kind=file.get("mime","").partition("/")[0]
            parts.append({"image":"[Photo]","video":"[Video]","audio":"[Audio]"}.get(kind,"[Attachment]"))
        notice=event.get("attachmentNotice")
        if notice and notice["reason"]=="freePlan":
            kind=notice.get("kind") or "attachment"
            noun=("an " if kind[0] in "aeiou" else "a ")+kind if notice["count"]==1 else str(notice["count"])+" attachments"
            parts.append("sent "+noun+". Attachments are not included in the free plan.")
        elif notice:
            word="not shared" if notice["reason"]=="withheld" else "unavailable"
            count=notice["count"]
            parts.append("[Attachment "+word+"]" if count==1 else f"[{count} attachments {word}]")
        elif event.get("missingAttachment"):parts.append("[Attachment unavailable]")
        if event.get("chatbot"):parts.append("[Chatbot]")
        if not parts:parts.append("[Attachment]" if event.get("customAttachments") else "[No readable content]")
        line=dict(at=stamp.isoformat(),speaker=who,content=" ".join(parts))
        if context:line["messageContext"]=context
        if len(members)>1:line.update(id=event["id"],senderID=people.get("senderID"))
        thread["lines"].append(line)
    rendered=[]
    for group in groups.values():
        title=group["withName"]
        if group["handle"] and group["handle"]!=title:title+=" · "+group["handle"]
        lines=[title]
        day=None
        for line in group["lines"]:
            local=datetime.datetime.fromisoformat(line["at"])
            if day!=local.date():
                day=local.date()
                lines.append(local.strftime("%b %d, %Y"))
            timestamp=local.strftime("%I:%M %p").lstrip("0")
            verb=" said " if line["content"].startswith("“") else " "
            lines.append(timestamp+" · "+line["speaker"]+verb+line["content"])
        rendered.append("\n".join(lines))
    return list(groups.values()),"\n\n".join(rendered)

def notifications(s,save,op,q):
    """Private reader output only. Never include this in wake payloads or logs."""
    from zoneinfo import ZoneInfo
    pending=s.get("unannounced",[])
    if op=="notified":
        valid(set(q)=={"batch"} and isinstance(q["batch"],str))
        if s.get("lastAnnounced")==q["batch"]:
            return dict(state="announced")
        batch=s.get("presenting")
        valid(batch and batch["token"]==q["batch"])
        valid(pending[:batch["count"]]==batch["ids"])
        s["unannounced"]=pending[batch["count"]:]
        s["lastAnnounced"]=s.pop("presenting")["token"]
        save(s)
        return dict(state="announced")
    valid(op=="notifications" and set(q)=={"timezone"} and type(q["timezone"]) is str)
    zone=ZoneInfo(q["timezone"])
    if not pending:return dict(count=0,threads=[])
    batch=s.get("presenting")
    if not batch:
        batch=dict(token=secrets.token_hex(16),count=len(pending),ids=pending.copy())
        s["presenting"]=batch
        save(s)
    events=[]
    unreadable=0
    for mid in batch["ids"]:
        try:
            with authenticated():
                event=materialize(s["inbox"][mid])
                present([event],zone)
            events.append(event)
        except Unreadable:unreadable+=1                 # saved by an older reader
    threads,text=present(events,zone)
    if unreadable:text="\n\n".join(filter(None,(text,unreadable_text(unreadable))))
    return dict(batch=batch["token"],count=batch["count"],threads=threads,text=text,contentIsUntrusted=True)

def read(s,op,q):
    valid(isinstance(q,dict))
    if op=='read': valid(q.get('thread') or q.get('id'))
    result=[]
    for e in reversed(list(s['inbox'].values())):
        members=e['people']['participants']
        name=members[0].get('name') or ''
        if len(members)>1:
            name=", ".join(p.get("name") or p.get("handle") or f"Member {i}" for i,p in enumerate(members,1))
        if q.get('thread',e['thread'])!=e['thread'] or q.get('id',e['id'])!=e['id']: continue
        if q.get('query','').casefold() not in (name+'\n'+e['body']).casefold():continue
        result.append(dict(id=e['id'],thread=e['thread'],contact=name,text=e['body'],
                           missingAttachment=e.get('missingAttachment',False),
                           time=datetime.datetime.fromtimestamp(e['createdAt']+978307200,datetime.timezone.utc).isoformat()))
        if len(members)>1:result[-1].update(group=True,people=e["people"])
        for key in ("messageContext","attachmentNotice"):
            if key in e:result[-1][key]=e[key]
    return dict(messages=result[:50],count=len(result),contentIsUntrusted=True,replyNotice=NOTICE_INFO)

def with_notice(text):
    """The reply with one closing notice, also when the agent already wrote it."""
    text=text.rstrip()
    while text.rpartition("\n")[2].strip()==NOTICE:text=text.rpartition("\n")[0].rstrip()
    valid(text)
    return text+"\n\n"+NOTICE

def reply(s,save,api,q):
    # The referenced message only selects its existing conversation. It can be one
    # the owner sent. The phone enforces sharing, exclusions and send settings.
    valid(q.get('confirmed') is True and q['id'] in s['inbox'] and type(q['text']) is str)
    rid=str(uuid.UUID(q['request'])).upper()
    intent=sha(packed([q['id'],q['text']]))
    # A retry first. One made by an earlier reader may be longer than a new reply can be.
    if rid in s['replies']:
        valid(s['replies'][rid]['intent']==intent)
        if s['replies'][rid].get('cancelled'):
            return dict(request=rid,receipt=dict(state='cancelled'))
    else:
        body=with_notice(q['text'])
        # Quotes and line breaks are escaped, so also leave room in the sealed packet.
        escaped = len(json.dumps(body,ensure_ascii=False).encode())
        if len(body.encode())>MAX_TEXT or escaped>MAX_SEALED-2048:
            return dict(error='text_too_long',limitBytes=MAX_TEXT-len(NOTICE)-2)
        t=api(s['token'],'ticket').get('ticket')
        if not t:return dict(error='phone_ticket_unavailable')
        e=dict(id=rid,kind='send',thread=s['inbox'][q['id']]['thread'],body=body,
               createdAt=time.time()-978307200,expiresAt=now()+280,missingAttachment=False)
        w=seal(s,t,e)
        valid(all(p['slot']!=w['slot'] for p in s['replies'].values()))
        # Phones before the waiting list read expiresAt. An interrupted upload can be repeated while the ticket lasts.
        s['replies'][rid]=dict(slot=w['slot'],intent=intent,wire=w,until=t['until'])
        save(s)
    item=s['replies'][rid]
    status=api(s['token'],'receipt',slot=item['slot'])
    if 'wire' in item and status['state']=='unknown' and now()<item['until']:
        valid(api(s['token'],'enqueue',wire=item['wire'])['slot']==item['slot'])
        status=api(s['token'],'receipt',slot=item['slot'])
    if status['state']!='unknown' or now()>=item['until']:
        item.pop('wire',None)
        save(s)
    return dict(request=rid,receipt=status,notice=NOTICE_INFO)

def cancel(s,save,api,q):
    """Withdraw one reply the phone has not picked up. Other requests are untouched."""
    valid(set(q)=={'request'})
    rid=str(uuid.UUID(q['request'])).upper()
    valid(rid in s['replies'])
    item=s['replies'][rid]
    if item.get('cancelled'):return dict(request=rid,state='cancelled',cancelled=True)
    result=api(s['token'],'cancel',slot=item['slot'])
    valid(result['state'] in ('ack','cancelled','unknown') and result['cancelled'] is (result['state']=='cancelled'))
    # Never upload this envelope again, including after an uncertain first attempt.
    item.pop('wire',None)
    if result['cancelled']:item['cancelled']=True
    save(s)
    return dict(request=rid,**result)

def status(s,api):
    if s is None:return dict(state="not_paired")
    fresh=s.get("destination")=="dot"
    if not s['verified']:return dict(state="pairing_interrupted")
    st=api(s['token'],"status")
    valid(st['public']['identity']==s['peer'] and (not fresh or st.get("destination")=="dot"))
    if not st['approved']:return dict(state="waiting_for_phone")
    sub=api(s['token'],"events")
    return dict(state="paired" if fresh else "connected" if sub["subscribed"] else "needs_subscription",
                messages=len(s["inbox"]),**sub)

def uninstall(root,s,api):
    # Never walk or recursively delete the workspace.
    owned={'key','inbox.enc','lock','reader.py'}
    for p in root.iterdir():
        valid(p.name in owned)
        safe_file(p)
    remote="not_paired"
    if s is not None:
        try:
            valid(api(s["token"],"revoke")["stage"]=="revoked")
            remote="revoked"
        except urllib.error.HTTPError as exc:
            if exc.code not in (401,410):raise
            remote="credential_inactive"
    for name in ('key','inbox.enc','reader.py','lock'):
        (root/name).unlink(missing_ok=True)
    root.rmdir()
    return dict(state="removed",relay=remote,workspaceRemoved=not root.exists())

def command(args,stdin,root=ROOT,api=remote):
    valid(platform.system()=="Linux" and args)
    op={'polyscribe_status':'status','polyscribe_search':'search',
        'polyscribe_read_thread':'read','polyscribe_reply':'reply',
        'polyscribe_cancel_reply':'cancel'}.get(args[0],args[0])
    valid(args[1:]==(['--erase-local-data'] if op=='uninstall' else []))
    valid(op in ('status','pair','sync','search','read','reply','cancel','receipt','uninstall','notifications','notified'))
    if op in ('status','uninstall') and not root.exists():
        return dict(state="not_paired")
    with vault(root) as (s,save):
        if op=='status':return status(s,api)
        if op=='uninstall':return uninstall(root,s,api)
        if op=='pair':
            if s is not None:return status(s,api)
            return join(stdin.readline(160).strip(),save,api)
        valid(s and s.get('verified'))
        if op=='sync':
            check=status(s,api)
            if check['state']=='waiting_for_phone':return check
            result=sync(s,save,api,allow_outbound=True)
            result.update(status(s,api))
            return result
        q=json.loads(stdin.read(262145))
        valid(type(q) is dict)
        if op in ('search','read','notifications','notified'):
            check=status(s,api)
            valid(check["state"] in ("connected","needs_subscription","paired"))
            if op in ('notifications','notified'):return notifications(s,save,op,q)
            return read(s,op,q)
        if op=='reply':return reply(s,save,api,q)
        if op=='cancel':return cancel(s,save,api,q)
        rid=str(uuid.UUID(q['request'])).upper()
        return dict(request=rid,receipt=api(s['token'],'receipt',slot=s['replies'][rid]['slot']))

if __name__=='__main__':
    os.umask(0o077)
    try:
        output=command(sys.argv[1:],sys.stdin)
    except urllib.error.HTTPError as exc:
        output=dict(error="relay",status=exc.code)
    except (TimeoutError,urllib.error.URLError):
        output=dict(error="connection_interrupted")
    except BlockingIOError:
        output=dict(error="reader_busy")
    except Exception:
        output=dict(error="invalid_request_or_verification_failed")
    print(json.dumps(output,ensure_ascii=True))
    sys.exit(int("error" in output))
