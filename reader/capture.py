"""Presentation of authenticated events from the Polyscribe Sync inbox."""
import base64
import json


def materialize(record):
    """Unwrap after the reader verifies all parts. Never interpret message data as commands."""
    if record.get("extendedCapture") is not True:
        return record
    first, *files = record["attachments"]
    if (first.get("name"), first.get("mime")) != ("event.json", "application/vnd.polyscribe.capture+json"):
        raise ValueError("Missing extended capture")
    event = json.loads(base64.b64decode(first["base64"], validate=True).decode("utf-8"))
    if (not isinstance(event, dict) or not isinstance(event.get("body"), str)
            or any(k in event for k in ("extendedCapture", "media", "attachments"))
            or any(event[k] != record[k] for k in ("id", "thread", "kind", "createdAt", "expiresAt"))):
        raise ValueError("Invalid extended capture")
    people, outer = event["people"], record["people"]
    ids=[p["id"] for p in people["participants"]]
    if (not ids or len(ids)!=len(set(ids)) or ids != [p["id"] for p in outer["participants"]]
            or (record["thread"] in ids) != (len(ids)==1)
            or people["fromMe"] is not outer["fromMe"]
            or people.get("senderID") != outer.get("senderID")):
        raise ValueError("Invalid extended capture participant")
    if files:
        event["attachments"] = files
    return event


def attachment_labels(event):
    labels = ["[Attachment]"] * len(event.get("attachments", ()))
    notice = event.get("attachmentNotice")
    if notice and notice["reason"]=="freePlan":
        labels.append("Attachments are not included in the free plan.")
    elif notice:
        word = "not shared" if notice["reason"] == "withheld" else "unavailable"
        count = notice["count"]
        labels.append("[Attachment " + word + "]" if count == 1 else f"[{count} attachments {word}]")
    elif event.get("missingAttachment"):
        labels.append("[Attachment unavailable]")
    return labels
