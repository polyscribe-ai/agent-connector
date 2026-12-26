"""Durable service notices for every polling reader. Never a send permission."""
import secrets
from zoneinfo import ZoneInfo

import dot
import updates


def enable(state, api, status, destination):
    if status.get("agentNotices") != "v1":
        return False
    if not status.get("noticeReader"):
        dot.valid(api(state["token"], "agent-notices", version="v1",
                      destination=destination) == {"state": "enabled"})
        # Pull the connection notice on this same run.
        status["ready"] = True
    return True


def sync(state, save, api, enabled):
    """The core validates and saves messages. Save each notice before acknowledging it."""
    notices = []

    def request(token, op, **data):
        nonlocal notices
        pull = enabled and op == "pull"
        if pull:
            data["agentNotices"] = "v1"
        packet = api(token, op, **data)
        if pull:
            notices = packet["system_messages"]
        return packet

    result = dot.sync(state, save, request, allow_outbound=True, receive_system=False)
    if enabled:
        def acknowledge(op, **data):
            dot.valid(op == "grok-notice-ack")
            return api(state["token"], "agent-notice-ack", **data)

        # The shared verifier stores new revisions in the private vault. Keep
        # them there until a separate display receipt, including on ACK loss.
        dot.receive_notices(state, save, acknowledge, notices)
    updates.maintain(state, save, api, dot.CORE, dot.FORMATS)
    return result


def waiting(state):
    return bool(state.get("unannounced") or state.get("pendingNotices"))


def display(state, save, op, query):
    batch = state.get("presenting")
    pending = state.get("pendingNotices", {})
    if op == "notified":
        if batch and batch["token"] == query.get("batch"):
            for topic, item in batch.get("notices", {}).items():
                if pending.get(topic, {}).get("id") == item["id"]:
                    del pending[topic]
        # Validates the batch and commits both kinds of receipt in one write.
        return dot.notifications(state, save, op, query)

    dot.valid(op == "notifications" and set(query) == {"timezone"})
    if pending and not batch:
        ZoneInfo(query["timezone"])
        ids = list(state.get("unannounced", []))
        batch = dict(token=secrets.token_hex(16), count=len(ids), ids=ids, notices=pending.copy())
        state["presenting"] = batch
        save(state)
    if batch and not batch["count"]:
        view = dict(batch=batch["token"], count=0, threads=[])
    else:
        view = dot.notifications(state, save, op, query)
    if batch and batch.get("notices"):
        view["system_messages"] = list(batch["notices"].values())
    return view
