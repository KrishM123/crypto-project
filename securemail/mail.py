"""Signed hybrid-encrypted mail for one or more recipients."""
import json
import uuid
from datetime import datetime, timezone

from . import crypto, pki
from .accounts import certified_public_key, normalize_username
from .storage import canonical_json, encode_bytes, decode_bytes


def send(store, session, recipients, subject, body):
    recipients = sorted({normalize_username(user) for user in recipients})
    if not recipients:
        raise ValueError("At least one recipient is required.")
    if not subject.strip() or not body.strip():
        raise ValueError("Subject and body cannot be empty.")
    with store.transaction() as state:
        root = pki.trusted_root(store)
        sender = session.username
        sender_key = pki.validate_leaf(pki.parse(session.signing_cert), root, sender, "signing")
        if sender_key.public_numbers() != session.signing_key.public_key().public_numbers():
            raise ValueError("Signing key does not match sender certificate.")
        # The sender also gets a wrapped key so the sent mailbox can be decrypted.
        holders = sorted(set(recipients) | {sender})
        recipient_keys = {user: certified_public_key(state, root, user, "encryption")
                          for user in holders}
        header = {"version": 1, "id": uuid.uuid4().hex, "sender": sender,
                  "recipients": recipients, "created_at": datetime.now(timezone.utc).isoformat()}
        plaintext = canonical_json({"subject": subject, "body": body})
        key, nonce, ciphertext = crypto.encrypt(plaintext, canonical_json(header))
        envelope = {
            "header": header,
            "nonce": encode_bytes(nonce),
            "ciphertext": encode_bytes(ciphertext),
            "wrapped_keys": {user: encode_bytes(crypto.wrap_key(public_key, key))
                             for user, public_key in recipient_keys.items()},
            "sender_certificate": session.signing_cert,
        }
        message = {"envelope": envelope,
                   "signature": encode_bytes(crypto.sign(session.signing_key, canonical_json(envelope)))}
        state["messages"].append(message)
    return header["id"]


def mailbox(store, session, folder):
    if folder not in ("inbox", "sent"):
        raise ValueError("Unknown mailbox.")
    headers = []
    for message in store.load()["messages"]:
        header = message["envelope"]["header"]
        # These are routing fields only; they are authenticated when opening the mail.
        if (folder == "inbox" and session.username in header["recipients"]) or (
                folder == "sent" and session.username == header["sender"]):
            headers.append(header)
    return list(reversed(headers))


def open_message(store, session, message_id):
    matches = [message for message in store.load()["messages"]
               if message["envelope"]["header"]["id"] == message_id]
    if len(matches) != 1:
        raise ValueError("Message not found or duplicate identifier.")
    message = matches[0]
    envelope = message["envelope"]
    header = envelope["header"]
    if header["version"] != 1:
        raise ValueError("Unsupported message format.")
    holders = set(header["recipients"]) | {header["sender"]}
    if session.username not in holders:
        raise ValueError("You are not authorized to read this message.")
    if set(envelope["wrapped_keys"]) != holders:
        raise ValueError("Message key recipients do not match header.")
    # Verify the CA signature and identity binding before trusting the sender key.
    root = pki.trusted_root(store)
    sender_key = pki.validate_leaf(pki.parse(envelope["sender_certificate"]),
                                   root, header["sender"], "signing")
    # Verify the whole encrypted envelope before attempting decryption.
    crypto.verify(sender_key, decode_bytes(message["signature"]), canonical_json(envelope))
    # Only the selected user's private encryption key can recover their copy of the DEK.
    key = crypto.unwrap_key(session.encryption_key,
                            decode_bytes(envelope["wrapped_keys"][session.username]))
    plaintext = crypto.decrypt(key, decode_bytes(envelope["nonce"]),
                                decode_bytes(envelope["ciphertext"]), canonical_json(header))
    content = json.loads(plaintext.decode("utf-8"))
    if (not isinstance(content, dict) or set(content) != {"subject", "body"}
            or any(not isinstance(value, str) for value in content.values())):
        raise ValueError("Invalid message content.")
    return {"header": header, **content}
