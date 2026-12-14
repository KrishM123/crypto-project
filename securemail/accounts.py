"""Enrollment, password authentication and protected user key pairs."""
import os
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization

from . import crypto, pki
from .storage import encode_bytes, decode_bytes

USERNAME_PATTERN = re.compile(r"[a-z][a-z0-9_-]{2,31}")


def normalize_username(username):
    username = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Username must be 3-32 letters, digits, underscores or hyphens; start with a letter.")
    return username


def check_password(password):
    if len(password) < 12:
        raise ValueError("Use a password of at least 12 characters.")


@dataclass
class Session:
    username: str
    signing_key: object
    encryption_key: object
    signing_cert: str


def new_account_protection(password):
    # Separate scrypt salts prevent the stored login verifier from unlocking
    # the standard encrypted PKCS#8 PEM. The unlock passphrase is not stored.
    unlock_salt = os.urandom(16)
    unlock_password = encode_bytes(crypto.derive_password(password, unlock_salt))
    return {"password": crypto.password_record(password),
            "key_unlock_salt": encode_bytes(unlock_salt)}, unlock_password


def register(store, username, password, ca_password):
    """Local lab enrollment: CA operator approves by unlocking the root."""
    username = normalize_username(username)
    check_password(password)
    with store.transaction() as state:
        root = pki.trusted_root(store)
        if username in state["users"]:
            raise ValueError("Username already registered.")
        root_key = pki.open_root_key(store, ca_password, root)
        user, unlock_password = new_account_protection(password)
        user["keys"] = {}
        for purpose in ("signing", "encryption"):
            key = crypto.generate_rsa_key()
            csr = pki.make_csr(username, key)
            cert = pki.issue_certificate(csr, username, purpose, root, root_key)
            user["keys"][purpose] = {
                "private_pem": crypto.protect_private_key(key, unlock_password).decode("ascii"),
                "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                "certificate_pem": pki.pem(cert),
            }
        state["users"][username] = user
    return username


def certified_public_key(state, root, username, purpose):
    if username not in state["users"]:
        raise ValueError(f"No registered account: {username}")
    text = state["users"][username]["keys"][purpose]["certificate_pem"]
    return pki.validate_leaf(pki.parse(text), root, username, purpose)


def login(store, username, password):
    username = normalize_username(username)
    state = store.load()
    user = state["users"].get(username)
    if not user or not crypto.verify_password(password, user["password"]):
        raise ValueError("Invalid username or password.")
    root = pki.trusted_root(store)
    legacy = crypto.is_legacy_password(user["password"])
    derive = crypto.derive_legacy_password if legacy else crypto.derive_password
    unlock_password = encode_bytes(derive(password, decode_bytes(user["key_unlock_salt"])))
    keys = {}
    for purpose in ("signing", "encryption"):
        expected = certified_public_key(state, root, username, purpose)
        key = crypto.load_private_key(user["keys"][purpose]["private_pem"].encode("ascii"), unlock_password)
        if key.public_key().public_numbers() != expected.public_numbers():
            raise ValueError("Stored private key does not match its certified public key.")
        keys[purpose] = key
    if legacy:
        # Upgrade old password records and re-encrypt the same private keys
        # after successful authentication, so existing messages remain readable.
        protection, new_unlock_password = new_account_protection(password)
        with store.transaction() as latest:
            if latest["users"].get(username) == user:
                updated = latest["users"][username]
                updated.update(protection)
                for purpose, key in keys.items():
                    updated["keys"][purpose]["private_pem"] = crypto.protect_private_key(
                        key, new_unlock_password).decode("ascii")
    return Session(username, keys["signing"], keys["encryption"],
                   user["keys"]["signing"]["certificate_pem"])
