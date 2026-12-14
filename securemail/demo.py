"""A disposable, reproducible end-to-end demonstration: python -m securemail.demo."""
import tempfile

from cryptography.exceptions import InvalidSignature

from . import accounts, mail, pki
from .storage import Storage, decode_bytes, encode_bytes


def main():
    with tempfile.TemporaryDirectory(prefix="securemail-demo-") as directory:
        store = Storage(directory)
        ca_password = "demo-root-password"
        print("SECUREMAIL | LOCAL CRYPTOGRAPHY DEMO")
        print("Temporary storage; no real accounts or messages are changed.\n")
        pki.init_root(store, ca_password)
        print("[OK] Created encrypted RSA root key and X.509 root certificate")
        users = {}
        for name in ("alice", "bob", "carol", "dave"):
            password = f"{name}-demo-password"
            accounts.register(store, name, password, ca_password)
            users[name] = accounts.login(store, name, password)
            print(f"[OK] {name}: registered, CA-certified and authenticated")
        subject = "Confidential project update"
        body = "The team meets at 10:00 tomorrow."
        mid = mail.send(store, users["alice"], ["bob", "carol"], subject, body)
        print("\n[OK] Alice -> Bob, Carol: signed and encrypted mail")
        envelope = store.load()["messages"][0]["envelope"]
        print("     One AES-256-GCM ciphertext; RSA-OAEP keys for:",
              ", ".join(envelope["wrapped_keys"]))
        print("     Subject/body absent from persistent JSON:",
              subject not in store.path.read_text() and body not in store.path.read_text())
        for name in ("bob", "carol"):
            message = mail.open_message(store, users[name], mid)
            print(f"\n[OK] {name} verified CA, RSA-PSS signature and GCM tag")
            print(f"     Subject: {message['subject']}")
            print(f"     Body: {message['body']}")
        try:
            mail.open_message(store, users["dave"], mid)
        except ValueError:
            print("\n[OK] Dave is not an authorized recipient; access denied")
        else:
            raise AssertionError("Unauthorized recipient could read message")
        state = store.load()
        raw = bytearray(decode_bytes(state["messages"][0]["envelope"]["ciphertext"]))
        raw[0] ^= 1
        state["messages"][0]["envelope"]["ciphertext"] = encode_bytes(raw)
        store.save(state)
        try:
            mail.open_message(store, users["bob"], mid)
        except InvalidSignature:
            print("[OK] Modified ciphertext: signature verification failed")
        else:
            raise AssertionError("Tampered message was accepted")
        print("\nDemo complete. All temporary data removed on exit.")


if __name__ == "__main__":
    main()
