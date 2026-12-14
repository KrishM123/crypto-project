import copy
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization

from securemail import accounts, crypto, mail, pki
from securemail.storage import Storage, canonical_json, decode_bytes, encode_bytes


class SecureMailTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.store = Storage(Path(cls.temp.name) / "mail")
        cls.ca_password = "demo-CA-passphrase"
        cls.passwords = {name: f"{name}-demo-password" for name in ("alice", "bob", "carol", "dave")}
        pki.init_root(cls.store, cls.ca_password)
        for name, password in cls.passwords.items():
            accounts.register(cls.store, name, password, cls.ca_password)
        cls.users = {name: accounts.login(cls.store, name, password)
                     for name, password in cls.passwords.items()}
        cls.base = cls.store.load()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.store.save(copy.deepcopy(self.base))

    def send_group(self):
        return mail.send(self.store, self.users["alice"], ["bob", "carol"],
                         "Confidential subject", "Only intended readers can decrypt this.")

    def test_registration_authentication_and_persistence(self):
        with self.assertRaises(ValueError):
            accounts.login(self.store, "alice", "wrong password")
        with self.assertRaises(ValueError):
            accounts.register(self.store, "alice", "another-password", self.ca_password)
        with self.assertRaises(ValueError):
            accounts.register(self.store, "eve", "another-password", "wrong CA password")
        self.assertNotIn("eve", self.store.load()["users"])
        with self.assertRaises(ValueError):
            pki.init_root(self.store, self.ca_password)
        record = self.store.load()["users"]["alice"]
        self.assertNotIn(self.passwords["alice"], self.store.path.read_text())
        self.assertEqual(record["password"]["algorithm"], "scrypt")
        self.assertEqual((record["password"]["n"], record["password"]["r"],
                          record["password"]["p"]), (2**17, 8, 1))
        self.assertNotEqual(record["password"]["salt"], record["key_unlock_salt"])
        self.assertNotEqual(record["password"]["salt"],
                            self.store.load()["users"]["bob"]["password"]["salt"])
        unlock_password = encode_bytes(crypto.derive_password(
            self.passwords["alice"], decode_bytes(record["key_unlock_salt"]))).encode("ascii")
        for kind in ("encryption", "signing"):
            self.assertIn("ENCRYPTED PRIVATE KEY", record["keys"][kind]["private_pem"])
            with self.assertRaises(ValueError):
                crypto.load_private_key(record["keys"][kind]["private_pem"].encode("ascii"),
                                        self.passwords["alice"])
            # Confirm standard encrypted PKCS#8 PEM can be deserialized directly
            # by the library, without a custom encryption container.
            loaded = serialization.load_pem_private_key(
                record["keys"][kind]["private_pem"].encode("ascii"), unlock_password)
            with self.assertRaises(ValueError):
                serialization.load_pem_private_key(
                    record["keys"][kind]["private_pem"].encode("ascii"), b"wrong-password")
            cert = pki.parse(record["keys"][kind]["certificate_pem"])
            self.assertEqual(loaded.public_key().public_numbers(), cert.public_key().public_numbers())
            csr = x509.load_pem_x509_csr(record["keys"][kind]["csr_pem"].encode("ascii"))
            self.assertEqual(csr.public_key().public_numbers(), cert.public_key().public_numbers())
        reopened = Storage(self.store.directory)
        self.assertEqual(accounts.login(reopened, "alice", self.passwords["alice"]).username, "alice")

    def test_legacy_account_upgrades_without_losing_mail(self):
        mid = self.send_group()
        state = self.store.load()
        user = state["users"]["bob"]
        password = self.passwords["bob"]
        salt = decode_bytes(user["password"]["salt"])
        unlock_salt = decode_bytes(user["key_unlock_salt"])
        user["password"] = {"iterations": 600_000, "salt": encode_bytes(salt),
                            "verifier": encode_bytes(crypto.derive_legacy_password(password, salt))}
        legacy_unlock = encode_bytes(crypto.derive_legacy_password(password, unlock_salt))
        for purpose, key in (("signing", self.users["bob"].signing_key),
                             ("encryption", self.users["bob"].encryption_key)):
            user["keys"][purpose]["private_pem"] = crypto.protect_private_key(key, legacy_unlock).decode("ascii")
        self.store.save(state)
        with self.assertRaises(ValueError):
            accounts.login(self.store, "bob", "wrong password")
        self.assertEqual(self.store.load()["users"]["bob"], user)
        accounts.login(self.store, "bob", password)
        upgraded = self.store.load()["users"]["bob"]
        self.assertEqual(upgraded["password"]["algorithm"], "scrypt")
        self.assertNotEqual(upgraded["key_unlock_salt"], user["key_unlock_salt"])
        session = accounts.login(self.store, "bob", password)
        self.assertEqual(mail.open_message(self.store, session, mid)["subject"], "Confidential subject")

    def test_group_mail_and_sent_mail(self):
        mid = self.send_group()
        reopened = Storage(self.store.directory)
        for name in ("alice", "bob", "carol"):
            session = accounts.login(reopened, name, self.passwords[name])
            message = mail.open_message(reopened, session, mid)
            self.assertEqual(message["subject"], "Confidential subject")
            self.assertEqual(message["body"], "Only intended readers can decrypt this.")
        self.assertEqual(len(mail.mailbox(self.store, self.users["alice"], "sent")), 1)
        self.assertEqual(len(mail.mailbox(self.store, self.users["bob"], "inbox")), 1)
        self.assertEqual(len(mail.mailbox(self.store, self.users["dave"], "inbox")), 0)
        with self.assertRaises(ValueError):
            mail.open_message(self.store, self.users["dave"], mid)
        stored = self.store.path.read_text()
        self.assertNotIn("Confidential subject", stored)
        self.assertNotIn("Only intended readers", stored)
        envelope = self.store.load()["messages"][0]["envelope"]
        self.assertEqual(set(envelope["wrapped_keys"]), {"alice", "bob", "carol"})
        with self.assertRaises(ValueError):
            crypto.unwrap_key(self.users["dave"].encryption_key,
                              decode_bytes(envelope["wrapped_keys"]["bob"]))

    def test_unique_message_keys_and_nonces(self):
        self.send_group()
        self.send_group()
        first, second = [item["envelope"] for item in self.store.load()["messages"]]
        self.assertNotEqual(first["nonce"], second["nonce"])
        private = self.users["bob"].encryption_key
        key1 = crypto.unwrap_key(private, decode_bytes(first["wrapped_keys"]["bob"]))
        key2 = crypto.unwrap_key(private, decode_bytes(second["wrapped_keys"]["bob"]))
        self.assertNotEqual(key1, key2)

    def test_tampered_envelope_rejected(self):
        mid = self.send_group()
        clean = self.store.load()
        for field in ("ciphertext", "nonce", "wrapped_key", "timestamp", "signature"):
            with self.subTest(field=field):
                state = copy.deepcopy(clean)
                msg = state["messages"][0]
                env = msg["envelope"]
                def flip(value):
                    data = bytearray(decode_bytes(value))
                    data[0] ^= 1
                    return encode_bytes(data)
                if field == "wrapped_key":
                    env["wrapped_keys"]["bob"] = flip(env["wrapped_keys"]["bob"])
                elif field == "timestamp":
                    env["header"]["created_at"] = "changed"
                elif field == "signature":
                    msg["signature"] = flip(msg["signature"])
                else:
                    env[field] = flip(env[field])
                self.store.save(state)
                with self.assertRaises(InvalidSignature):
                    mail.open_message(self.store, self.users["bob"], mid)

    def test_gcm_tag_and_associated_data_independently(self):
        key, nonce, ciphertext = crypto.encrypt(b"secret", b"header")
        self.assertEqual(crypto.decrypt(key, nonce, ciphertext, b"header"), b"secret")
        with self.assertRaises(InvalidTag):
            crypto.decrypt(key, nonce, ciphertext, b"different header")
        corrupted = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with self.assertRaises(InvalidTag):
            crypto.decrypt(key, nonce, corrupted, b"header")

    def test_pki_identity_and_key_usage(self):
        state = self.store.load()
        root = pki.trusted_root(self.store)
        bob_enc = pki.parse(state["users"]["bob"]["keys"]["encryption"]["certificate_pem"])
        with self.assertRaises(ValueError):
            pki.validate_leaf(bob_enc, root, "carol", "encryption")
        with self.assertRaises(ValueError):
            pki.validate_leaf(bob_enc, root, "bob", "signing")
        state["users"]["carol"]["keys"]["encryption"]["certificate_pem"] = pki.pem(bob_enc)
        self.store.save(state)
        with self.assertRaises(ValueError):
            self.send_group()
        with tempfile.TemporaryDirectory() as other:
            wrong_root = pki.init_root(Storage(other), self.ca_password)
            with self.assertRaises(InvalidSignature):
                pki.validate_leaf(bob_enc, wrong_root, "bob", "encryption")

    def test_tampered_sender_certificate_rejected(self):
        mid = self.send_group()
        state = self.store.load()
        state["messages"][0]["envelope"]["sender_certificate"] = (
            state["users"]["bob"]["keys"]["signing"]["certificate_pem"])
        self.store.save(state)
        with self.assertRaises(ValueError):
            mail.open_message(self.store, self.users["bob"], mid)

    def test_signed_but_corrupted_ciphertext_rejected_by_gcm(self):
        mid = self.send_group()
        state = self.store.load()
        msg = state["messages"][0]
        env = msg["envelope"]
        data = bytearray(decode_bytes(env["ciphertext"]))
        data[0] ^= 1
        env["ciphertext"] = encode_bytes(data)
        msg["signature"] = encode_bytes(crypto.sign(self.users["alice"].signing_key,
                                                    canonical_json(env)))
        self.store.save(state)
        with self.assertRaises(InvalidTag):
            mail.open_message(self.store, self.users["bob"], mid)

    def test_invalid_recipient_rejected(self):
        with self.assertRaises(ValueError):
            mail.send(self.store, self.users["alice"], ["unknown"], "subject", "body")
        with self.assertRaises(ValueError):
            mail.send(self.store, self.users["alice"], [], "subject", "body")
        self.assertEqual(self.store.load()["messages"], [])


if __name__ == "__main__":
    unittest.main()
