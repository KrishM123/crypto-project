"""Independent sessions see persisted mail when writes do not overlap."""
import tempfile
import unittest

from securemail import accounts, mail, pki
from securemail.storage import Storage


class MultiSessionTests(unittest.TestCase):
    def test_independent_sessions_exchange_mail(self):
        with tempfile.TemporaryDirectory() as directory:
            alice_store = Storage(directory)
            bob_store = Storage(directory)
            password = "local-user-password"
            ca_password = "local-root-password"
            pki.init_root(alice_store, ca_password)
            accounts.register(alice_store, "alice", password, ca_password)
            accounts.register(bob_store, "bob", password, ca_password)
            alice = accounts.login(alice_store, "alice", password)
            bob = accounts.login(bob_store, "bob", password)

            mid = mail.send(alice_store, alice, ["bob"], "First", "Hello")
            self.assertEqual(mail.mailbox(bob_store, bob, "inbox")[0]["id"], mid)
            self.assertEqual(mail.open_message(bob_store, bob, mid)["body"], "Hello")

            reply = mail.send(bob_store, bob, ["alice"], "Reply", "Hi")
            self.assertEqual(mail.mailbox(alice_store, alice, "inbox")[0]["id"], reply)
            self.assertEqual(mail.open_message(alice_store, alice, reply)["body"], "Hi")
            self.assertEqual(len(mail.mailbox(alice_store, alice, "sent")), 1)


if __name__ == "__main__":
    unittest.main()
