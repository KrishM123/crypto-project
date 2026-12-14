"""Independent local processes can safely share a mailbox without a server."""
import multiprocessing
import tempfile
import unittest

from securemail import accounts, mail, pki
from securemail.storage import Storage


CA_PASSWORD = "multi-terminal-ca-password"
USER_PASSWORD = "multi-terminal-user-password"


def terminal_session(directory, username, recipient, barrier):
    store = Storage(directory)
    barrier.wait(timeout=30)
    pki.init_root(store, CA_PASSWORD, if_missing=True)
    barrier.wait(timeout=30)
    accounts.register(store, username, USER_PASSWORD, CA_PASSWORD)
    barrier.wait(timeout=30)
    session = accounts.login(store, username, USER_PASSWORD)
    assert not mail.mailbox(store, session, "inbox")
    # Both sessions are already authenticated before either sends a message.
    barrier.wait(timeout=30)
    for index in range(5):
        mail.send(store, session, [recipient], f"{username}-{index}", "Hello")
    barrier.wait(timeout=30)
    # The original session sees mail delivered by the other process without login again.
    inbox = mail.mailbox(store, session, "inbox")
    assert len(inbox) == 5, inbox
    subjects = {mail.open_message(store, session, item["id"])["subject"] for item in inbox}
    assert subjects == {f"{recipient}-{index}" for index in range(5)}, subjects
    assert len(mail.mailbox(store, session, "sent")) == 5


class MultiTerminalTests(unittest.TestCase):
    def test_two_processes_initialize_register_send_and_receive(self):
        context = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as directory:
            barrier = context.Barrier(2)
            processes = [context.Process(target=terminal_session,
                                         args=(directory, sender, recipient, barrier))
                         for sender, recipient in [("alice", "bob"), ("bob", "alice")]]
            try:
                for process in processes:
                    process.start()
                for process in processes:
                    process.join(timeout=40)
                    self.assertEqual(process.exitcode, 0, "Concurrent terminal session failed")
                state = Storage(directory).load()
                self.assertEqual(set(state["users"]), {"alice", "bob"})
                self.assertEqual(len(state["messages"]), 10)
            finally:
                for process in processes:
                    if process.is_alive():
                        process.terminate()
                    process.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
