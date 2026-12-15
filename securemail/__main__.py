"""Terminal menus for registering, logging in and exchanging mail."""
import argparse
import binascii
import getpass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm

from . import accounts, mail, pki
from .storage import DEFAULT_DATA_DIRECTORY, Storage

ERRORS = (ValueError, InvalidSignature, InvalidTag, UnsupportedAlgorithm,
          x509.ExtensionNotFound, binascii.Error, OSError, KeyError, TypeError)


def explain_error(error):
    if isinstance(error, (InvalidSignature, InvalidTag)):
        print("REJECTED: cryptographic verification failed. No message was decrypted or displayed.")
    else:
        print(f"REJECTED: {error}")


def new_password(prompt):
    password = getpass.getpass(prompt)
    accounts.check_password(password)
    return password


def compose(store, session):
    print("Registered users:", ", ".join(sorted(store.load()["users"])))
    recipients = input("To (comma-separated usernames): ").split(",")
    subject = input("Subject: ")
    print("Body (enter a single dot on its own line to finish):")
    lines = []
    while True:
        line = input()
        if line == ".":
            break
        lines.append(line)
    message_id = mail.send(store, session, recipients, subject, "\n".join(lines))
    print(f"Sent and encrypted. Message ID: {message_id}")


def browse_mailbox(store, session, folder):
    headers = mail.mailbox(store, session, folder)
    print(f"\n{folder.upper()} ({len(headers)})")
    if not headers:
        print("No messages. Open this mailbox again to check for new mail.")
        return
    print("Routing metadata only; signature and certificates checked when opening.")
    for i, header in enumerate(headers, start=1):
        print(f"{i}. From: {header['sender']} | To: {', '.join(header['recipients'])} | {header['created_at']}")
    choice = input("Open message number (Enter to go back): ").strip()
    if not choice:
        return
    index = int(choice) - 1
    if not 0 <= index < len(headers):
        raise ValueError("Invalid message number.")
    message = mail.open_message(store, session, headers[index]["id"])
    print("\n[OK] Sender certificate, RSA-PSS signature and AES-GCM tag verified")
    print(f"From: {message['header']['sender']}")
    print(f"To: {', '.join(message['header']['recipients'])}")
    print(f"Subject: {message['subject']}\n\n{message['body']}\n")


def user_menu(store, session):
    while True:
        print(f"\nSecureMail | {session.username}\n"
              "1. Compose mail\n2. Inbox\n3. Sent mail\n4. Log out")
        choice = input("> ").strip()
        try:
            if choice == "1":
                compose(store, session)
            elif choice in ("2", "3"):
                browse_mailbox(store, session, "inbox" if choice == "2" else "sent")
            elif choice == "4":
                return
            else:
                print("Invalid choice.")
        except ERRORS as error:
            explain_error(error)


def main():
    parser = argparse.ArgumentParser(description="Crypto lab project: encrypted mail")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA_DIRECTORY,
                        help="Local JSON and PEM storage directory")
    args = parser.parse_args()
    store = Storage(args.data)
    print("SecureMail | Cryptography Lab")
    if not store.root_cert.exists():
        print("First run: initialize the local trust root (CA operator only).")
        try:
            pki.init_root(store, new_password("Root CA password: "))
            print("Root CA initialized.")
        except ERRORS as error:
            explain_error(error)
            return 1
    while True:
        print("\n1. Register\n2. Log in\n3. Exit")
        choice = input("> ").strip()
        try:
            if choice == "1":
                username = input("Username: ")
                password = new_password("User password: ")
                print("CA operator: approve this local enrollment.")
                ca_password = getpass.getpass("Root CA password: ")
                registered = accounts.register(store, username, password, ca_password)
                print(f"Registered {registered}; two CSRs and CA-issued certificates saved.")
            elif choice == "2":
                session = accounts.login(store, input("Username: "), getpass.getpass("Password: "))
                print("Authenticated. Private keys unlocked.")
                try:
                    user_menu(store, session)
                finally:
                    del session
            elif choice == "3":
                return 0
            else:
                print("Invalid choice.")
        except ERRORS as error:
            explain_error(error)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nExiting SecureMail.")
