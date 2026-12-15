# SecureMail

An educational, local encrypted mail application for the UC3M Cryptography lab.
It supports any number of registered accounts, one-to-one and multi-recipient
mail, encrypted inbox/sent storage, digital signatures, and a small X.509 PKI.
It uses Python and `cryptography`; no server, SQL database, or external service.
Multiple terminals on the same macOS/Linux machine can run independent sessions
against the same local mailbox.

## Run

If you are setting up on a new machine, use Python 3.9+:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m securemail
```

An existing virtual environment with `cryptography` installed can skip the
installation step. On first launch, choose a CA password (at least 12 characters).
This is the local enrollment operator's password, not a user's password.

All normal application data is stored in `data/` at the project root, regardless
of the working directory. This entire directory is ignored by Git:

| File | Contents |
|---|---|
| `data/mail.json` | Accounts, encrypted private keys, certificates, and encrypted messages |
| `data/root-ca.pem` | Public CA certificate |
| `data/root-ca-key.pem` | Encrypted CA private key |
| `data/mail.lock` | File lock for multiple terminals |

Only the current scrypt password format is supported. There is no automatic
migration. To reset accounts and mail, exit all running sessions and delete
`data/mail.json`. To reset the CA as well, delete the entire `data/` directory.
The next launch recreates the necessary storage. Any old `.maildata/` directory
is ignored and no longer used by default. Tests can use a separate store via
`--data`.

## Try it

1. Register Alice, Bob, and Carol, supplying each user's password and the CA
   operator's password when prompted to approve their registration.
2. Log in as Alice. Compose a message to `bob,carol`. Enter a subject and body,
   then type a dot on a line by itself to send.
3. In another terminal, log in as Bob, open the inbox and select the message.
   Alice can remain logged in. The program verifies Alice's certificate and
   signature and decrypts the subject and body.
4. Repeat as Carol. Alice can also read her sent copy.
5. Register Dave; he does not receive the message. No key for Dave exists in the
   envelope, so his private key cannot decrypt the message even if he sees JSON.

The directory, message sender, recipients, and time are searchable routing
metadata; message subject and body stay encrypted until opened.

## Multiple terminals (no network)

Open two or more terminals in the project directory. In **each** terminal, run:

```sh
source .venv/bin/activate
python -m securemail
```

Initialize the CA once and register the users. Log in as Alice in one terminal
and Bob in another. Send a message from Alice, then choose Inbox (option 2) in
Bob's terminal. Bob can reply while Alice remains logged in. Reopen Inbox to see
new messages; no logout or restart is necessary. A third terminal can log in as
Carol to receive group mail.

All terminals must use the same data directory (`data/` at the project root by default). A
separate `mail.lock` file serializes registration and message writes so simultaneous
updates cannot overwrite one another. Each read loads the latest complete JSON
snapshot. The lock exists only on the local filesystem; there are no sockets or
network services.

## Automated demo and tests

```sh
python -m securemail.demo
python -m unittest discover -v
```

The demo creates four disposable users, demonstrates group mail and rejects a
modified message. It never touches the normal data directory. The tests exercise
the UI and cryptographic properties, including wrong credentials, substitution,
tampering, unauthorized decryption, and simultaneous initialization, registration,
and mail exchange by two independent processes.

## Where the cryptography lives

| Graded capability | Implementation |
|---|---|
| Authentication | `accounts.py`, `crypto.py`: salted scrypt verification (N=2^17, r=8, p=1) |
| Key management | `accounts.py`, `crypto.py`: separate RSA key pairs, standard encrypted PKCS#8 PEM with a separately scrypt-derived unlock passphrase, RSA-OAEP session key wrapping |
| Authenticated encryption | `crypto.py`, `mail.py`: AES-256-GCM, fresh per-message key and nonce, associated data |
| Signatures | `crypto.py`, `mail.py`: RSA-PSS with SHA-256; persisted signed encrypted envelope |
| PKI | `pki.py`: RSA root, user CSRs, signing/encryption leaf certificates, manual signature and identity/usage verification |
| Persistence | `storage.py`: JSON, Base64, atomic writes, cross-process file locking, owner-only file permissions |
| User interface | `__main__.py`: CLI registration, login, compose, inbox, sent, verified directory |

## Design

The sender generates one random AES message key and nonce, encrypts subject +
body with AES-GCM, and wraps the AES key separately for each authorized account
(including the sender for Sent mail). Each wrapping uses the recipient's validated
RSA encryption certificate. The complete envelope is signed using the sender's
separate RSA signing key. The reader validates the sender certificate, verifies
the signature, unwraps their AES key, and authenticates/decrypts the content.

See [the final PDF lab report](docs/lab-report.pdf) or its [LaTeX source](docs/latex-report/main.tex) for the architecture, key hierarchy, code excerpts, test results, and limitations. The [complete LaTeX source ZIP](docs/securemail-latex-source.zip) includes the terminal evidence images and can be imported into Overleaf.

This is a class project, not production email. It models a trusted local enrollment
operator and a shared local store, not Internet SMTP, a remote mail server,
or a malicious OS. There is no forward secrecy, certificate renewal/revocation,
delivery/availability guarantee, or protection against a compromised unlocked
client. Do not use it for real confidential information.
