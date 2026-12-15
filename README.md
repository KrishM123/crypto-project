# SecureMail

A local Python encrypted mail application for the UC3M Cryptography lab.
Users register, log in, and exchange encrypted, signed messages with one or
more recipients. The application uses JSON and the `cryptography` library.

## Run

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m securemail
```

On first launch, choose a CA password (at least 12 characters). The CA operator
uses this password to approve each registration. Each user also has an
individual password of at least 12 characters.

1. Register Alice, Bob and Carol.
2. Log in as Alice and compose mail to `bob,carol`.
3. Enter a subject and multiline body, ending with a dot on its own line.
4. Open the inbox as Bob or Carol to verify and decrypt the message.
5. Alice can also open her sent copy.

Multiple terminals may share the same data store, but only perform one operation
at a time. Concurrent access and interrupted writes can corrupt or lose data.

## Storage

The Git-ignored `data/` directory holds:

| File | Contents |
|---|---|
| `mail.json` | Users, password verifiers, encrypted private keys, CSRs, certificates, encrypted messages |
| `root-ca.pem` | Trusted public CA certificate |
| `root-ca-key.pem` | Encrypted CA private key |

Subject and body are encrypted; sender, recipients and time remain visible.
Tests may select an independent store using `--data DIRECTORY`.

## Cryptography

| Module | Role |
|---|---|
| `accounts.py` | Registration, login and private-key protection |
| `crypto.py` | Salted scrypt, encrypted PKCS#8 PEM, AES-256-GCM, RSA-OAEP and RSA-PSS |
| `pki.py` | Root CA, CSRs, X.509 certificate issuance and verification |
| `mail.py` | Signed envelopes, encrypted messages and per-recipient AES key wrapping |
| `storage.py` | JSON persistence and Base64 encoding |
| `__main__.py` | Interactive CLI |

Every message has a fresh AES key and nonce. RSA-OAEP wraps the AES key for
each recipient and the sender. RSA-PSS signs the complete encrypted envelope.
Recipients verify the sender's certificate and signature before unwrapping the
AES key and authenticating and decrypting the message.

## Tests and report

```sh
python -m unittest discover -v
```

See the [lab report](docs/lab-report.md), [LaTeX source](docs/latex-report/main.tex)
and [Overleaf source ZIP](docs/securemail-latex-source.zip) for the design and
assessment evidence. The existing PDF copies are from before the simplification.

This is a teaching project with a trusted local CA operator and OS, not a
production mail service. Do not use it for real confidential information.
