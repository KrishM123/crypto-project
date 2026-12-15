# SecureMail: A Local Encrypted Mail Application

**Cryptography laboratory | Universidad Carlos III de Madrid | 2026–27**

## 1. Objective and scope

SecureMail is a multi-user local mail system designed to integrate the cryptographic techniques covered in the course. Registered users can send confidential messages to one or more other registered users, receive mail, inspect their sent messages, and establish the certified identity of a sender. The application runs in a Python terminal menu and uses the pyca/cryptography library. Persistent information is stored locally in JSON and PEM files.

The application implements confidentiality, data integrity, sender authenticity, and certified public-key identity. The local registration authority is represented by the CA operator, who approves enrollment and holds the root CA password; users have separate individual passwords.

## 2. Cryptographic design

| Function | Selection | Reason |
|---|---|---|
| Login verifier | scrypt, random 128-bit salt, N=2^17, r=8, p=1 | Password is not stored; a memory-hard derivation (approximately 128 MiB) and a per-user salt make guesses more expensive. |
| Private-key protection | scrypt with a distinct random salt, standard encrypted PKCS#8 PEM | The stored password verifier cannot directly unlock the private keys; the encryption and signing keys are protected until login. |
| Key generation | RSA-2048 with exponent 65537; fresh AES-256 keys and 96-bit nonces | Different key pairs separate signing from encryption, and each mail gets independently generated symmetric material. |
| Confidentiality and integrity | AES-256-GCM | Authenticated encryption protects both the subject and body and authenticates routing metadata as associated data. |
| Session key distribution | RSA-OAEP with SHA-256 and MGF1-SHA256 | A short AES key can be encrypted for each account without sharing long-term secrets. |
| Digital signature | RSA-PSS, SHA-256, MGF1-SHA256, maximum-length salt | Authenticate the complete mail envelope and detect modifications. |
| Certificates and trust | X.509, RSA CA signatures with PKCS#1 v1.5 and SHA-256 | Establish a trusted binding between an account identity and each public key. |

The application uses the library's standard encrypted PKCS#8 private-key format, PEM encoding and `BestAvailableEncryption`, as recommended in the Aula Global digital-signatures guidance. Users' encrypted PEM bytes are decoded as ASCII text for JSON persistence and restored exactly for `load_pem_private_key`. Certificates encode the corresponding public keys as SubjectPublicKeyInfo. The root CA key is also stored as encrypted PKCS#8 PEM under the operator's distinct password. Binary ciphertexts, nonces, signatures, password salts, and wrapped keys are serialized in Base64; Base64 is only reversible encoding, not encryption.

### Key hierarchy

```mermaid
flowchart TD
    R["Root CA RSA key pair"] -->|"Certifies"| A["Alice"]
    R -->|"Certifies"| B["Bob"]
    R -->|"Certifies"| C["Carol"]
    A --> AS["Signing key"]
    A --> AE["Encryption key"]
    B --> BS["Signing key"]
    B --> BE["Encryption key"]
    C --> CS["Signing key"]
    C --> CE["Encryption key"]
```

Each identity owns two private keys. The signing key performs RSA-PSS signatures and the encryption key performs RSA-OAEP decryption. The corresponding public keys are distributed through their CA-issued certificates. The CA never needs a user's private key to certify their public key.

## 3. Registration and authentication

During registration, the program verifies that the username is unique, requests an account password, and asks the local CA operator to authorize enrollment. It generates a separate RSA key pair for signing and encryption, and constructs a signed PKCS#10 certificate signing request (CSR) for each.

The root CA validates each CSR signature (proof of possession), checks the requested identity, and issues an X.509 leaf certificate. The certificate subject identifies the account; the KeyUsage extension identifies whether the public key is allowed to sign or encrypt. The BasicConstraints extension prohibits user certificates from acting as CAs.

The password verifier is derived with scrypt. An independent salt derives a different passphrase for the library’s standard encrypted PKCS#8 PEM serialization. This avoids making the stored verifier a private-key unlock secret. Only the current password format is accepted. The application stores both salts and the verifier, but not the password or the unlock secret. On login, it recomputes the verifier and compares it in constant time, derives the unlock secret and loads the two private keys. It checks that each recovered private key matches its validated certificate.

Relevant implementation: `accounts.register`, `accounts.login`, `crypto.password_record`, `crypto.verify_password`, `pki.make_csr`, `pki.issue_certificate`.

## 4. Sending and opening encrypted mail

### Sending

1. Alice selects Bob and Carol as recipients. The program independently validates their RSA encryption certificates and Alice's certificate against its locally trusted root.
2. A fresh 256-bit AES key K and 96-bit random nonce N are generated for this message. AES-GCM encrypts the subject and body. The canonicalized mail header is used as additional authenticated data (AAD).
3. RSA-OAEP encrypts K separately for Bob, Carol, and Alice (the sender receives a wrapped key for the Sent mailbox).
4. Alice signs a deterministic JSON representation of the envelope, including the header, nonce, ciphertext/tag, all wrapped keys, and her signing certificate, using RSA-PSS.
5. The signed envelope is persisted in JSON. Its subject and body are never persisted as plaintext.

```mermaid
flowchart TD
    P["Subject and body"] --> G["AES-GCM"]
    H["Header AAD"] --> G
    K["Fresh AES key"] --> G
    K --> W["RSA-OAEP wrapping"]
    W --> WB["Bob's wrapped key"]
    W --> WC["Carol's wrapped key"]
    W --> WA["Alice's wrapped key"]
    G --> E["Encrypted envelope"]
    WB --> E
    WC --> E
    WA --> E
    E --> S["RSA-PSS signature"]
    E --> J["Persistent JSON"]
    S --> J
```

In the actual code, `crypto.encrypt` creates and encrypts with the session key:

```python
key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)
return key, nonce, AESGCM(key).encrypt(nonce, plaintext, aad)
```

`mail.send` wraps the same key for each account, then signs the complete envelope:

```python
"wrapped_keys": {
    user: encode_bytes(crypto.wrap_key(public_key, key))
    for user, public_key in recipient_keys.items()
}
```

```python
message = {"envelope": envelope,
           "signature": encode_bytes(
               crypto.sign(session.signing_key, canonical_json(envelope)))}
```

The symmetric encryption cost is independent of the number of recipients; only key wrapping is repeated. This is hybrid encryption, not direct RSA encryption of the mail content.

### Opening

1. Bob logs in and selects an inbox message.
2. The application checks the intended recipients and validates Alice's signing certificate against its trusted CA, checking the issuer, subject, purpose, validity and certificate signature.
3. Bob verifies the RSA-PSS signature using Alice's certified public key before attempting decryption.
4. Bob unwraps his encrypted AES session key using his own private encryption key.
5. AES-GCM verifies its authentication tag, including AAD, and only then returns the message content.

```mermaid
flowchart TD
    A["Read signed envelope"] --> B["Validate sender certificate"]
    B --> C["Verify RSA-PSS signature"]
    C --> D["Unwrap AES key with RSA-OAEP"]
    D --> E["Verify GCM tag and decrypt"]
    E --> F["Display verified mail"]
    B -->|"failure"| X["Reject"]
    C -->|"failure"| X
    D -->|"failure"| X
    E -->|"failure"| X
```

Relevant implementation: `mail.send`, `mail.open_message`, `crypto.encrypt`, `crypto.decrypt`, `crypto.wrap_key`, `crypto.unwrap_key`, `crypto.sign`, `crypto.verify`.

## 5. Public-key infrastructure and persistent representation

The laboratory's CA hierarchy has a self-signed, locally trusted root and CA-signed user certificates. A root's self-signature alone does not establish trust: the root file is provisioned during setup and trusted by the application. User certificates are never trusted merely because they are contained in a mail or JSON file.

Certificate signature verification uses the exact signed X.509 bytes, in accordance with the assignment, rather than the library's general path validator:

```python
issuer_key.verify(cert.signature, cert.tbs_certificate_bytes,
                  padding.PKCS1v15(), cert.signature_hash_algorithm)
```

The application additionally checks the signature algorithm, expected subject and issuer, BasicConstraints, KeyUsage, public-key type, validity period, and unsupported critical extensions. The certificate issuer is always our local root; there are no intermediate CAs. The trusted root must be authentic and protected from replacement.

The persistent `data/` directory at the project root is ignored by Git and contains:

| File | Contents |
|---|---|
| root-ca.pem | Trusted public CA certificate |
| root-ca-key.pem | Encrypted CA private key |
| mail.json | User password verifiers and salts, encrypted user private keys, CSRs and certificates, signed encrypted messages |
| mail.lock | Stable file for locking concurrent writes |

The mail header (sender, recipients, timestamp and identifier) is visible for routing and is authenticated by both GCM and the signature. A user cannot read the contents simply by decoding Base64. The signatures cover canonical JSON bytes so changes to formatting of the surrounding file do not alter the signed representation. Atomic file replacement and a separate file lock protect JSON updates from simultaneous local processes.

## 6. Demonstration and assessment

The reproducible demonstration runs in a disposable temporary store:

```sh
python -m securemail.demo
python -m unittest discover -v
```

See [demo-transcript.txt](demo-transcript.txt) for the actual output. The figure below is a rendering of that captured terminal transcript.

![Captured terminal demonstration](demo-evidence.png)

The following are demonstrated:

- Four users register and log in with certified keys.
- Alice sends one encrypted message to Bob and Carol.
- Bob and Carol independently verify and decrypt the message.
- Dave is denied access; his key cannot recover Bob's session key.
- Persistent JSON does not contain the subject or body.
- Changing the ciphertext causes the signed envelope to be rejected.

The automated tests cover standard encrypted PKCS#8 PEM deserialization, rejection of unsupported password records, project-local storage, simultaneous local terminal sessions, the menu flow, authentication, enrollment approval, persistence, distinct message keys and nonces, invalid recipients, unauthorized decryption, tampered envelopes, substituted certificates, wrong roots, and independent AES-GCM tag and AAD verification.

| Graded requirement | Evidence | Points available |
|---|---|---:|
| User authentication | Registration, login, salted password verification | 0.3 |
| Key management | Independent RSA pairs, encrypted key storage, fresh AES keys, OAEP wrapping | 0.5 |
| Authenticated encryption | AES-GCM plus authenticated header | 0.6 |
| Digital signatures | RSA-PSS generation, persistence and verification | 0.6 |
| Mini-PKI | Root CA, signed CSRs, X.509 issuance, manual certificate signature verification | 1.0 |
| Report | Architecture, algorithms, code and reproducible demonstration | 1.0 |

## 7. Limitations and security assumptions

SecureMail is a teaching application, not a production mail provider. The CA operator is trusted to confirm identity during local registration. The underlying operating system and runtime are trusted, the root certificate is provisioned locally, and the shared local storage is protected by filesystem locks. A malicious operating system or compromised unlocked user session can read private keys or plaintext. Password guessing against a copied database can still succeed if the password is weak. File access requires appropriate OS permissions.

The system does not implement certificate renewal, CRLs/OCSP, recovery, rollback/replay resistance, forward secrecy, or real network delivery. A compromise of a user's long-term RSA encryption key could expose older mail intended for that account. Recipient identities and timing are intentionally public routing metadata. These features are outside the scope of the assignment; they are not claimed as security guarantees.
