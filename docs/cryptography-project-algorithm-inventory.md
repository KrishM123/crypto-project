# Cryptography Project: Algorithm Inventory

A reference for designing the cryptography lab application. Based on the course's Modules 1–9, midterm preparation, Aula Global assignment instructions, and the professor's email of December 12, 2026.

## Course algorithm inventory

| Purpose | Algorithms and techniques | Module |
|---|---|---|
| Classical encryption | Caesar and shift, affine, Vigenère, autokey, transposition, Enigma | 2 |
| Perfect secrecy | Vernam / one-time pad | 2–4 |
| Randomness and keystream generation | RNG, PRNG, CSPRNG, LFSR | 3–4 |
| Stream encryption | RC4, ChaCha, Salsa20, A5/1, A5/2, HC-128, SNOW (examples) | 4 |
| Block encryption | DES, Triple DES, AES | 4 |
| Block cipher modes | ECB, CBC, CTR, CFB, OFB | 4 |
| Asymmetric encryption | RSA, RSA-OAEP | 5 |
| Key agreement | Diffie-Hellman, ECDH | 5 |
| Key encapsulation | RSA-KEM, ML-KEM (introduced) | 5 |
| Hashing | MD5, SHA-0, SHA-1, SHA-2, SHA-3, SHAKE | 6 |
| Message authentication | HMAC, CMAC | 6 |
| Authenticated encryption | AES-GCM; compositions of encryption and MACs | 6 |
| Digital signatures | RSA, RSA-PSS, ElGamal, Blind RSA (practice problems) | 7 |
| User authentication | Password hashing, one-time passwords, hash chains, challenge-response | 9 |

Historical and textbook techniques are useful for understanding the course but are not necessarily suitable for securing the application.

## Supporting concepts

| Concept | Purpose |
|---|---|
| Hybrid encryption | Protect a symmetric session key with asymmetric cryptography and use the symmetric key for the data. |
| Key derivation (KDF) | Derive usable cryptographic keys from secret material. |
| Key wrapping | Protect one key with another key. |
| Key distribution center (KDC) | Distribute session keys through a trusted authority. |
| X.509 certificates | Bind public keys to identities. |
| Certificate authority (CA) | Issue and sign certificates. |
| PKI | Establish and manage trust between users. |
| Certificate chains | Verify identities through a hierarchy of trusted authorities. |
| CRL / OCSP | Check certificate revocation status. |
| Signcryption | Combine confidentiality and sender authentication. |
| Multifactor authentication | Authenticate using independent factors. |

Mathematical foundations: modular arithmetic, finite fields, elliptic curves, discrete logarithms and lattices.

Security foundations: entropy, computational versus information-theoretic security, collision resistance, indistinguishability, non-malleability, attack models and forgery resistance.

## Assignment requirements

| Requirement | Marks | Potential implementation |
|---|---:|---|
| User authentication | 0.3 | Password hashing |
| Key management | 0.5 | KDF, key wrapping, encrypted private keys |
| Authenticated encryption (or symmetric encryption and MAC) | 0.6 | AES-GCM or AES + HMAC |
| Digital signature generation and verification (rubric alternative: asymmetric encryption) | 0.6 | RSA-PSS or Ed25519; RSA-OAEP for encryption |
| Mini-PKI | 1.0 | Root CA, X.509 certificates, certificate verification |
| Report | 1.0 | Architecture, design decisions, demonstrations |
| **Total** | **4.0** | |

The app must support multiple users, registration, login, persistent data storage and protection, and certified public keys. The main requirements explicitly ask for persistent digital signatures and verification, so plan to include them even if asymmetric encryption is also used. A self-signed user certificate alone does not earn full PKI marks.

Use Python and the `cryptography` library. Generate CSRs in Python and implement the CA with either Python or OpenSSL. Follow the assignment guidance to verify signatures in certificate chains against the trusted root.

## Practical toolbox for the app

| Tool | Potential application |
|---|---|
| AES-GCM | Encrypt and authenticate stored data or messages. |
| RSA-OAEP | Encrypt a symmetric key for a recipient. |
| RSA-PSS | Sign documents, messages or approvals. |
| Ed25519 | Alternative signature algorithm recommended in the assignment. |
| Diffie-Hellman / ECDH | Establish a shared secret. |
| SHA-256 | Compute cryptographic digests. |
| HMAC | Authenticate messages using a shared key. |
| KDF | Derive keys or protect keys using passwords. |
| X.509 + Root CA | Establish trusted user identities. |
| Challenge-response | Prove possession of a secret or private key. |

## App design principles

Choose an application where users naturally need to authenticate, store confidential information, exchange data securely, sign or approve something, and verify one another's identities.

Every cryptographic primitive should solve a genuine functional problem. We do not need to use every algorithm taught in the course.

The professor emphasizes a working app, justified algorithm choices, clear key management, and the ability to explain the entire architecture and show the code implementing each cryptographic function during the defense. The report should be clear and technically correct, with code snippets, terminal/interface screenshots, and diagrams of key hierarchies or complex flows.

## Next step

Brainstorm app ideas that naturally satisfy all the graded requirements with a coherent and defensible cryptographic architecture.
