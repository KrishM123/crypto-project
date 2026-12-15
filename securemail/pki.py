"""Root CA, certificate requests, issuance, and verification."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from . import crypto
from .storage import write_private

ROOT_NAME = "SecureMail Lab Root CA"


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def usage(kind):
    return x509.KeyUsage(digital_signature=kind == "signing",
                         content_commitment=False, key_encipherment=kind == "encryption",
                         data_encipherment=False, key_agreement=False,
                         key_cert_sign=kind == "root", crl_sign=kind == "root",
                         encipher_only=False, decipher_only=False)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def parse(text):
    return x509.load_pem_x509_certificate(text.encode("ascii"))


def build_certificate(subject, issuer, public_key, signing_key, kind, expires):
    is_ca = kind == "root"
    return (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(issuer).public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None),
                           critical=True)
            .add_extension(usage(kind), critical=True)
            .sign(signing_key, hashes.SHA256()))


def verify_certificate(cert, issuer_key):
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("Unexpected certificate signature algorithm.")
    issuer_key.verify(cert.signature, cert.tbs_certificate_bytes,
                      padding.PKCS1v15(), cert.signature_hash_algorithm)
    if not cert.not_valid_before_utc <= datetime.now(timezone.utc) <= cert.not_valid_after_utc:
        raise ValueError("Certificate is outside its validity period.")


def init_root(store, password):
    if any(path.exists() for path in (store.root_key, store.root_cert, store.path)):
        raise ValueError("A store already exists; do not overwrite its trust root.")
    key = crypto.generate_rsa_key()
    subject = name(ROOT_NAME)
    cert = build_certificate(subject, subject, key.public_key(), key, "root",
                             datetime.now(timezone.utc) + timedelta(days=3650))
    write_private(store.root_key, crypto.protect_private_key(key, password))
    write_private(store.root_cert, pem(cert).encode("ascii"))
    store.save({"users": {}, "messages": []})
    return cert


def trusted_root(store):
    cert = parse(store.root_cert.read_text())
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    if cert.issuer != cert.subject or not constraints.ca:
        raise ValueError("Invalid root CA certificate.")
    if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
        raise ValueError("Root CA is not authorized to sign certificates.")
    verify_certificate(cert, cert.public_key())
    return cert


def open_root_key(store, password, root):
    key = crypto.load_private_key(store.root_key.read_bytes(), password)
    if key.public_key().public_numbers() != root.public_key().public_numbers():
        raise ValueError("CA private key does not match trusted certificate.")
    return key


def make_csr(username, key):
    return x509.CertificateSigningRequestBuilder().subject_name(name(username)).sign(
        key, hashes.SHA256())


def issue_certificate(csr, username, kind, root, root_key):
    if kind not in ("signing", "encryption"):
        raise ValueError("Unknown leaf key purpose.")
    if csr.subject != name(username):
        raise ValueError("CSR subject does not match registered identity.")
    key = csr.public_key()
    if csr.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("Unexpected CSR signature algorithm.")
    key.verify(csr.signature, csr.tbs_certrequest_bytes, padding.PKCS1v15(),
               csr.signature_hash_algorithm)
    expires = min(datetime.now(timezone.utc) + timedelta(days=365), root.not_valid_after_utc)
    return build_certificate(csr.subject, root.subject, key, root_key, kind, expires)


def validate_leaf(cert, root, username, kind):
    if kind not in ("signing", "encryption"):
        raise ValueError("Unknown leaf key purpose.")
    if cert.issuer != root.subject or cert.subject != name(username):
        raise ValueError("Certificate identity or issuer mismatch.")
    verify_certificate(cert, root.public_key())
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("User certificates cannot act as CAs.")
    if cert.extensions.get_extension_for_class(x509.KeyUsage).value != usage(kind):
        raise ValueError("Certificate is not authorized for this key purpose.")
    return cert.public_key()
