"""One-level X.509 PKI: trusted root, CSRs, CA-issued leaf certificates.

Manual certificate signature verification follows the lab instructions.
This intentionally implements only our own RSA root/leaf certificate profile,
not a general-purpose X.509 path validator.
"""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from . import crypto
from .storage import write_private

ROOT_NAME = "SecureMail Lab Root CA"


def now():
    return datetime.now(timezone.utc)


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def validity(cert):
    # Compatibility with older pyca versions, whose date properties are naive UTC.
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    return (cert.not_valid_before.replace(tzinfo=timezone.utc),
            cert.not_valid_after.replace(tzinfo=timezone.utc))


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


def check_time(cert):
    start, end = validity(cert)
    if not start <= now() <= end:
        raise ValueError("Certificate is outside its validity period.")


def verify_certificate_signature(cert, issuer_key):
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("Unexpected certificate signature algorithm.")
    issuer_key.verify(cert.signature, cert.tbs_certificate_bytes,
                      padding.PKCS1v15(), cert.signature_hash_algorithm)


def check_profile(cert, kind):
    # Only accept the extensions that this deliberately small PKI understands.
    allowed = {x509.ExtensionOID.BASIC_CONSTRAINTS, x509.ExtensionOID.KEY_USAGE}
    for extension in cert.extensions:
        if extension.critical and extension.oid not in allowed:
            raise ValueError("Unsupported critical certificate extension.")
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if constraints != x509.BasicConstraints(ca=kind == "root",
                                            path_length=0 if kind == "root" else None):
        raise ValueError("Unexpected certificate CA constraints.")
    if key_usage != usage(kind):
        raise ValueError("Certificate is not authorized for this key purpose.")
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Unexpected certificate public key.")
    check_time(cert)


def init_root(store, password, *, if_missing=False):
    with store.locked():
        files = (store.root_key, store.root_cert, store.path)
        if any(path.exists() for path in files):
            if if_missing and all(path.exists() for path in files):
                return None  # Another terminal initialized the store first.
            raise ValueError("A store already exists; do not overwrite its trust root.")
        key = crypto.generate_rsa_key()
        start = now()
        cert = (x509.CertificateBuilder().subject_name(name(ROOT_NAME))
                .issuer_name(name(ROOT_NAME)).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(start - timedelta(minutes=1))
                .not_valid_after(start + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(usage("root"), critical=True)
                .sign(key, hashes.SHA256()))
        write_private(store.root_key, crypto.protect_private_key(key, password))
        write_private(store.root_cert, pem(cert).encode("ascii"))
        store.save({"version": 1, "users": {}, "messages": []})
        return cert


def trusted_root(store):
    cert = x509.load_pem_x509_certificate(store.root_cert.read_bytes())
    if cert.subject != name(ROOT_NAME) or cert.issuer != cert.subject:
        raise ValueError("Unexpected root CA identity.")
    check_profile(cert, "root")
    verify_certificate_signature(cert, cert.public_key())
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
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Expected an RSA public key of at least 2048 bits.")
    if csr.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("Unexpected CSR signature algorithm.")
    key.verify(csr.signature, csr.tbs_certrequest_bytes, padding.PKCS1v15(),
               csr.signature_hash_algorithm)
    start = now()
    return (x509.CertificateBuilder().subject_name(csr.subject)
            .issuer_name(root.subject).public_key(key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(start - timedelta(minutes=1))
            .not_valid_after(min(start + timedelta(days=365), validity(root)[1]))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(usage(kind), critical=True)
            .sign(root_key, hashes.SHA256()))


def validate_leaf(cert, root, username, kind):
    if kind not in ("signing", "encryption"):
        raise ValueError("Unknown leaf key purpose.")
    check_profile(root, "root")
    verify_certificate_signature(root, root.public_key())
    if cert.issuer != root.subject or cert.subject != name(username):
        raise ValueError("Certificate identity or issuer mismatch.")
    verify_certificate_signature(cert, root.public_key())
    check_profile(cert, kind)
    return cert.public_key()
