"""The course primitives, using pyca/cryptography rather than custom math."""
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .storage import encode_bytes, decode_bytes

# scrypt parameters: approximately 128 MiB per derivation.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_PARAMS = {"algorithm": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}


def derive_password(password, salt):
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R,
                  p=SCRYPT_P).derive(password.encode("utf-8"))


def derive_legacy_password(password, salt):
    """Only for unlocking pre-scrypt accounts during an upgrade."""
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=600_000).derive(password.encode("utf-8"))


def password_record(password):
    salt = os.urandom(16)
    return {**SCRYPT_PARAMS, "salt": encode_bytes(salt),
            "verifier": encode_bytes(derive_password(password, salt))}


def is_legacy_password(record):
    return "algorithm" not in record and record.get("iterations") == 600_000


def verify_password(password, record):
    salt = decode_bytes(record["salt"])
    if is_legacy_password(record):
        candidate = derive_legacy_password(password, salt)
    elif all(record.get(field) == value for field, value in SCRYPT_PARAMS.items()):
        candidate = derive_password(password, salt)
    else:
        return False
    return hmac.compare_digest(candidate, decode_bytes(record["verifier"]))


def generate_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def protect_private_key(key, password):
    """Serialize directly to encrypted PKCS#8 PEM using the library.

    The password is supplied by the caller; the library handles the encryption
    and standard ASN.1 container. No custom private-key encryption format.
    """
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password.encode("utf-8")))


def load_private_key(pem, password):
    return serialization.load_pem_private_key(pem, password.encode("utf-8"))


def sign(private_key, data):
    return private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())


def verify(public_key, signature, data):
    public_key.verify(signature, data,
                      padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                  salt_length=padding.PSS.MAX_LENGTH),
                      hashes.SHA256())


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def wrap_key(public_key, key):
    return public_key.encrypt(key, oaep())


def unwrap_key(private_key, ciphertext):
    return private_key.decrypt(ciphertext, oaep())


def encrypt(plaintext, aad):
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return key, nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key, nonce, ciphertext, aad):
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
