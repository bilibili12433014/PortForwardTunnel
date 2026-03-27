from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def now_ts() -> int:
    return int(time.time())


def random_salt() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(6))


def build_hash(secret: str, salt: str, timestamp: int) -> str:
    payload = f"{secret}{salt}{timestamp}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_hash(secret: str, salt: str, timestamp: int, digest: str, skew_seconds: int = 10) -> bool:
    if abs(now_ts() - int(timestamp)) > skew_seconds:
        return False
    return secrets.compare_digest(build_hash(secret, salt, int(timestamp)), digest)


def generate_rsa_pair() -> tuple[bytes, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_private_key(private_pem: bytes):
    return serialization.load_pem_private_key(private_pem, password=None)


def load_public_key(public_pem: bytes):
    return serialization.load_pem_public_key(public_pem)


def rsa_encrypt(public_pem: bytes, payload: bytes) -> bytes:
    public_key = load_public_key(public_pem)
    return public_key.encrypt(
        payload,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def rsa_decrypt(private_pem: bytes, payload: bytes) -> bytes:
    private_key = load_private_key(private_pem)
    return private_key.decrypt(
        payload,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


@dataclass
class SessionCipher:
    key: bytes

    def encrypt(self, payload: bytes) -> dict[str, str]:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self.key).encrypt(nonce, payload, None)
        return {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

    def decrypt(self, nonce_b64: str, ciphertext_b64: str) -> bytes:
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
        return AESGCM(self.key).decrypt(nonce, ciphertext, None)


def generate_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)
