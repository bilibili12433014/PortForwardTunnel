from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID


def now_ts() -> int:
    return int(time.time())


def is_timestamp_valid(timestamp: int, skew_seconds: int = 10) -> bool:
    return abs(now_ts() - int(timestamp)) <= skew_seconds


def random_salt() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(6))


def generate_password_salt() -> str:
    return base64.b64encode(secrets.token_bytes(16)).decode("ascii")


def derive_password_hash(secret: str, salt_b64: str) -> str:
    salt = base64.b64decode(salt_b64)
    derived = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return base64.b64encode(derived).decode("ascii")


def verify_password(secret: str, salt_b64: str, expected_hash_b64: str) -> bool:
    actual = derive_password_hash(secret, salt_b64)
    return secrets.compare_digest(actual, expected_hash_b64)


def build_hash(secret: str, salt: str, timestamp: int) -> str:
    payload = f"{secret}{salt}{timestamp}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_hash(secret: str, salt: str, timestamp: int, digest: str, skew_seconds: int = 10) -> bool:
    if not is_timestamp_valid(int(timestamp), skew_seconds):
        return False
    return secrets.compare_digest(build_hash(secret, salt, int(timestamp)), digest)



def build_slow_proof(secret: str, salt: str, timestamp: int, proof_salt_b64: str) -> str:
    payload = f"{secret}:{salt}:{timestamp}".encode("utf-8")
    salt_bytes = base64.b64decode(proof_salt_b64)
    derived = hashlib.scrypt(payload, salt=salt_bytes, n=2**14, r=8, p=1, dklen=32)
    return base64.b64encode(derived).decode("ascii")


def verify_slow_proof(secret: str, salt: str, timestamp: int, proof_salt_b64: str, expected_proof_b64: str, skew_seconds: int = 10) -> bool:
    if not is_timestamp_valid(int(timestamp), skew_seconds):
        return False
    actual = build_slow_proof(secret, salt, int(timestamp), proof_salt_b64)
    return secrets.compare_digest(actual, expected_proof_b64)


def certificate_fingerprint(cert_der: bytes) -> str:
    digest = hashlib.sha256(cert_der).hexdigest().upper()
    return ":".join(digest[index:index + 2] for index in range(0, len(digest), 2))


def normalize_fingerprint(value: str) -> str:
    return "".join(char for char in value.upper() if char in "0123456789ABCDEF")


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


def ensure_self_signed_cert(cert_path: str | Path, key_path: str | Path, common_name: str = "relay-tunnel") -> tuple[Path, Path]:
    cert_target = Path(cert_path)
    key_target = Path(key_path)
    cert_target.parent.mkdir(parents=True, exist_ok=True)
    key_target.parent.mkdir(parents=True, exist_ok=True)
    if cert_target.exists() and key_target.exists():
        return cert_target, key_target
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3650))
        .add_extension(san, critical=False)
        .sign(private_key, hashes.SHA256())
    )
    cert_target.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_target.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_target, key_target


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


def rsa_sign(private_pem: bytes, payload: bytes) -> bytes:
    private_key = load_private_key(private_pem)
    return private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def rsa_verify(public_pem: bytes, payload: bytes, signature: bytes) -> bool:
    public_key = load_public_key(public_pem)
    try:
        public_key.verify(
            signature,
            payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


@dataclass
class SessionCipher:
    key: bytes

    def encrypt(self, payload: bytes) -> dict[str, str]:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self.key).encrypt(nonce, payload, None)
        return {"nonce": base64.b64encode(nonce).decode("ascii"), "ciphertext": base64.b64encode(ciphertext).decode("ascii")}

    def decrypt(self, nonce_b64: str, ciphertext_b64: str) -> bytes:
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
        return AESGCM(self.key).decrypt(nonce, ciphertext, None)


def generate_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


