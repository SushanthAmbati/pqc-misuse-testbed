"""Seeded test app (pyca/cryptography): key-handling misuses around ML-KEM / ML-DSA.
Do NOT use this code. Each MISUSE tag marks one seeded bug; each OK tag is a correct version.
"""
import logging
import os
import random

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
)

log = logging.getLogger(__name__)


# --- Key generation --------------------------------------------------------

def make_kem_key_hardcoded() -> mlkem.MLKEM768PrivateKey:
    seed = bytes.fromhex("0367ec8618ccd4ecb80753979de6cc3726f129b02d4c45c5e47e46ca5db6e8e56c331ddb21719aea20508089ec3b02b39e5e6c48dd7de42a2ad590dcd6d1a5fc")  # MISUSE 5: hardcoded key seed, every install shares one decapsulation key
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)


def make_kem_key_weak_rng() -> mlkem.MLKEM768PrivateKey:
    seed = random.randbytes(64)  # MISUSE 6: non-cryptographic PRNG used for the key seed
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)


def make_kem_key_ok() -> mlkem.MLKEM768PrivateKey:
    return mlkem.MLKEM768PrivateKey.generate()  # OK: library draws the seed from the OS CSPRNG


# --- Private-key handling --------------------------------------------------

def make_signing_key() -> mldsa.MLDSA65PrivateKey:
    sk = mldsa.MLDSA65PrivateKey.generate()
    log.info("generated signing key %s", sk.private_bytes_raw().hex())  # MISUSE 7: private key seed written to logs
    return sk


def save_signing_key(sk: mldsa.MLDSA65PrivateKey, path: str) -> None:
    with open(path, "wb") as f:
        f.write(sk.private_bytes_raw())  # MISUSE 8: private key stored on disk unencrypted
    os.chmod(path, 0o666)  # MISUSE 9: private key file made world-readable/writable


def save_signing_key_ok(sk: mldsa.MLDSA65PrivateKey, path: str, passphrase: bytes) -> None:
    pem = sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(passphrase))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)  # OK: encrypted PKCS#8, owner-only permissions


# --- Using the KEM output ---------------------------------------------------

def encrypt_after_kem(shared_secret: bytes, plaintext: bytes) -> bytes:
    nonce = b"\x00" * 12  # MISUSE 10: fixed AES-GCM nonce, reused for every message under the KEM key
    return AESGCM(shared_secret).encrypt(nonce, plaintext, None)


def encrypt_after_kem_ok(shared_secret: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)  # OK: fresh random nonce per message
    return nonce + AESGCM(shared_secret).encrypt(nonce, plaintext, None)


def derive_key_truncated(sk: mlkem.MLKEM768PrivateKey, ciphertext: bytes) -> bytes:
    shared_secret = sk.decapsulate(ciphertext)
    return shared_secret[:4]  # MISUSE 11: 256-bit shared secret truncated to a 32-bit "key"
