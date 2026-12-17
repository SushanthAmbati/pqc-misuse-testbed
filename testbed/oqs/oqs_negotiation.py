"""Seeded test app (liboqs-python): algorithm choice, key handling and verification misuses.
Do NOT use this code. Each MISUSE tag marks one seeded bug; each OK tag is a correct version.
"""
import oqs
from cryptography.hazmat.primitives.asymmetric import rsa

ALLOWED_KEMS = {"ML-KEM-768", "ML-KEM-1024"}


# --- Algorithm selection ---------------------------------------------------

def accept_hello(hello: dict) -> oqs.KeyEncapsulation:
    return oqs.KeyEncapsulation(hello["kem"])  # MISUSE: peer chooses the KEM, so it can downgrade to any enabled algorithm


def accept_hello_ok(hello: dict) -> oqs.KeyEncapsulation:
    alg = hello["kem"]
    if alg not in ALLOWED_KEMS:
        raise ValueError(f"KEM not allowed: {alg}")
    return oqs.KeyEncapsulation(alg)  # OK: allow-listed algorithm


def legacy_kem() -> bytes:
    with oqs.KeyEncapsulation("Kyber512") as kem:  # MISUSE: pre-standard round-3 Kyber (not FIPS 203), security level 1
        return kem.generate_keypair()


def make_signer():
    if "ML-DSA-65" in oqs.get_enabled_sig_mechanisms():
        return oqs.Signature("ML-DSA-65")
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # MISUSE: silent fallback to classical RSA-1024


# --- Key handling ----------------------------------------------------------

SIGNING_SECRET_KEY = bytes.fromhex("0367ec8618ccd4ecb80753979de6cc3726f129b02d4c45c5e47e46ca5db6e8e5")


def sign_release(msg: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65", SIGNING_SECRET_KEY) as signer:  # MISUSE: hardcoded secret key in source
        return signer.sign(msg)


# --- Verification ----------------------------------------------------------

def check_firmware(msg: bytes, sig: bytes, vendor_pk: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65") as verifier:
        assert verifier.verify(msg, sig, vendor_pk)  # MISUSE: assert is stripped under `python -O`, check disappears
        return msg


def check_firmware_ok(msg: bytes, sig: bytes, vendor_pk: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65") as verifier:
        if not verifier.verify(msg, sig, vendor_pk):  # OK: explicit check
            raise ValueError("bad firmware signature")
        return msg
