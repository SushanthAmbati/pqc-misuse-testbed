"""Control file: a classical misuse that existing scanners SHOULD flag.
If the scanner reports nothing here, the scan itself is broken."""
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def encrypt(data: bytes) -> bytes:
    key = os.urandom(16)
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # CONTROL: ECB mode
    return enc.update(data) + enc.finalize()
